//! `recompute_claim_belief --snapshot <wave file>`: every cache write the
//! recompute makes is recorded as a `belief_cache::WaveRecord`, so
//! `restore_belief_cache --from <wave file>` can undo exactly that run by
//! compare-and-swap (the R-176 rollback prerequisite).
//!
//! Both binaries run as real processes with a cleared environment, as an
//! operator runs them. Claim caches start on a SENTINEL no fold produces and
//! every claim carries a real BBA on its owner frame, so each test first
//! proves the recompute MOVED the cache (a recompute that wrote nothing would
//! otherwise read as a restore that "worked"). Restored values are compared
//! with what the database held before the run, never with a value this file
//! computes. The sentinel sits on a frame with no BBA, so the recompute also
//! moves `belief_frame_id` and the restore has to put it back. The recompute
//! writes `classification` only when the owner frame is `binary_truth`, so
//! the fresh-frame fixtures leave it as seeded; one test
//! (`a_classification_the_recompute_moves_is_recorded_and_restored`, backlog
//! 1ea4f6bf) owns its claim's cache from `binary_truth`, so all seven cache
//! columns move and are put back.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sqlx::PgPool;
use uuid::Uuid;

use epigraph_cli::belief_cache::{read_cache_columns, read_wave, CacheColumns, WaveRecord};

const RECOMPUTE: &str = env!("CARGO_BIN_EXE_recompute_claim_belief");
const RESTORE: &str = env!("CARGO_BIN_EXE_restore_belief_cache");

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

/// The operator flags every `recompute_claim_belief` invocation here carries
/// beyond the ones a test is about. These tests are about the wave file, not
/// the pre-run mode check (`belief_mode_check_bins.rs` covers that for this
/// bin), so the check is overridden, against an API address that refuses at
/// once (see [`OPERATOR_ENV`]).
const OPERATOR_FLAGS: &[&str] = &["--allow-mode-skew"];

/// The disk gate a writing run must name, for the tests that are not about
/// it: the run's working directory, no headroom, no backup check. A test
/// about the gate passes its own `--disk-path`, and then gets none of these.
const DEFAULT_GATE: &[&str] = &[
    "--disk-path",
    ".",
    "--min-free-gb",
    "0",
    "--no-backup-check",
];

/// The environment beside `DATABASE_URL`: an API base nothing listens on, so
/// the overridden mode check never reaches a real server on the test host.
const OPERATOR_ENV: &[(&str, &str)] = &[("EPIGRAPH_API_URL", "http://127.0.0.1:1")];

/// Run `bin` with only `DATABASE_URL` (plus `PATH` and [`OPERATOR_ENV`]),
/// from `cwd`. When the command runs `recompute_claim_belief` (directly, or
/// as the last program a wrapper `exec`s), [`OPERATOR_FLAGS`] are appended,
/// and [`DEFAULT_GATE`] unless `args` names its own `--disk-path`.
fn run(bin: &str, cwd: &Path, db: &str, args: &[&str]) -> Run {
    let mut argv: Vec<&str> = args.to_vec();
    if bin == RECOMPUTE || args.contains(&RECOMPUTE) {
        argv.extend_from_slice(OPERATOR_FLAGS);
        if !args.contains(&"--disk-path") {
            argv.extend_from_slice(DEFAULT_GATE);
        }
    }
    let out = Command::new(bin)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", db)
        .envs(OPERATOR_ENV.iter().copied())
        .args(&argv)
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
    let d = std::env::temp_dir().join(format!("recompute-claim-snapshot-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

fn write_ids(dir: &Path, ids: &[Uuid]) -> PathBuf {
    let p = dir.join("ids.txt");
    let body: String = ids.iter().map(|id| format!("{id}\n")).collect();
    std::fs::write(&p, body).expect("write the id list");
    p
}

/// The wave file's records; an absent file reads as none.
fn wave_records(path: &Path) -> Vec<WaveRecord> {
    match std::fs::File::open(path) {
        Ok(f) => read_wave(std::io::BufReader::new(f)).expect("parse the wave file"),
        Err(_) => Vec::new(),
    }
}

// ── seeding ────────────────────────────────────────────────────────────────

async fn agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'recompute-snapshot-test', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

/// A two-hypothesis frame of its own, so the claims' only input frame is
/// their owner frame.
async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses) \
         VALUES ($1, 'recompute snapshot test frame', ARRAY['TRUE', 'FALSE']) RETURNING id",
    )
    .bind(format!("recompute_snapshot_{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

async fn claim(pool: &PgPool, owner: Uuid) -> Uuid {
    let content = format!("recompute snapshot claim {}", Uuid::new_v4());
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

/// One substantive support-leaning BBA of `claim` on `frame`.
async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, source: Uuid, support: f64) {
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
         VALUES ($1, $2, 0) ON CONFLICT DO NOTHING",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("assign claim to frame");
    sqlx::query(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, $4, 0.0, 'auto_wire', 0.9, 'empirical', 'unknown')",
    )
    .bind(claim)
    .bind(frame)
    .bind(source)
    .bind(serde_json::json!({ "0": support, "0,1": 1.0 - support }))
    .execute(pool)
    .await
    .expect("insert BBA");
}

/// Put a cache on `claim` that no fold produces, recorded on `frame`; `nudge`
/// keeps the sentinels of different claims apart.
async fn set_sentinel(pool: &PgPool, claim: Uuid, frame: Uuid, nudge: f64) -> CacheColumns {
    sqlx::query(
        "UPDATE claims SET belief = 0.213 + $3, plausibility = 0.887 - $3, \
                pignistic_prob = 0.641 + $3, mass_on_empty = 0.017, mass_on_missing = 0.029, \
                belief_frame_id = $2, classification = 'sentinel' \
          WHERE id = $1",
    )
    .bind(claim)
    .bind(frame)
    .bind(nudge)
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

/// A fingerprint of every claim's cache columns.
async fn cache_state(pool: &PgPool) -> String {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT md5(string_agg(concat_ws('|', id, belief, plausibility, mass_on_empty, \
         pignistic_prob, mass_on_missing, belief_frame_id, classification, updated_at), \
         ',' ORDER BY id)) FROM claims",
    )
    .fetch_one(pool)
    .await
    .expect("cache fingerprint")
    .unwrap_or_default()
}

/// `n` claims with a BBA on one fresh frame and a distinct sentinel each.
/// The sentinel is recorded on a second frame that holds no BBA, so the
/// recompute (which owns the cache from the BBA's frame) moves
/// `belief_frame_id` too.
async fn seeded(pool: &PgPool, n: usize) -> (Vec<Uuid>, Vec<CacheColumns>) {
    let owner = agent(pool).await;
    let f = frame(pool).await;
    let sentinel_frame = frame(pool).await;
    let mut ids = Vec::new();
    let mut sentinels = Vec::new();
    for i in 0..n {
        let id = claim(pool, owner).await;
        bba(pool, id, f, owner, 0.6 + 0.05 * i as f64).await;
        sentinels.push(set_sentinel(pool, id, sentinel_frame, 0.01 * i as f64).await);
        ids.push(id);
    }
    (ids, sentinels)
}

/// The wave file's raw bytes split into lines, each with its `\n`; a cut
/// line (no `\n`) is the last element.
fn raw_lines(path: &Path) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).expect("read the wave file");
    bytes
        .split_inclusive(|b| *b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

// ── tests ──────────────────────────────────────────────────────────────────

/// The round trip the R-176 apply's rollback rests on: each claim the run
/// changed has one record whose `before` is the cache it found and whose
/// `written` is what it left; a claim with no input is neither written nor
/// recorded; and the restore puts back exactly the prior cache, all seven
/// columns.
#[sqlx::test(migrations = "../../migrations")]
async fn a_snapshot_run_then_restore_puts_back_the_exact_prior_cache(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, sentinels) = seeded(&pool, 2).await;
    // A claim with no BBA: the recompute leaves its cache as it was.
    let no_input = claim(&pool, agent(&pool).await).await;
    let no_input_frame = frame(&pool).await;
    let no_input_cache = set_sentinel(&pool, no_input, no_input_frame, 0.05).await;

    let wave = dir.join("wave.jsonl");
    let list = write_ids(&dir, &[ids[0], ids[1], no_input]);
    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &[
            "--input",
            s(&list),
            "--snapshot",
            s(&wave),
            "--wave",
            "cal2-test",
        ],
    );
    r.ok("recompute --snapshot");

    // The recompute moved both caches (else the restore below proves nothing).
    let mut written = Vec::new();
    for (id, sentinel) in ids.iter().zip(&sentinels) {
        let now = cache(&pool, *id).await;
        assert_ne!(&now, sentinel, "the recompute did not write claim {id}");
        assert_ne!(
            now.belief_frame_id, sentinel.belief_frame_id,
            "the recompute did not move claim {id}'s belief_frame_id"
        );
        written.push(now);
    }
    assert_eq!(
        cache(&pool, no_input).await,
        no_input_cache,
        "a claim with no input was written"
    );

    let records = wave_records(&wave);
    assert_eq!(
        records.len(),
        2,
        "one record per changed claim, none for the claim with no input: {records:?}"
    );
    for (i, id) in ids.iter().enumerate() {
        let rec = records
            .iter()
            .find(|r| r.claim_id == *id)
            .unwrap_or_else(|| panic!("no record for claim {id}"));
        assert_eq!(
            rec.before, sentinels[i],
            "`before` is not the cache the run found"
        );
        assert_eq!(
            rec.written, written[i],
            "`written` is not what the run left"
        );
        assert_eq!(rec.wave, "cal2-test");
    }
    let stamps: HashSet<_> = records.iter().map(|r| r.at).collect();
    assert_eq!(stamps.len(), 1, "one `at` per run");

    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    r.ok("restore --from");
    assert_eq!(r.count("restored"), 2);
    for (id, sentinel) in ids.iter().zip(&sentinels) {
        assert_eq!(
            &cache(&pool, *id).await,
            sentinel,
            "the restore did not put back claim {id}'s exact prior cache"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A claim whose cache a later writer changed after the run is NOT rolled
/// back (compare-and-swap): the restore reports it `superseded_since_wave`
/// and leaves the later value, while the untouched claim is restored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_restore_after_a_concurrent_change_refuses_that_claim(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, sentinels) = seeded(&pool, 2).await;

    let wave = dir.join("wave.jsonl");
    let list = write_ids(&dir, &ids);
    run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&wave)],
    )
    .ok("recompute --snapshot");
    assert_eq!(wave_records(&wave).len(), 2, "both writes recorded");
    for (id, sentinel) in ids.iter().zip(&sentinels) {
        assert_ne!(&cache(&pool, *id).await, sentinel, "claim {id} not written");
    }

    // Another writer lands on the second claim after the run.
    let other_frame = frame(&pool).await;
    let later = set_sentinel(&pool, ids[1], other_frame, 0.07).await;

    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    r.ok("restore --from");
    assert_eq!(r.count("restored"), 1);
    assert_eq!(r.count("superseded_since_wave"), 1);
    assert_eq!(
        cache(&pool, ids[0]).await,
        sentinels[0],
        "untouched claim restored"
    );
    assert_eq!(
        cache(&pool, ids[1]).await,
        later,
        "the restore overwrote a write that landed after the run"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A wave file the run cannot open, or one that already holds a run's
/// records, is refused before any claim is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_snapshot_that_cannot_be_opened_refuses_before_any_write(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, _) = seeded(&pool, 2).await;
    let list = write_ids(&dir, &ids);
    let state = cache_state(&pool).await;

    let unopenable = dir.join("no-such-dir").join("wave.jsonl");
    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&unopenable)],
    );
    assert_eq!(
        r.code,
        Some(1),
        "an unopenable wave file must be refused by the run (exit 1)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr.contains(s(&unopenable)),
        "refused for the wrong reason: {}",
        r.stderr
    );
    assert_eq!(
        cache_state(&pool).await,
        state,
        "the refused run wrote a cache"
    );

    let used = dir.join("used.jsonl");
    std::fs::write(&used, "{\"an earlier run\":1}\n").expect("seed a used wave file");
    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&used)],
    );
    assert_eq!(
        r.code,
        Some(1),
        "a wave file holding records must be refused by the run (exit 1)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr.contains("already holds records"),
        "refused for the wrong reason: {}",
        r.stderr
    );
    assert_eq!(
        std::fs::read_to_string(&used).unwrap(),
        "{\"an earlier run\":1}\n",
        "the earlier run's records were touched"
    );
    assert_eq!(
        cache_state(&pool).await,
        state,
        "the refused run wrote a cache"
    );

    // A dry run writes nothing, so it must not look as if it took a snapshot.
    let dry = dir.join("dry.jsonl");
    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&dry), "--dry-run"],
    );
    assert_eq!(
        r.code,
        Some(2),
        "--dry-run with --snapshot must be an argv error\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr.contains("--dry-run") && r.stderr.contains("--snapshot"),
        "refused for the wrong reason: {}",
        r.stderr
    );
    assert!(!dry.exists(), "a dry run created a wave file");
    assert_eq!(
        cache_state(&pool).await,
        state,
        "the refused run wrote a cache"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A record that cannot be written (the device is full) means that claim's
/// write is never committed, and the run stops rather than writing claims it
/// can no longer record: no claim leaves its sentinel.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_that_cannot_be_written_leaves_the_claim_unwritten_and_stops_the_run(
    pool: PgPool,
) {
    assert!(
        Path::new("/dev/full").exists(),
        "this test needs /dev/full to make every wave-file write fail"
    );
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, sentinels) = seeded(&pool, 3).await;
    let list = write_ids(&dir, &ids);
    // Opens fine (append to a character device); every write fails ENOSPC.
    let wave = dir.join("wave.jsonl");
    std::os::unix::fs::symlink("/dev/full", &wave).expect("symlink the wave file to /dev/full");

    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &[
            "--input",
            s(&list),
            "--snapshot",
            s(&wave),
            "--concurrency",
            "1",
        ],
    );
    // Exit 3 is the STOP: the first claim's record failed, its write rolled
    // back, and the two after it were never attempted. Per-claim errors
    // without the stop would exit 2 with 3 errors.
    assert_eq!(
        r.code,
        Some(3),
        "a run whose records cannot be written must STOP (exit 3)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr.contains("STOPPED") && r.stderr.contains("2 claims were not attempted"),
        "the run did not stop after the failed record: {}",
        r.stderr
    );
    assert!(
        r.stdout.contains("1 errors (of 3)"),
        "claims after the failed record were attempted: {}",
        r.stdout
    );
    for (id, sentinel) in ids.iter().zip(&sentinels) {
        assert_eq!(
            &cache(&pool, *id).await,
            sentinel,
            "claim {id} was written without a record of its prior cache"
        );
    }
    assert!(
        r.stderr.contains("wave file"),
        "failed for the wrong reason: {}",
        r.stderr
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The volume fills up PART-WAY through a record (a short write, then
/// `EFBIG`): the cut line is taken back off the wave file, so the file still
/// parses and `restore_belief_cache --from` (the restore the STOP message
/// points at) undoes the one write that committed. A cut line left in place
/// would make the restore refuse the whole file.
///
/// The fill is a file-size limit (`ulimit -f`, 512-byte blocks, `SIGXFSZ`
/// ignored so the write fails instead of killing the run) placed inside the
/// second record. Where it falls is measured, not guessed: a first run of
/// identically shaped claims gives the record length, and the `--wave` name
/// pads each record so the limit lands a third of the way into record 2.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_cut_short_by_a_full_volume_leaves_a_wave_file_the_restore_reads(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    const WAVE: &str = "cal2-straddle";

    // Calibration: the same values on other claims, into a throwaway file.
    let (cal_ids, _) = seeded(&pool, 3).await;
    let cal_wave = dir.join("calibration.jsonl");
    let cal_list = write_ids(&dir, &cal_ids);
    run(
        RECOMPUTE,
        &dir,
        &db,
        &[
            "--input",
            s(&cal_list),
            "--snapshot",
            s(&cal_wave),
            "--wave",
            WAVE,
            "--concurrency",
            "1",
        ],
    )
    .ok("calibration run");
    let cal = raw_lines(&cal_wave);
    assert_eq!(cal.len(), 3, "calibration: one record per claim");
    let first = cal[0].len();
    let longest = cal.iter().map(Vec::len).max().expect("a record");
    // The smallest block count whose two-thirds point lies past every
    // record; pad record 1 to end exactly there.
    let blocks = (1..)
        .find(|k| 1024 * k / 3 >= longest)
        .expect("a block count");
    let limit = 512 * blocks;
    let pad = 1024 * blocks / 3 - first;
    let wave_name = format!("{WAVE}{}", "x".repeat(pad));
    let line_len = |i: usize| cal[i].len() + pad;
    assert!(
        line_len(0) < limit && limit < line_len(0) + line_len(1),
        "the limit ({limit} bytes) does not fall inside record 2 ({} .. {})",
        line_len(0),
        line_len(0) + line_len(1)
    );

    let (ids, sentinels) = seeded(&pool, 3).await;
    let wave = dir.join("wave.jsonl");
    let list = write_ids(&dir, &ids);
    let blocks_arg = blocks.to_string();
    let r = run(
        "/bin/sh",
        &dir,
        &db,
        &[
            "-c",
            r#"trap "" XFSZ; ulimit -f "$1" || exit 99; shift; exec "$@""#,
            "sh",
            &blocks_arg,
            RECOMPUTE,
            "--input",
            s(&list),
            "--snapshot",
            s(&wave),
            "--wave",
            &wave_name,
            "--concurrency",
            "1",
        ],
    );
    assert_eq!(
        r.code,
        Some(3),
        "the run must STOP on the cut record (exit 3)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(r.count("recorded"), 1, "claim 1 recorded, claim 2 not");
    assert!(
        r.stderr.contains("1 claims were not attempted"),
        "claim 3 was attempted: {}",
        r.stderr
    );
    let written_1 = cache(&pool, ids[0]).await;
    assert_ne!(written_1, sentinels[0], "claim 1 was not written");
    for i in 1..3 {
        assert_eq!(
            cache(&pool, ids[i]).await,
            sentinels[i],
            "claim {} was written without a record",
            i + 1
        );
    }

    let lines = raw_lines(&wave);
    let tail = lines
        .last()
        .filter(|l| !l.ends_with(b"\n"))
        .map_or(0, Vec::len);
    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    assert_eq!(
        r.code,
        Some(0),
        "the restore refused the wave file a full volume left ({tail} bytes of a cut record \
         after the last whole line)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(tail, 0, "a cut record was left in the wave file");
    assert_eq!(lines.len(), 1, "the wave file holds one whole record");
    assert_eq!(r.count("restored"), 1);
    assert_eq!(
        cache(&pool, ids[0]).await,
        sentinels[0],
        "the restore did not put back claim 1's exact prior cache"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The row lock keeps `before` exact against a writer that is mid-transaction
/// when the run reaches the claim: the run waits for it and records ITS
/// value as `before`, so the restore puts that value back rather than the
/// older one the writer replaced.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_mid_transaction_when_the_run_reaches_the_claim_is_the_recorded_before(
    pool: PgPool,
) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, sentinels) = seeded(&pool, 1).await;
    let id = ids[0];

    // The other writer: locks the row and replaces the sentinel, uncommitted.
    let mut tx = pool.begin().await.expect("begin the other writer");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("holder pid");
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect("lock the row");
    let other_frame = frame(&pool).await;
    sqlx::query(
        "UPDATE claims SET belief = 0.333, plausibility = 0.777, pignistic_prob = 0.555, \
                mass_on_empty = 0.011, mass_on_missing = 0.022, belief_frame_id = $2, \
                classification = 'other-writer' \
          WHERE id = $1",
    )
    .bind(id)
    .bind(other_frame)
    .execute(&mut *tx)
    .await
    .expect("the other writer's update");
    let theirs = read_cache_columns(&mut *tx, &[id])
        .await
        .expect("read the other writer's cache")
        .remove(&id)
        .expect("claim exists");
    assert_ne!(theirs, sentinels[0]);

    let wave = dir.join("wave.jsonl");
    let list = write_ids(&dir, &ids);
    let mut child = Command::new(RECOMPUTE)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", &db)
        .envs(OPERATOR_ENV.iter().copied())
        .args(["--input", s(&list), "--snapshot", s(&wave)])
        .args(OPERATOR_FLAGS)
        .args(DEFAULT_GATE)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the recompute");

    // Wait (bounded) until the run is blocked behind the other writer.
    let mut blocked = false;
    for _ in 0..400 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(holder)
        .fetch_one(&pool)
        .await
        .expect("read blocked sessions");
        if waiting > 0 {
            blocked = true;
            break;
        }
        if child.try_wait().expect("poll the recompute").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    if !blocked {
        let _ = child.kill();
        let out = child.wait_with_output().expect("reap the recompute");
        let _ = tx.rollback().await;
        panic!(
            "the run never waited behind the other writer\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    tx.commit().await.expect("commit the other writer");
    let out = child.wait_with_output().expect("wait for the recompute");
    let r = Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    r.ok("recompute --snapshot behind another writer");

    let now = cache(&pool, id).await;
    assert_ne!(
        now, theirs,
        "the recompute did not write after the other writer"
    );
    let records = wave_records(&wave);
    assert_eq!(records.len(), 1, "one record: {records:?}");
    assert_eq!(
        records[0].before,
        theirs,
        "`before` is not the value the other writer committed (the sentinel it replaced: {})",
        records[0].before == sentinels[0]
    );
    assert_eq!(records[0].written, now);

    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    r.ok("restore --from");
    assert_eq!(r.count("restored"), 1);
    assert_eq!(
        cache(&pool, id).await,
        theirs,
        "the restore did not put back the other writer's value"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without `--snapshot` the run writes as before and leaves no wave file.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_without_snapshot_still_writes_and_records_nothing(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, sentinels) = seeded(&pool, 2).await;
    let list = write_ids(&dir, &ids);

    let r = run(RECOMPUTE, &dir, &db, &["--input", s(&list)]);
    r.ok("recompute without --snapshot");
    assert!(
        r.stdout.contains("done: 2 claims recomputed"),
        "not both claims recomputed: {}",
        r.stdout
    );
    assert!(
        !r.stdout.lines().any(|l| l.starts_with("recorded:")),
        "a run without --snapshot reported records: {}",
        r.stdout
    );
    for (id, sentinel) in ids.iter().zip(&sentinels) {
        assert_ne!(&cache(&pool, *id).await, sentinel, "claim {id} not written");
    }
    let files: Vec<_> = std::fs::read_dir(&dir)
        .expect("list the scratch dir")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    assert_eq!(
        files,
        vec![std::ffi::OsString::from("ids.txt")],
        "a file was written"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── classification (backlog 1ea4f6bf) ────────────────────────────────────────

/// The canonical `binary_truth` frame, created as the engine creates it when
/// the migrated database does not already hold it.
async fn binary_frame(pool: &PgPool) -> Uuid {
    if let Some(id) = sqlx::query_scalar("SELECT id FROM frames WHERE name = 'binary_truth'")
        .fetch_optional(pool)
        .await
        .expect("look up binary_truth")
    {
        return id;
    }
    sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses) \
         VALUES ('binary_truth', 'Canonical binary frame: {TRUE, FALSE}', \
                 ARRAY['TRUE', 'FALSE']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create binary_truth")
}

/// `classification` is the one cache column the fresh-frame fixtures never
/// move: the recompute writes it only on `binary_truth`. Here the claim's
/// only input is on `binary_truth`, so the recompute replaces the sentinel
/// label with the classifier's verdict, the record carries both labels, and
/// the restore puts the sentinel label back (with the other six columns).
#[sqlx::test(migrations = "../../migrations")]
async fn a_classification_the_recompute_moves_is_recorded_and_restored(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let owner = agent(&pool).await;
    let binary = binary_frame(&pool).await;
    let sentinel_frame = frame(&pool).await;
    let id = claim(&pool, owner).await;
    bba(&pool, id, binary, owner, 0.9).await;
    let sentinel = set_sentinel(&pool, id, sentinel_frame, 0.0).await;
    assert_eq!(sentinel.classification.as_deref(), Some("sentinel"));

    let wave = dir.join("wave.jsonl");
    let list = write_ids(&dir, &[id]);
    run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&wave)],
    )
    .ok("recompute --snapshot on binary_truth");

    let written = cache(&pool, id).await;
    assert_eq!(
        written.belief_frame_id,
        Some(binary),
        "the cache is not owned from binary_truth, so the classification test proves nothing"
    );
    let label = written
        .classification
        .clone()
        .expect("a binary_truth recompute writes a classification");
    assert_ne!(
        label, "sentinel",
        "the recompute did not move the classification"
    );
    let records = wave_records(&wave);
    assert_eq!(records.len(), 1, "one record: {records:?}");
    assert_eq!(
        records[0].before.classification.as_deref(),
        Some("sentinel"),
        "the record's `before` lost the prior classification"
    );
    assert_eq!(
        records[0].written.classification.as_deref(),
        Some(label.as_str()),
        "the record's `written` is not the classification the run left"
    );

    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    r.ok("restore --from");
    assert_eq!(r.count("restored"), 1);
    let restored = cache(&pool, id).await;
    assert_eq!(
        restored.classification.as_deref(),
        Some("sentinel"),
        "the restore did not put back the moved classification"
    );
    assert_eq!(
        restored, sentinel,
        "the restore did not put back the exact prior cache"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── the disk gate (backlog 1ea4f6bf) ───────────────────────────────────────

/// A writing run that names no disk gate is refused before it writes: the
/// operator no longer checks free space by hand.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writing_run_without_a_disk_gate_is_refused_before_any_write(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, _) = seeded(&pool, 1).await;
    let list = write_ids(&dir, &ids);
    let state = cache_state(&pool).await;

    for (missing, extra) in [
        ("--disk-path", &["--no-backup-check"][..]),
        ("--disk-check-cmd", &["--disk-path", "."][..]),
    ] {
        let out = Command::new(RECOMPUTE)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RUST_LOG", "warn")
            .env("DATABASE_URL", &db)
            .envs(OPERATOR_ENV.iter().copied())
            .args(["--input", s(&list)])
            .args(OPERATOR_FLAGS)
            .args(extra)
            .current_dir(&dir)
            .output()
            .expect("run the recompute");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "a writing run without {missing} must be refused (exit 2)\nstdout: {}\nstderr: {stderr}",
            String::from_utf8_lossy(&out.stdout),
        );
        assert!(
            stderr.contains(missing),
            "refused for the wrong reason: {stderr}"
        );
        assert_eq!(
            cache_state(&pool).await,
            state,
            "the refused run wrote a cache"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The gate runs before EVERY batch, not once: a backup check that passes
/// for batch 1 and fails for batch 2 lets batch 1 write (and record) and
/// stops the run before batch 2 writes anything (exit 4). The wave file still
/// restores what was written.
#[sqlx::test(migrations = "../../migrations")]
async fn the_disk_gate_runs_before_every_batch_and_stops_before_the_failing_one(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, sentinels) = seeded(&pool, 3).await;
    let list = write_ids(&dir, &ids);
    let wave = dir.join("wave.jsonl");
    // Passes once: the first call leaves the marker, every later call sees it.
    let marker = dir.join("gate-ran-once");
    let check = format!("test ! -e '{0}' && touch '{0}'", s(&marker));

    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &[
            "--input",
            s(&list),
            "--snapshot",
            s(&wave),
            "--batch-size",
            "1",
            "--concurrency",
            "1",
            "--disk-path",
            s(&dir),
            "--min-free-gb",
            "0",
            "--disk-check-cmd",
            &check,
        ],
    );
    assert_eq!(
        r.code,
        Some(4),
        "a gate failure must stop the run (exit 4)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr
            .contains("STOPPED by the disk gate before batch 2 of 3")
            && r.stderr.contains("failed")
            && r.stderr.contains("2 claims were not attempted"),
        "the run did not stop at batch 2's gate: {}",
        r.stderr
    );
    assert!(marker.exists(), "the backup check never ran");
    let written = cache(&pool, ids[0]).await;
    assert_ne!(written, sentinels[0], "batch 1 was not written");
    for i in 1..3 {
        assert_eq!(
            cache(&pool, ids[i]).await,
            sentinels[i],
            "claim {} was written after the gate failed",
            i + 1
        );
    }
    assert_eq!(r.count("recorded"), 1);
    let records = wave_records(&wave);
    assert_eq!(records.len(), 1, "one record, batch 1's: {records:?}");
    assert_eq!(records[0].claim_id, ids[0]);

    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    r.ok("restore --from after a gate stop");
    assert_eq!(r.count("restored"), 1);
    assert_eq!(
        cache(&pool, ids[0]).await,
        sentinels[0],
        "the restore did not put back batch 1's prior cache"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The free-space half: a headroom no volume has refuses the first batch,
/// so nothing is written or recorded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_headroom_the_volume_lacks_stops_the_run_before_its_first_write(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, _) = seeded(&pool, 2).await;
    let list = write_ids(&dir, &ids);
    let wave = dir.join("wave.jsonl");
    let state = cache_state(&pool).await;

    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &[
            "--input",
            s(&list),
            "--snapshot",
            s(&wave),
            "--disk-path",
            s(&dir),
            // 10^21 bytes.
            "--min-free-gb",
            "1000000000000",
            "--no-backup-check",
        ],
    );
    assert_eq!(
        r.code,
        Some(4),
        "a headroom the volume lacks must stop the run (exit 4)\nstdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stderr.contains("before batch 1 of 1")
            && r.stderr.contains("disk check failed on")
            && r.stderr.contains("2 claims were not attempted"),
        "stopped for the wrong reason: {}",
        r.stderr
    );
    assert_eq!(
        cache_state(&pool).await,
        state,
        "the stopped run wrote a cache"
    );
    assert!(
        wave_records(&wave).is_empty(),
        "the stopped run recorded a write"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── the run record (review of backlog 1ea4f6bf / a7ab715d) ───────────────────

/// `<wave file>.run.json`, the run's own record of how it was made.
fn run_record(wave_file: &Path) -> serde_json::Value {
    let mut p = wave_file.as_os_str().to_owned();
    p.push(".run.json");
    let text = std::fs::read_to_string(PathBuf::from(p)).expect("the run record exists");
    serde_json::from_str(&text).expect("the run record is JSON")
}

/// A `--snapshot` run records its operator opt-outs beside the wave file: a
/// run made with `--no-backup-check` and `--allow-mode-skew` leaves a run
/// record that says so (and names its modes and gate), and a run with a
/// backup check records the command and no opt-out. Without it, the only
/// trace of either override is terminal output.
#[sqlx::test(migrations = "../../migrations")]
async fn a_snapshot_run_records_its_operator_opt_outs_beside_the_wave_file(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let (ids, _) = seeded(&pool, 2).await;
    let list = write_ids(&dir, &ids);

    // The harness's defaults: `--no-backup-check` and `--allow-mode-skew`.
    let opted_out = dir.join("opted-out.jsonl");
    run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&opted_out)],
    )
    .ok("recompute with both opt-outs");
    let rec = run_record(&opted_out);
    assert_eq!(rec["bin"], "recompute_claim_belief", "{rec}");
    assert_eq!(rec["wave"], "recompute_claim_belief", "{rec}");
    assert_eq!(
        rec["allow_mode_skew"], true,
        "mode override not recorded: {rec}"
    );
    assert_eq!(
        rec["disk_gate"]["backup_check"]["no_backup_check"], true,
        "backup-check opt-out not recorded: {rec}"
    );
    assert!(
        rec["disk_gate"]["backup_check"]["command"].is_null(),
        "{rec}"
    );
    assert_eq!(rec["disk_gate"]["path"], ".", "{rec}");
    assert_eq!(rec["disk_gate"]["min_free_bytes"], 0, "{rec}");
    assert!(
        rec["belief_modes"]["atom_fold"].is_string(),
        "the run's own modes are not recorded: {rec}"
    );
    assert!(rec["wave_at"].is_string(), "{rec}");

    // A run with a backup check records the command and no opt-out. Its own
    // gate, so none of the harness's gate flags are added.
    let checked = dir.join("checked.jsonl");
    run(
        RECOMPUTE,
        &dir,
        &db,
        &[
            "--input",
            s(&list),
            "--snapshot",
            s(&checked),
            "--disk-path",
            ".",
            "--min-free-gb",
            "0",
            "--disk-check-cmd",
            "true",
        ],
    )
    .ok("recompute with a backup check");
    let rec = run_record(&checked);
    assert_eq!(rec["disk_gate"]["backup_check"]["command"], "true", "{rec}");
    assert!(
        rec["disk_gate"]["backup_check"]
            .get("no_backup_check")
            .is_none(),
        "a run with a backup check recorded the opt-out: {rec}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── a claim whose last BBA was retracted (backlog 8b3401d2) ─────────────────

/// Retract every live BBA `source` holds on `claim` the way a retraction
/// before ruling R-80 left it: the row is retracted and the claim's cache is
/// NOT touched (the retract-time vacate did not exist yet).
async fn retract_from(pool: &PgPool, claim: Uuid, source: Uuid) {
    let n = sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = '8b3401d2 fixture' \
          WHERE claim_id = $1 AND source_agent_id = $2 AND retracted_at IS NULL",
    )
    .bind(claim)
    .bind(source)
    .execute(pool)
    .await
    .expect("retract the BBA")
    .rows_affected();
    assert!(
        n > 0,
        "PREMISE: no live BBA of {source} on {claim} to retract"
    );
}

/// An ingest template row (`research_validity`, no combination method,
/// source strength 0.3, 0.9 of the mass on the whole frame) on `claim`.
async fn template_bba(pool: &PgPool, claim: Uuid, source: Uuid) {
    let rv: Uuid = sqlx::query_scalar(
        "WITH ins AS (INSERT INTO frames (name, description, hypotheses) \
                      VALUES ($1, 'ingest template frame', ARRAY['TRUE', 'FALSE']) \
                      ON CONFLICT (name) DO NOTHING RETURNING id) \
         SELECT id FROM ins UNION ALL SELECT id FROM frames WHERE name = $1 LIMIT 1",
    )
    .bind(epigraph_db::repos::mass_function::INGEST_TEMPLATE_FRAME_NAME)
    .fetch_one(pool)
    .await
    .expect("research_validity frame");
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
         VALUES ($1, $2, 0) ON CONFLICT DO NOTHING",
    )
    .bind(claim)
    .bind(rv)
    .execute(pool)
    .await
    .expect("assign claim to frame");
    sqlx::query(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, $4, 0.0, NULL, $5, NULL, 'unknown')",
    )
    .bind(claim)
    .bind(rv)
    .bind(source)
    .bind(serde_json::json!({ "0": 0.1, "0,1": 0.9 }))
    .bind(epigraph_db::repos::mass_function::INGEST_TEMPLATE_SOURCE_STRENGTH)
    .execute(pool)
    .await
    .expect("insert the template BBA");
}

/// A claim whose every BBA was retracted before the retract path learned to
/// vacate still serves the retracted fold. The recompute gives it the
/// explicit vacuous cache the retraction would give it today (Bel 0, Pl 1,
/// BetP .5, `binary_truth`, `not_enough_info`; never NULL), records the
/// change in the wave file and reports it, and the restore puts the recorded
/// stale columns back. So does a claim whose retracted real BBA sits beside
/// a live ingest template (the template owns no cache). Beside them, in the
/// same run, the claims the vacate is not for keep what they had: one that
/// never had a BBA (residue, SPEC §10.5), one whose only retracted row is the
/// ingest template, a compound whose every BBA is retracted (its belief is a
/// query over its leaves), and one whose last BBA was retracted but that
/// holds no cache (a vacuous value where there was none would tell readers
/// an unseen BBA exists). A claim with one retracted and one live BBA is
/// refolded, not vacated.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_whose_last_bba_was_retracted_is_vacated_recorded_and_restorable(pool: PgPool) {
    let db = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();
    let owner = agent(&pool).await;
    let other = agent(&pool).await;
    let f = frame(&pool).await;
    let binary = binary_frame(&pool).await;

    // The defect's shape: one BBA, retracted, the cache still on its frame.
    let lonely = claim(&pool, owner).await;
    bba(&pool, lonely, f, owner, 0.8).await;
    retract_from(&pool, lonely, owner).await;
    let lonely_before = set_sentinel(&pool, lonely, f, 0.0).await;

    // Never had a BBA: residue, not this vacate's to touch.
    let never = claim(&pool, owner).await;
    let never_before = set_sentinel(&pool, never, f, 0.01).await;

    // Its only (retracted) row is the ingest template: not cache-owning input.
    let template = claim(&pool, owner).await;
    template_bba(&pool, template, owner).await;
    retract_from(&pool, template, owner).await;
    let template_before = set_sentinel(&pool, template, f, 0.02).await;

    // A compound whose every BBA is retracted.
    let compound = claim(&pool, owner).await;
    let leaf = claim(&pool, owner).await;
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            valid_from) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'decomposes_to', \
                 now() - interval '1 day')",
    )
    .bind(compound)
    .bind(leaf)
    .execute(&pool)
    .await
    .expect("seed decomposes_to edge");
    bba(&pool, compound, f, owner, 0.8).await;
    retract_from(&pool, compound, owner).await;
    let compound_before = set_sentinel(&pool, compound, f, 0.03).await;

    // One BBA retracted, one live: refolded from the live one.
    let mixed = claim(&pool, owner).await;
    bba(&pool, mixed, f, owner, 0.8).await;
    bba(&pool, mixed, f, other, 0.7).await;
    retract_from(&pool, mixed, owner).await;
    let mixed_before = set_sentinel(&pool, mixed, f, 0.04).await;

    // Its last real BBA retracted, a live ingest template left: vacated.
    let with_template = claim(&pool, owner).await;
    bba(&pool, with_template, f, owner, 0.8).await;
    template_bba(&pool, with_template, other).await;
    retract_from(&pool, with_template, owner).await;
    let with_template_before = set_sentinel(&pool, with_template, f, 0.05).await;

    // Its last BBA retracted, but no cache: none is created.
    let uncached = claim(&pool, owner).await;
    bba(&pool, uncached, f, owner, 0.8).await;
    retract_from(&pool, uncached, owner).await;
    sqlx::query(
        "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL, \
                mass_on_empty = NULL, mass_on_missing = NULL, belief_frame_id = NULL, \
                classification = NULL \
          WHERE id = $1",
    )
    .bind(uncached)
    .execute(&pool)
    .await
    .expect("clear the cache");
    let uncached_before = cache(&pool, uncached).await;
    assert!(
        uncached_before.belief.is_none() && uncached_before.plausibility.is_none(),
        "PREMISE: the uncached claim holds a cache: {uncached_before:?}"
    );

    let wave = dir.join("wave.jsonl");
    let list = write_ids(
        &dir,
        &[
            lonely,
            never,
            template,
            compound,
            mixed,
            with_template,
            uncached,
        ],
    );
    let r = run(
        RECOMPUTE,
        &dir,
        &db,
        &["--input", s(&list), "--snapshot", s(&wave)],
    );
    r.ok("recompute --snapshot");

    let vacated = cache(&pool, lonely).await;
    assert_eq!(
        vacated,
        CacheColumns {
            belief: Some(0.0),
            plausibility: Some(1.0),
            pignistic_prob: Some(0.5),
            mass_on_empty: Some(0.0),
            mass_on_missing: Some(0.0),
            belief_frame_id: Some(binary),
            classification: Some("not_enough_info".to_string()),
        },
        "a claim whose last BBA was retracted kept its stale cache (was {lonely_before:?})"
    );
    assert_eq!(
        cache(&pool, with_template).await,
        vacated,
        "a claim whose last real BBA was retracted beside a live ingest template was not \
         vacated (was {with_template_before:?})"
    );
    assert_eq!(
        cache(&pool, uncached).await,
        uncached_before,
        "a claim with no cache was given one"
    );
    assert_eq!(
        cache(&pool, never).await,
        never_before,
        "residue was written"
    );
    assert_eq!(
        cache(&pool, template).await,
        template_before,
        "a claim whose only retracted row is the ingest template was written"
    );
    assert_eq!(
        cache(&pool, compound).await,
        compound_before,
        "a compound's cache was written"
    );
    let refolded = cache(&pool, mixed).await;
    assert_ne!(refolded, mixed_before, "the mixed claim was not refolded");
    // Its live BBA supports the claim, so the refold has belief; the vacuous
    // cache has none (a support-only BBA leaves Pl at 1, so Pl cannot tell).
    assert!(
        refolded.belief.is_some_and(|b| b > 0.0),
        "the mixed claim, which keeps a live BBA, was vacated: {refolded:?}"
    );
    assert_eq!(
        r.count("vacated"),
        2,
        "the run reports exactly the two vacated claims\nstdout: {}",
        r.stdout
    );

    let records = wave_records(&wave);
    let rec = records
        .iter()
        .find(|r| r.claim_id == lonely)
        .unwrap_or_else(|| panic!("no wave record for the vacated claim: {records:?}"));
    assert_eq!(rec.before, lonely_before, "`before` is not the stale cache");
    assert_eq!(rec.written, vacated, "`written` is not the vacuous cache");
    assert_eq!(
        records.len(),
        3,
        "one record each for the two vacated and the refolded claim: {records:?}"
    );

    let r = run(RESTORE, &dir, &db, &["--from", s(&wave)]);
    r.ok("restore --from");
    assert_eq!(
        cache(&pool, lonely).await,
        lonely_before,
        "the restore did not put the vacated claim's prior cache back"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
