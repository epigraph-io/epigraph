//! `epigraph-operator clear-belief-cache` (backlog b21671de), driven through
//! the real binary against a `#[sqlx::test]` database migrated 001 -> head, on
//! a REAL `NOSUPERUSER` maintenance login, and undone through the real
//! `restore_belief_cache` binary.
//!
//! The fixture is the shape the verb exists for: a public claim whose only
//! combine input is an edge-factor BBA from another group's private source,
//! carrying ruling R-80's vacuous cache. Left vacuous, every claim-wide
//! recompute keeps it vacuous; cleared to NULL, none writes it again.
//!
//! Pinned: the dry run writes nothing and no wave file; a wrong
//! `--confirm-count` writes nothing; `--apply` clears exactly the listed,
//! eligible claims to `clear_claim_belief`'s image (the frame id kept), holds
//! a non-vacuous cache under `--expect-vacuous` and a non-zero
//! `open_world_mass` always, reports missing and already-clear claims, exits
//! 3 when the list is not fully cleared, and records one wave line per
//! cleared claim; the cleared claim survives `recompute_claim_cached_belief`;
//! `restore_belief_cache --from` puts the before-image back by
//! compare-and-swap, and a second restore is a no-op.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::path::{Path, PathBuf};
use std::process::Command;

use epigraph_cli::belief_cache::{read_cache_columns, read_wave, CacheColumns};
use epigraph_db::visibility::Viewer;
use epigraph_db::{EdgeRepository, ScopedPool, SessionGucMode};
use epigraph_engine::derivation_scope::must_vacate_cache;
use epigraph_engine::edge_factor::{
    auto_wire_edge_if_epistemic, ensure_binary_frame, recompute_claim_cached_belief,
    write_vacuous_cache, EdgeFactorOutcome,
};
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const RESTORE: &str = env!("CARGO_BIN_EXE_restore_belief_cache");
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

    fn count(&self, key: &str) -> usize {
        self.stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("no `{key}:` line\n{}", self.show()))
            .trim()
            .parse()
            .expect("a count")
    }
}

fn operator(args: &[&str], dsn: &str) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// One `restore_belief_cache --from wave` run; `tag` names its two output
/// files (the default names carry the second, so two runs in one second clash).
fn restore(dir: &Path, url: &str, wave: &Path, tag: &str) -> Run {
    let outcomes = dir.join(format!("restore-{tag}.outcomes.jsonl"));
    let downstream = dir.join(format!("restore-{tag}.downstream.jsonl"));
    let out = Command::new(RESTORE)
        .env_clear()
        .current_dir(dir)
        .env("DATABASE_URL", url)
        .args(["--from", wave.to_str().unwrap()])
        .args(["--outcomes-out", outcomes.to_str().unwrap()])
        .args(["--downstream-out", downstream.to_str().unwrap()])
        .output()
        .expect("spawn restore_belief_cache");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("clear-belief-cache-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn ids_file(dir: &Path, ids: &[Uuid]) -> PathBuf {
    let p = dir.join(format!("claims-{}.txt", Uuid::new_v4().simple()));
    let body: String = ids.iter().map(|id| format!("{id}\n")).collect();
    std::fs::write(&p, format!("# listed claims\n{body}")).expect("write ids");
    p
}

async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("clear_cache_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    (role.clone(), format!("{scheme}://{role}:probe-only@{host}"))
}

/// The `operator.belief_cache_cleared` audit rows' `details`, oldest first.
async fn audit(pool: &PgPool) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'operator.belief_cache_cleared' ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

async fn drop_login(pool: &PgPool, role: &str) {
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(pool)
        .await
        .expect("drop role");
}

async fn cache(pool: &PgPool, id: Uuid) -> CacheColumns {
    read_cache_columns(pool, &[id])
        .await
        .expect("read cache")
        .remove(&id)
        .expect("claim exists")
}

fn cleared(frame: Option<Uuid>) -> CacheColumns {
    CacheColumns {
        belief: None,
        plausibility: None,
        pignistic_prob: None,
        mass_on_empty: None,
        mass_on_missing: None,
        belief_frame_id: frame,
        classification: None,
    }
}

fn is_vacuous(c: &CacheColumns) -> bool {
    (
        c.belief,
        c.plausibility,
        c.pignistic_prob,
        c.classification.as_deref(),
    ) == (Some(0.0), Some(1.0), Some(0.5), Some("not_enough_info"))
}

/// (belief_folded_at IS NULL, open_world_mass)
async fn side_columns(pool: &PgPool, id: Uuid) -> (bool, Option<f64>) {
    sqlx::query_as("SELECT belief_folded_at IS NULL, open_world_mass FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("side columns")
}

async fn claim(pool: &PgPool, author: Uuid, group: Uuid, visibility: &str, what: &str) -> Uuid {
    let content = format!("clear-belief-cache {what} {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, sha256($1::bytea), 0.6, $2, true, $3, $4) RETURNING id",
    )
    .bind(&content)
    .bind(author)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn believe(pool: &PgPool, id: Uuid, lo: f64, hi: f64) {
    sqlx::query(
        "UPDATE claims SET belief = $2, plausibility = $3, pignistic_prob = ($2 + $3) / 2 \
          WHERE id = $1",
    )
    .bind(id)
    .bind(lo)
    .bind(hi)
    .execute(pool)
    .await
    .expect("plant a cache");
}

struct World {
    author: Uuid,
    author_group: Uuid,
    linker: Uuid,
    linker_group: Uuid,
    linker_viewer: Viewer,
    scoped: ScopedPool,
    bypass: fixture::BypassViewer,
    _bypass_pool: ScopedPool,
}

async fn world(pool: &PgPool) -> World {
    let (bypass_pool, bypass) = fixture::bypass(pool).await;
    let public = fixture::public_viewer(pool).await;
    ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &public)
        .await
        .expect("binary_truth");
    let (author, author_group) = fixture::seed_agent_with_group(pool, "clear-author").await;
    let (linker, linker_group) = fixture::seed_agent_with_group(pool, "clear-linker").await;
    let linker_viewer = Viewer::resolve(pool, linker).await.expect("linker viewer");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        author,
        author_group,
        linker,
        linker_group,
        linker_viewer,
        scoped,
        bypass,
        _bypass_pool: bypass_pool,
    }
}

/// The R-80 shape: a public claim whose only combine input is an edge-factor
/// BBA from another group's private source, with the vacuous cache written
/// after that row was stored.
async fn blanked_public_claim(pool: &PgPool, w: &World) -> Uuid {
    let target = claim(pool, w.author, w.author_group, "public", "public target").await;
    let source = claim(pool, w.linker, w.linker_group, "group", "private source").await;
    // The source's interval only, as the edge wiring reads it.
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(source)
        .execute(pool)
        .await
        .expect("plant the source interval");
    let mut tx = w
        .scoped
        .begin_as(&w.linker_viewer)
        .await
        .expect("stamped app session");
    let up = EdgeRepository::create_symmetric_if_absent_oriented_conn(
        &mut tx,
        source,
        target,
        "corroborates",
        serde_json::json!({}),
    )
    .await
    .expect("write the edge as the linker");
    let outcome = auto_wire_edge_if_epistemic(
        &mut tx,
        &w.linker_viewer,
        true,
        up.edge_id,
        up.source_id,
        "claim",
        up.target_id,
        "claim",
        "corroborates",
        w.linker,
    )
    .await;
    tx.commit().await.expect("commit");
    assert_eq!(
        outcome,
        Some(EdgeFactorOutcome::Wired),
        "PREMISE: BBA materialized"
    );
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(
        write_vacuous_cache(&mut conn, &w.bypass, target)
            .await
            .expect("vacate"),
        "PREMISE: the R-80 vacate write took"
    );
    assert!(
        must_vacate_cache(&mut conn, &w.bypass, target)
            .await
            .expect("gate"),
        "PREMISE: a recompute would re-vacate this cache"
    );
    drop(conn);
    assert!(is_vacuous(&cache(pool, target).await), "PREMISE: blanked");
    target
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cleared_blank_survives_recompute_and_restore_undoes_it(pool: PgPool) {
    let w = world(&pool).await;
    let (login, dsn) = maintenance_login(&pool).await;
    let url = fixture::database_url_for(&pool).await;
    let dir = scratch_dir();

    let blank = blanked_public_claim(&pool, &w).await;
    let control = blanked_public_claim(&pool, &w).await;
    let believed = claim(&pool, w.author, w.author_group, "public", "believed").await;
    believe(&pool, believed, 0.5, 0.8).await;
    let bare = claim(&pool, w.author, w.author_group, "public", "never cached").await;
    let ghost = Uuid::new_v4();
    let blank_before = cache(&pool, blank).await;
    let believed_before = cache(&pool, believed).await;
    let list = ids_file(&dir, &[blank, believed, bare, ghost]);
    let list = list.to_str().unwrap();
    let wave = dir.join("clear-1.jsonl");
    let wave_s = wave.to_str().unwrap();

    // The dry run: every statement, rolled back; no wave file.
    let r = operator(
        &["clear-belief-cache", "--claims", list, "--expect-vacuous"],
        &dsn,
    );
    assert_eq!(r.code, 3, "held and missing claims exit 3:\n{}", r.show());
    assert_eq!(r.count("cleared"), 1, "{}", r.show());
    assert_eq!(r.count("held_not_vacuous"), 1, "{}", r.show());
    assert_eq!(r.count("already_clear"), 1, "{}", r.show());
    assert_eq!(r.count("missing"), 1, "{}", r.show());
    assert_eq!(r.count("held_open_world"), 0, "{}", r.show());
    assert!(
        r.stdout.contains(&format!("cleared {blank}")),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("DRY RUN: rolled back"), "{}", r.show());
    assert_eq!(
        cache(&pool, blank).await,
        blank_before,
        "the dry run wrote nothing"
    );
    assert!(!wave.exists(), "the dry run writes no wave file");

    // A count other than the dry run's: rolled back, nothing written.
    let r = operator(
        &[
            "clear-belief-cache",
            "--claims",
            list,
            "--expect-vacuous",
            "--apply",
            "--confirm-count",
            "2",
            "--wave-out",
            wave_s,
        ],
        &dsn,
    );
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("--confirm-count 2"), "{}", r.show());
    assert_eq!(cache(&pool, blank).await, blank_before, "nothing written");
    assert!(!wave.exists(), "no wave file for a refused run");
    assert!(
        audit(&pool).await.is_empty(),
        "neither the dry run nor a refused run writes an audit row"
    );

    // The apply.
    let r = operator(
        &[
            "clear-belief-cache",
            "--claims",
            list,
            "--expect-vacuous",
            "--apply",
            "--confirm-count",
            "1",
            "--wave-out",
            wave_s,
        ],
        &dsn,
    );
    assert_eq!(r.code, 3, "{}", r.show());
    assert_eq!(r.count("cleared"), 1, "{}", r.show());
    assert!(r.stdout.contains("APPLIED: committed"), "{}", r.show());
    assert_eq!(
        cache(&pool, blank).await,
        cleared(blank_before.belief_frame_id),
        "cleared exactly as clear_claim_belief clears (the frame id kept)"
    );
    assert!(
        blank_before.belief_frame_id.is_some(),
        "PREMISE: the frame id is set"
    );
    assert_eq!(
        side_columns(&pool, blank).await,
        (true, Some(0.0)),
        "belief_folded_at NULL (migration 415's trigger), open_world_mass 0"
    );
    assert_eq!(
        cache(&pool, believed).await,
        believed_before,
        "a non-vacuous cache is held under --expect-vacuous"
    );
    assert!(
        is_vacuous(&cache(&pool, control).await),
        "an unlisted claim is untouched"
    );

    // The wave file: one record, the locked before-image and the read-back.
    let recs = read_wave(std::io::BufReader::new(
        std::fs::File::open(&wave).expect("wave file"),
    ))
    .expect("parse wave");
    assert_eq!(recs.len(), 1, "one record per cleared claim");
    assert_eq!(recs[0].claim_id, blank);
    assert_eq!(recs[0].before, blank_before);
    assert_eq!(recs[0].written, cleared(blank_before.belief_frame_id));
    assert_eq!(recs[0].wave, "clear-belief-cache");
    let rows = audit(&pool).await;
    assert_eq!(rows.len(), 1, "one audit row per applied run: {rows:?}");
    assert_eq!(rows[0]["cleared"], serde_json::json!([blank]), "{rows:?}");
    assert_eq!(rows[0]["listed"], 4, "{rows:?}");
    assert_eq!(rows[0]["held_or_missing"].as_array().map(Vec::len), Some(2));

    // The cleared claim survives the claim-wide recompute; the control, left
    // vacuous, is re-vacated (the fixture does not heal on its own).
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(!must_vacate_cache(&mut conn, &w.bypass, blank)
        .await
        .unwrap());
    let wrote = recompute_claim_cached_belief(&mut conn, &w.bypass, blank)
        .await
        .expect("recompute");
    assert!(!wrote, "the recompute writes no cache on a cleared claim");
    recompute_claim_cached_belief(&mut conn, &w.bypass, control)
        .await
        .expect("recompute the control");
    assert!(must_vacate_cache(&mut conn, &w.bypass, control)
        .await
        .unwrap());
    drop(conn);
    assert_eq!(
        cache(&pool, blank).await,
        cleared(blank_before.belief_frame_id),
        "still NULL after the recompute"
    );
    assert!(
        is_vacuous(&cache(&pool, control).await),
        "control still blank"
    );

    // A second apply with the same wave file is refused before connecting.
    let r = operator(
        &[
            "clear-belief-cache",
            "--claims",
            list,
            "--apply",
            "--confirm-count",
            "0",
            "--wave-out",
            wave_s,
        ],
        &dsn,
    );
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("already exists"), "{}", r.show());

    // The undo: restore_belief_cache puts the before-image back by CAS.
    let r = restore(&dir, &url, &wave, "1");
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(r.count("restored"), 1, "{}", r.show());
    assert_eq!(
        cache(&pool, blank).await,
        blank_before,
        "before-image restored"
    );
    let r = restore(&dir, &url, &wave, "2");
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        r.count("already_restored"),
        1,
        "a second restore is a no-op"
    );
    assert_eq!(r.count("restored"), 0, "{}", r.show());

    drop_login(&pool, &login).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A non-zero `open_world_mass` is held (the restore could not put it back)
/// unless `--allow-open-world-loss`, which clears it and prints the lost
/// value; without `--expect-vacuous` any cache clears, a group-private one
/// included (the maintenance session reads and writes every listed row).
#[sqlx::test(migrations = "../../migrations")]
async fn open_world_mass_is_held_unless_allowed_and_any_cache_clears(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "clear-owm").await;
    let (login, dsn) = maintenance_login(&pool).await;
    let dir = scratch_dir();

    let open = claim(&pool, author, group, "public", "open world").await;
    believe(&pool, open, 0.2, 0.7).await;
    sqlx::query("UPDATE claims SET open_world_mass = 0.1 WHERE id = $1")
        .bind(open)
        .execute(&pool)
        .await
        .expect("open-world mass");
    let plain = claim(&pool, author, group, "public", "plain").await;
    believe(&pool, plain, 0.4, 0.9).await;
    let private = claim(&pool, author, group, "group", "group-private").await;
    believe(&pool, private, 0.3, 0.6).await;
    let open_before = cache(&pool, open).await;
    let plain_before = cache(&pool, plain).await;
    let private_before = cache(&pool, private).await;
    let list = ids_file(&dir, &[open, plain, private]);
    let wave = dir.join("clear-2.jsonl");

    let r = operator(
        &[
            "clear-belief-cache",
            "--claims",
            list.to_str().unwrap(),
            "--apply",
            "--confirm-count",
            "2",
            "--wave-out",
            wave.to_str().unwrap(),
        ],
        &dsn,
    );
    assert_eq!(r.code, 3, "a held claim exits 3:\n{}", r.show());
    assert_eq!(r.count("held_open_world"), 1, "{}", r.show());
    assert_eq!(r.count("cleared"), 2, "{}", r.show());
    assert_eq!(r.count("open_world_lost"), 0, "{}", r.show());
    assert_eq!(cache(&pool, open).await, open_before, "held: untouched");
    assert_eq!(side_columns(&pool, open).await.1, Some(0.1));
    assert_eq!(
        cache(&pool, plain).await,
        cleared(plain_before.belief_frame_id),
        "without --expect-vacuous any cache is cleared"
    );
    assert_eq!(
        cache(&pool, private).await,
        cleared(private_before.belief_frame_id),
        "a group-private claim is cleared too"
    );
    let recs = read_wave(std::io::BufReader::new(
        std::fs::File::open(&wave).expect("wave file"),
    ))
    .expect("parse wave");
    assert_eq!(
        recs.iter().map(|r| r.claim_id).collect::<Vec<_>>(),
        vec![plain, private]
    );

    // The override: cleared, open_world_mass zeroed, the lost value printed.
    let only_open = ids_file(&dir, &[open]);
    let wave3 = dir.join("clear-3.jsonl");
    let r = operator(
        &[
            "clear-belief-cache",
            "--claims",
            only_open.to_str().unwrap(),
            "--allow-open-world-loss",
            "--apply",
            "--confirm-count",
            "1",
            "--wave-out",
            wave3.to_str().unwrap(),
        ],
        &dsn,
    );
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(r.count("cleared"), 1, "{}", r.show());
    assert_eq!(r.count("open_world_lost"), 1, "{}", r.show());
    assert!(
        r.stdout.contains(&format!("open_world_lost {open} 0.1")),
        "the lost value is printed:\n{}",
        r.show()
    );
    assert!(
        r.stdout.contains("NOTE: the restore does not put back"),
        "{}",
        r.show()
    );
    assert_eq!(
        cache(&pool, open).await,
        cleared(open_before.belief_frame_id)
    );
    assert_eq!(side_columns(&pool, open).await.1, Some(0.0), "zeroed");

    drop_login(&pool, &login).await;
    let _ = std::fs::remove_dir_all(&dir);
}
