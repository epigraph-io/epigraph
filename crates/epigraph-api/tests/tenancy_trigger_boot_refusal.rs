#![cfg(feature = "db")]
//! `AppState::assert_tenancy_triggers_armed`: a database at head boots, and a
//! marker-gated tier refuses a database whose triggers were removed while its
//! migration's functions are still installed, but not one that never ran (or
//! reverted) that migration.
//!
//! # These cases come in threes, and the third is the point
//!
//! A required-set entry is easy to get wrong in the direction of refusing a
//! database that is legitimately behind — which is the outage the staged design
//! exists to prevent, not a safe default. So, per tier:
//!
//! 1. a database at head boots (over-refusal is silent and total);
//! 2. trigger dropped, the migration's function still present → refuses;
//! 3. trigger AND function dropped → boots.
//!
//! Case 3 is what discriminates a marker-gated tier from an unconditional
//! entry. An unconditional entry in `TENANCY_TRIGGERS_070` passes cases 1 and 2
//! and fails case 3.
//!
//! The 089 and 173 tiers (finding `F-089-G`: the harvester tables' stamping
//! triggers) were pinned here until migration 354 dropped those tables; a
//! database below 354 still boots on this binary
//! ([`a_database_below_354_boots`]).

use epigraph_api::{ApiConfig, AppState};
use sqlx::PgPool;

/// Positive direction. A fix that refuses every database passes any negative
/// test, so this one runs first.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_at_head_boots(pool: PgPool) {
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "a database migrated to head must boot"
    );
}

/// A database put back below 354 by `docs/runbooks/354-undo.sql` (its
/// harvester tables, their triggers and the 089 and 173 stamping functions
/// recreated, EMPTY) still boots on this binary, which no longer requires those
/// triggers. (The deploy order is migrate first: this binary must not serve a
/// database below 354 that holds harvester rows, see 354's header.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_below_354_boots(pool: PgPool) {
    // 517 re-states three functions of 503, and 503 476's merge functions, so
    // their undos run first of all.
    // 545 edits bodies of 516, 482 and 479, and 544 re-states 482's: theirs first.
    undo(&pool, "../../docs/runbooks/570-undo.sql").await;
    undo(&pool, "../../docs/runbooks/569-undo.sql").await;
    undo(&pool, "../../docs/runbooks/545-undo.sql").await;
    undo(&pool, "../../docs/runbooks/544-undo.sql").await;
    undo(&pool, "../../docs/runbooks/517-undo.sql").await;
    // 516 re-states 455's narrowing and calls 476's functions, so its undo runs
    // before theirs.
    let undo_516 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/516-undo.sql"),
    )
    .expect("516-undo.sql");
    sqlx::raw_sql(&undo_516)
        .execute(&pool)
        .await
        .expect("the 516 undo applies at head");
    // 503 re-states 476's merge functions, so its undo runs next.
    undo(&pool, "../../docs/runbooks/503-undo.sql").await;
    // 554 re-states 484's attach trigger, so its undo runs next.
    let undo_554 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/554-undo.sql"),
    )
    .expect("554-undo.sql");
    sqlx::raw_sql(&undo_554)
        .execute(&pool)
        .await
        .expect("the 554 undo applies at head");
    // 484 re-states 479's attach trigger, so its undo runs next.
    let undo_484 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/484-undo.sql"),
    )
    .expect("484-undo.sql");
    sqlx::raw_sql(&undo_484)
        .execute(&pool)
        .await
        .expect("the 484 undo applies at head");
    // 479 re-states 456's share, so its undo runs next.
    let undo_479 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/479-undo.sql"),
    )
    .expect("479-undo.sql");
    sqlx::raw_sql(&undo_479)
        .execute(&pool)
        .await
        .expect("the 479 undo applies at head");
    // 476 re-states 406's paper step, so its undo runs next.
    let undo_476 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/476-undo.sql"),
    )
    .expect("476-undo.sql");
    sqlx::raw_sql(&undo_476)
        .execute(&pool)
        .await
        .expect("the 476 undo applies at head");
    // 456 re-states 455's share, so its undo runs next.
    let undo_456 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/456-undo.sql"),
    )
    .expect("456-undo.sql");
    sqlx::raw_sql(&undo_456)
        .execute(&pool)
        .await
        .expect("the 456 undo applies next");
    // 546 re-states 491's propagation, reads columns of 472 and 426, and reads
    // the hold 482's undo removes, so its undo runs before theirs.
    undo(&pool, "../../docs/runbooks/546-undo.sql").await;
    // 482 re-states 413's edge tenancy and 455's publicize, so its undo runs
    // before theirs (its runbook's ORDER note).
    let undo_482 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/482-undo.sql"),
    )
    .expect("482-undo.sql");
    sqlx::raw_sql(&undo_482)
        .execute(&pool)
        .await
        .expect("the 482 undo applies at head");
    // 455 re-states 430's share, 413's publicize and 396's narrow, so its undo
    // runs before theirs (its runbook's ORDER note).
    let undo_455 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/455-undo.sql"),
    )
    .expect("455-undo.sql");
    sqlx::raw_sql(&undo_455)
        .execute(&pool)
        .await
        .expect("the 455 undo applies next");
    // 430 re-states 406's share (and 253's legacy re-own), and 406's undo
    // refuses a share body that is not 406's, so 430's undo runs next (its
    // runbook's ORDER note).
    let undo_430 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/430-undo.sql"),
    )
    .expect("430-undo.sql");
    sqlx::raw_sql(&undo_430)
        .execute(&pool)
        .await
        .expect("the 430 undo applies next");
    // 494 re-states 426's stamp, 472's record oracle and 475's principal rule,
    // so its undo runs before theirs.
    undo(&pool, "../../docs/runbooks/494-undo.sql").await;
    // 475 re-states 406's and 368's edge followers, and its triggers name columns
    // that 405's undo drops, so its undo runs before theirs and 470's.
    undo(&pool, "../../docs/runbooks/475-undo.sql").await;
    // 472 re-states 426's oracle and 421's (the analysis arms), whose bodies
    // their undos check, so its undo runs before both.
    undo(&pool, "../../docs/runbooks/472-undo.sql").await;
    // 470's follow triggers name columns that 426's and 405's undos drop, so
    // 470's undo runs before theirs.
    undo(&pool, "../../docs/runbooks/470-undo.sql").await;
    // 426 re-states 405's `epigraph_node_tenancy` (the experiment arms),
    // whose body 405's undo checks, so its undo runs before 405's.
    let undo_426 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/426-undo.sql"),
    )
    .expect("426-undo.sql");
    sqlx::raw_sql(&undo_426)
        .execute(&pool)
        .await
        .expect("the 426 undo applies at head");
    // 457's INSERT trigger on `provenance_log` reads a column 421's undo
    // drops, so 457's undo runs before it.
    let undo_457 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/457-undo.sql"),
    )
    .expect("457-undo.sql");
    sqlx::raw_sql(&undo_457)
        .execute(&pool)
        .await
        .expect("the 457 undo applies at head");
    // 519 re-states 421's append-only rule and adds a trigger on it, so its undo
    // runs before 421's.
    undo(&pool, "../../docs/runbooks/519-undo.sql").await;
    // 421's `agents` follow trigger names 405's `scope_group_id`, which 405's
    // undo drops, so 421's undo runs first (its runbook's ORDER note).
    let undo_421 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/421-undo.sql"),
    )
    .expect("421-undo.sql");
    sqlx::raw_sql(&undo_421)
        .execute(&pool)
        .await
        .expect("the 421 undo applies at head");
    // 449's `evidence_embeddings` references 420's `embedding_spaces`, which
    // 420's undo drops, so 449's undo runs first.
    let undo_449 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    sqlx::raw_sql(&undo_449)
        .execute(&pool)
        .await
        .expect("the 449 undo applies at head");
    // 491 re-states 420's propagation, whose body 420's undo checks, so its
    // undo runs first.
    undo(&pool, "../../docs/runbooks/491-undo.sql").await;
    // 420 re-states 405's propagation (the vector store in its derived
    // list), whose body 405's undo checks, so its undo runs first.
    let undo_420 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/420-undo.sql"),
    )
    .expect("420-undo.sql");
    sqlx::raw_sql(&undo_420)
        .execute(&pool)
        .await
        .expect("the 420 undo applies at head");
    // 370 re-states two of 354's bodies, so its undo runs first. 413
    // re-states publicize again (the source-owned edge rule) and is the newest,
    // so its undo runs before 406's.
    let undo_413 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/413-undo.sql"),
    )
    .expect("413-undo.sql");
    sqlx::raw_sql(&undo_413)
        .execute(&pool)
        .await
        .expect("the 413 undo applies at head");
    // 406 re-states 370's publicize and share (the paper step), whose bodies
    // 370's undo checks, so its undo runs before 370's.
    let undo_406 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/406-undo.sql"),
    )
    .expect("406-undo.sql");
    sqlx::raw_sql(&undo_406)
        .execute(&pool)
        .await
        .expect("the 406 undo applies at head");
    // 405 re-states 354's propagation (the agent arm), so its undo runs
    // before 354's.
    let undo_405 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/405-undo.sql"),
    )
    .expect("405-undo.sql");
    sqlx::raw_sql(&undo_405)
        .execute(&pool)
        .await
        .expect("the 405 undo applies at head");
    let undo_370 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/370-undo.sql"),
    )
    .expect("370-undo.sql");
    sqlx::raw_sql(&undo_370)
        .execute(&pool)
        .await
        .expect("the 370 undo applies at head");
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/354-undo.sql"),
    )
    .expect("354-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the 354 undo applies at head");
    let harvester: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relname LIKE 'harvester\\_%'",
    )
    .fetch_one(&pool)
    .await
    .expect("harvester triggers");
    assert!(
        harvester > 0,
        "PREMISE: the undo recreated the harvester triggers"
    );

    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "a database below 354 must boot on a binary built with 354"
    );
}

/// Run one documented undo runbook on `pool`. Callers spell its whole path, so
/// CI's affected-target scan sees which runbooks this target reads, not all.
async fn undo(pool: &PgPool, path: &str) {
    let sql = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"));
    sqlx::raw_sql(&sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("run {path}: {e}"));
}

// ---------------------------------------------------------------------------
// Migration 210's tier: the Atlas map tables' root triggers and the three
// staleness triggers
// ---------------------------------------------------------------------------
//
// A dropped or disabled staleness trigger errors nowhere: a row leaves a map's
// readable set, no epoch moves, and a stored map keeps reporting itself
// current. 210 has three functions, and any one present means 210 ran. 452
// replaces the triggers and drops those functions, so this tier guards a
// database between the two: each test undoes 452 first.

/// 210's staleness triggers. Spelled here rather than imported: the constants
/// under test are private to `state.rs`, and a test that shares its subject's
/// spelling cannot detect a typo in it.
const STALE_TRIGGERS_210: &[(&str, &str)] = &[
    ("claims", "claims_atlas_map_stale"),
    ("edges", "edges_atlas_map_stale"),
    ("evidence", "evidence_atlas_map_stale"),
];

/// Dropped 210 staleness triggers are refused, each one named, even with one
/// of 210's three functions dropped alongside.
#[sqlx::test(migrations = "../../migrations")]
async fn dropped_210_staleness_triggers_are_refused(pool: PgPool) {
    undo(&pool, "../../docs/runbooks/452-undo.sql").await;
    for (rel, tg) in STALE_TRIGGERS_210 {
        sqlx::query(&format!("DROP TRIGGER {tg} ON public.{rel}"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("drop 210 trigger {tg}: {e}"));
    }
    sqlx::query("DROP FUNCTION public.epigraph_atlas_map_stale()")
        .execute(&pool)
        .await
        .expect("drop one 210 function");

    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 210 without its staleness triggers must not serve")
        .to_string();
    for (rel, tg) in STALE_TRIGGERS_210 {
        assert!(
            msg.contains(&format!("{rel}.{tg}")),
            "the refusal must name {rel}.{tg}; got: {msg}"
        );
    }
}

/// A disabled staleness trigger is refused too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_disabled_210_staleness_trigger_is_refused(pool: PgPool) {
    undo(&pool, "../../docs/runbooks/452-undo.sql").await;
    sqlx::query("ALTER TABLE public.claims DISABLE TRIGGER claims_atlas_map_stale")
        .execute(&pool)
        .await
        .expect("disable");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a disabled staleness trigger must not serve")
        .to_string();
    assert!(
        msg.contains("claims.claims_atlas_map_stale"),
        "the refusal must name the disabled trigger; got: {msg}"
    );
}

/// The discriminator: a database with 210 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_210_undone_still_boots(pool: PgPool) {
    undo(&pool, "../../docs/runbooks/452-undo.sql").await;
    undo(&pool, "../../docs/runbooks/210-undo.sql").await;
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "210's triggers must be required only where one of 210's functions says 210 ran"
    );
}

// ---------------------------------------------------------------------------
// Migration 240's tier: a workflow's runs take, and follow, its tenancy
// ---------------------------------------------------------------------------
//
// A dropped follow trigger errors nowhere: a workflow is narrowed and its
// recorded runs stay readable to its old readers. 240 has three functions,
// and any one present means 240 ran.

/// 240's triggers, spelled here for the same reason as [`STALE_TRIGGERS_210`].
const TRIGGERS_240: &[(&str, &str)] = &[
    (
        "behavioral_executions",
        "behavioral_executions_inherit_tenancy",
    ),
    (
        "workflows",
        "workflows_behavioral_executions_inherit_tenancy",
    ),
    ("claims", "claims_behavioral_executions_inherit_tenancy"),
];

/// Dropped 240 triggers are refused, each one named, even with one of 240's
/// three functions dropped alongside.
#[sqlx::test(migrations = "../../migrations")]
async fn dropped_240_triggers_are_refused(pool: PgPool) {
    for (rel, tg) in TRIGGERS_240 {
        sqlx::query(&format!("DROP TRIGGER {tg} ON public.{rel}"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("drop 240 trigger {tg}: {e}"));
    }
    sqlx::query("DROP FUNCTION public.epigraph_claim_behavioral_executions_follow()")
        .execute(&pool)
        .await
        .expect("drop one 240 function");

    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 240 without its tenancy triggers must not serve")
        .to_string();
    for (rel, tg) in TRIGGERS_240 {
        assert!(
            msg.contains(&format!("{rel}.{tg}")),
            "the refusal must name {rel}.{tg}; got: {msg}"
        );
    }
}

/// The discriminator: a database with 240 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_240_undone_still_boots(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/240-undo.sql"),
    )
    .expect("240-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 240's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "240's triggers must be required only where one of 240's functions says 240 ran"
    );
}

// ---------------------------------------------------------------------------
// Migration 368's tier: a workflow row's own edges follow its re-tenant
// ---------------------------------------------------------------------------
//
// A dropped re-meet trigger errors nowhere: a workflow is moved or narrowed
// and the edges that name it stay readable to its old readers.

/// Dropped, with its function still installed: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_368_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER workflows_edges_inherit_tenancy ON public.workflows")
        .execute(&pool)
        .await
        .expect("drop the 368 trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 368 without its re-meet trigger must not serve")
        .to_string();
    assert!(
        msg.contains("workflows.workflows_edges_inherit_tenancy"),
        "the refusal must name workflows.workflows_edges_inherit_tenancy; got: {msg}"
    );
}

/// Disabled (present, `tgenabled = 'D'`): refused by the enabled-ness check,
/// which the trigger's `%_inherit_tenancy` name puts it under.
#[sqlx::test(migrations = "../../migrations")]
async fn a_disabled_368_trigger_is_refused(pool: PgPool) {
    sqlx::query("ALTER TABLE public.workflows DISABLE TRIGGER workflows_edges_inherit_tenancy")
        .execute(&pool)
        .await
        .expect("disable the 368 trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a disabled 368 trigger must not serve")
        .to_string();
    assert!(
        msg.contains("workflows_edges_inherit_tenancy"),
        "the refusal must name workflows_edges_inherit_tenancy; got: {msg}"
    );
}

/// The discriminator: a database with 368 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_368_undone_still_boots(pool: PgPool) {
    // 475 re-states 368's follower, so its undo runs after 517's, 516's, 503's,
    // 554's, 484's, 479's and 476's.
    // 545 edits bodies of 516, 482 and 479, and 544 re-states 482's: theirs first.
    undo(&pool, "../../docs/runbooks/570-undo.sql").await;
    undo(&pool, "../../docs/runbooks/569-undo.sql").await;
    undo(&pool, "../../docs/runbooks/545-undo.sql").await;
    undo(&pool, "../../docs/runbooks/544-undo.sql").await;
    undo(&pool, "../../docs/runbooks/517-undo.sql").await;
    undo(&pool, "../../docs/runbooks/516-undo.sql").await;
    undo(&pool, "../../docs/runbooks/503-undo.sql").await;
    undo(&pool, "../../docs/runbooks/554-undo.sql").await;
    undo(&pool, "../../docs/runbooks/484-undo.sql").await;
    undo(&pool, "../../docs/runbooks/479-undo.sql").await;
    undo(&pool, "../../docs/runbooks/476-undo.sql").await;
    undo(&pool, "../../docs/runbooks/475-undo.sql").await;
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/368-undo.sql"),
    )
    .expect("368-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 368's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "368's trigger must be required only where 368's function says 368 ran"
    );
}

// ── migration 420: the per-space vector store's tenancy triggers ──────────
//
// A dropped inherit trigger errors nowhere: a vector row keeps the tenancy its
// writer declared instead of its claim's.

/// Dropped, with 420's row guard still installed: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_420_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER claim_embeddings_inherit_tenancy ON public.claim_embeddings")
        .execute(&pool)
        .await
        .expect("drop the 420 inherit trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 420 without its inherit trigger must not serve")
        .to_string();
    assert!(
        msg.contains("claim_embeddings.claim_embeddings_inherit_tenancy"),
        "the refusal must name claim_embeddings.claim_embeddings_inherit_tenancy; got: {msg}"
    );
}

/// The discriminator: a database with 420 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_420_undone_still_boots(pool: PgPool) {
    // 546 re-states 491's propagation and reads columns of 472 and 426, so its
    // undo runs before theirs.
    undo(&pool, "../../docs/runbooks/546-undo.sql").await;
    // 491 re-states 420's `epigraph_propagate_tenancy`, so its undo runs first.
    undo(&pool, "../../docs/runbooks/491-undo.sql").await;
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/420-undo.sql"),
    )
    .expect("420-undo.sql");
    // 449's `evidence_embeddings` references 420's `embedding_spaces`, which
    // 420's undo drops, so 449's undo runs first.
    let undo_449 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    sqlx::raw_sql(&undo_449)
        .execute(&pool)
        .await
        .expect("the 449 undo applies at head");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 420's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "420's triggers must be required only where 420's guard says 420 ran"
    );
}

// ── migration 421: the provenance ledger's tenancy triggers ───────────────
//
// A dropped follow arm errors nowhere: the provenance of a narrowed record,
// patch payloads included, stays readable to the record's old readers.

/// Dropped, with 421's functions still installed: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_421_follow_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER claims_provenance_log_inherit_tenancy ON public.claims")
        .execute(&pool)
        .await
        .expect("drop the 421 claims follow trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 421 without its claims follow trigger must not serve")
        .to_string();
    assert!(
        msg.contains("claims.claims_provenance_log_inherit_tenancy"),
        "the refusal must name claims.claims_provenance_log_inherit_tenancy; got: {msg}"
    );
}

/// The discriminator: a database with 421 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_421_undone_still_boots(pool: PgPool) {
    // 544's trigger on `analyses` names columns 472's undo drops, so 545's and
    // 544's undos run first.
    undo(&pool, "../../docs/runbooks/570-undo.sql").await;
    undo(&pool, "../../docs/runbooks/569-undo.sql").await;
    undo(&pool, "../../docs/runbooks/545-undo.sql").await;
    undo(&pool, "../../docs/runbooks/544-undo.sql").await;
    // 494's undo, then 472's: each re-states an oracle this one restores or drops.
    undo(&pool, "../../docs/runbooks/494-undo.sql").await;
    // 546 re-states 491's propagation and reads columns of 472 and 426, so its
    // undo runs before theirs.
    undo(&pool, "../../docs/runbooks/546-undo.sql").await;
    undo(&pool, "../../docs/runbooks/472-undo.sql").await;
    // 519 re-states 421's append-only rule and adds a trigger on it, so its undo
    // runs before 421's.
    undo(&pool, "../../docs/runbooks/519-undo.sql").await;
    // 457's undo first: 421's refuses while 457's trigger is there.
    let undo_457 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/457-undo.sql"),
    )
    .expect("457-undo.sql");
    sqlx::raw_sql(&undo_457)
        .execute(&pool)
        .await
        .expect("the 457 undo applies at head");
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/421-undo.sql"),
    )
    .expect("421-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 421's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "421's triggers must be required only where 421's functions say 421 ran"
    );
}

// ── migration 426: the experiment family's tenancy triggers ───────────────
//
// A dropped follow errors nowhere: the protocol and measurements of a
// narrowed hypothesis stay readable to the hypothesis's old readers.

/// Dropped, with 426's functions still installed: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_426_follow_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER claims_experiments_inherit_tenancy ON public.claims")
        .execute(&pool)
        .await
        .expect("drop the 426 claims follow trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 426 without its claims follow trigger must not serve")
        .to_string();
    assert!(
        msg.contains("claims.claims_experiments_inherit_tenancy"),
        "the refusal must name claims.claims_experiments_inherit_tenancy; got: {msg}"
    );
}

/// The discriminator: a database with 426 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_426_undone_still_boots(pool: PgPool) {
    // 545's and 544's undos first: 544's trigger on `analyses` names columns
    // 472's undo drops.
    undo(&pool, "../../docs/runbooks/570-undo.sql").await;
    undo(&pool, "../../docs/runbooks/569-undo.sql").await;
    undo(&pool, "../../docs/runbooks/545-undo.sql").await;
    undo(&pool, "../../docs/runbooks/544-undo.sql").await;
    // 494's undo first: it re-states a body that 472's and this one restore.
    undo(&pool, "../../docs/runbooks/494-undo.sql").await;
    // 546 re-states 491's propagation and reads columns of 472 and 426, so its
    // undo runs before theirs.
    undo(&pool, "../../docs/runbooks/546-undo.sql").await;
    // Then 472's: it re-states an oracle this one restores or drops. Then
    // 470's, whose follow triggers name columns this one drops.
    undo(&pool, "../../docs/runbooks/472-undo.sql").await;
    // 470's refuses while 475 stands, and 475's while 476 does, whose functions 479 and
    // 516 call and 503 re-states, as 517 does 503's; 479's refuses while 484 does,
    // and 484's while 554 does.
    // 545 edits bodies of 516, 482 and 479, and 544 re-states 482's: theirs first.
    undo(&pool, "../../docs/runbooks/517-undo.sql").await;
    undo(&pool, "../../docs/runbooks/516-undo.sql").await;
    undo(&pool, "../../docs/runbooks/503-undo.sql").await;
    undo(&pool, "../../docs/runbooks/554-undo.sql").await;
    undo(&pool, "../../docs/runbooks/484-undo.sql").await;
    undo(&pool, "../../docs/runbooks/479-undo.sql").await;
    undo(&pool, "../../docs/runbooks/476-undo.sql").await;
    undo(&pool, "../../docs/runbooks/475-undo.sql").await;
    undo(&pool, "../../docs/runbooks/470-undo.sql").await;
    undo(&pool, "../../docs/runbooks/426-undo.sql").await;
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "426's triggers must be required only where 426's functions say 426 ran"
    );
}

// ── migration 449: the evidence vector store's tenancy triggers ───────────
//
// A dropped follow trigger errors nowhere: the vectors of narrowed evidence
// stay readable to its old readers.

/// Either trigger dropped, with 449's functions still installed: refused, and
/// named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_449_trigger_is_refused(pool: PgPool) {
    for (table, trigger) in [
        ("evidence", "evidence_evidence_embeddings_inherit_tenancy"),
        ("evidence_embeddings", "evidence_embeddings_inherit_tenancy"),
    ] {
        sqlx::query(&format!("DROP TRIGGER {trigger} ON public.{table}"))
            .execute(&pool)
            .await
            .expect("drop the 449 trigger");
        let msg = AppState::with_db(pool.clone(), ApiConfig::default())
            .assert_tenancy_triggers_armed()
            .await
            .expect_err("a database at 449 without its tenancy trigger must not serve")
            .to_string();
        assert!(
            msg.contains(&format!("{table}.{trigger}")),
            "the refusal must name {table}.{trigger}; got: {msg}"
        );
    }
}

/// The discriminator: a database with 449 undone by its documented runbook is
/// behind, not broken, and boots. The log names the missing table, because the
/// seal that needs it answers only "a database error occurred".
#[tracing_test::traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_449_undone_still_boots(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 449's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(
        state.assert_tenancy_triggers_armed().await.is_ok(),
        "449's triggers must be required only where 449's functions say 449 ran"
    );
    assert!(
        logs_contain("table missing: migration 449 has not run here"),
        "the boot check names the table the seal will fail on"
    );
}

// ── migration 452: the readable-set epoch triggers ────────────────────────
//
// A dropped or disabled one errors nowhere: a row leaves a readable set, no
// epoch moves, and a stored aggregate that counts it goes on being served.

/// 452's epoch triggers, spelled here for the same reason as
/// [`STALE_TRIGGERS_210`].
const EPOCH_TRIGGERS_452: &[(&str, &str)] = &[
    ("claims", "claims_audience_narrowed"),
    ("edges", "edges_audience_narrowed"),
    ("claims", "claims_audience_shifted"),
    ("edges", "edges_audience_shifted"),
    ("evidence", "evidence_audience_shifted"),
];

/// Each of the five, dropped alone and disabled alone, is refused by name.
#[sqlx::test(migrations = "../../migrations")]
async fn each_dropped_or_disabled_452_trigger_is_refused(pool: PgPool) {
    let state = AppState::with_db(pool.clone(), ApiConfig::default());
    for (rel, tg) in EPOCH_TRIGGERS_452 {
        let refused = |what: &'static str| {
            let state = &state;
            async move {
                let msg = state
                    .assert_tenancy_triggers_armed()
                    .await
                    .expect_err("a database at 452 without an epoch trigger must not serve")
                    .to_string();
                assert!(
                    msg.contains(&format!("{rel}.{tg}")),
                    "{what}: the refusal must name {rel}.{tg}; got: {msg}"
                );
            }
        };
        let run = |sql: String| {
            let pool = pool.clone();
            async move {
                sqlx::raw_sql(&sql)
                    .execute(&pool)
                    .await
                    .unwrap_or_else(|e| panic!("{sql}: {e}"));
            }
        };
        run(format!("ALTER TABLE public.{rel} DISABLE TRIGGER {tg}")).await;
        refused("disabled").await;
        run(format!("ALTER TABLE public.{rel} ENABLE TRIGGER {tg}")).await;

        let def: String = sqlx::query_scalar(
            "SELECT pg_get_triggerdef(oid) FROM pg_trigger \
              WHERE tgname = $1 AND tgrelid = $2::regclass",
        )
        .bind(tg)
        .bind(format!("public.{rel}"))
        .fetch_one(&pool)
        .await
        .expect("trigger definition");
        run(format!("DROP TRIGGER {tg} ON public.{rel}")).await;
        refused("dropped").await;
        run(def).await;
        state
            .assert_tenancy_triggers_armed()
            .await
            .expect("restored, the database boots again");
    }
}

/// The discriminator: a database with 452 undone by its documented runbook is
/// back at 210's tier, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_452_undone_still_boots(pool: PgPool) {
    undo(&pool, "../../docs/runbooks/452-undo.sql").await;
    let state = AppState::with_db(pool, ApiConfig::default());
    state
        .assert_tenancy_triggers_armed()
        .await
        .expect("452's triggers must be required only where one of 452's functions says it ran");
}

// ── migration 457: the recorder of a payload row's written tenancy ────────
//
// Dropped or disabled, it errors nowhere: rows written meanwhile have no
// recorded tenancy, and it cannot be computed later.

/// Dropped, with 457's function still installed: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_457_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER provenance_log_record_written_tenancy ON public.provenance_log")
        .execute(&pool)
        .await
        .expect("drop the 457 trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 457 without its trigger must not serve")
        .to_string();
    assert!(
        msg.contains("MISSING: provenance_log.provenance_log_record_written_tenancy"),
        "the refusal must name the missing trigger; got: {msg}"
    );
}

/// Disabled: refused, and named as disabled rather than missing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_disabled_457_trigger_is_refused(pool: PgPool) {
    sqlx::query(
        "ALTER TABLE public.provenance_log \
         DISABLE TRIGGER provenance_log_record_written_tenancy",
    )
    .execute(&pool)
    .await
    .expect("disable the 457 trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database whose 457 trigger is disabled must not serve")
        .to_string();
    assert!(
        msg.contains("provenance_log.provenance_log_record_written_tenancy=D"),
        "the refusal must name the disabled trigger; got: {msg}"
    );
}

/// The binary deployed before the migration: a database that has not reached
/// 457 is behind, not broken, and boots.
#[sqlx::test(migrations = false)]
async fn a_database_below_457_boots(pool: PgPool) {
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
    let state = AppState::with_db(pool, ApiConfig::default());
    state
        .assert_tenancy_triggers_armed()
        .await
        .expect("457's trigger must be required only where 457 ran");
}

/// The discriminator: a database with 457 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_457_undone_still_boots(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/457-undo.sql"),
    )
    .expect("457-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 457's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    state
        .assert_tenancy_triggers_armed()
        .await
        .expect("457's trigger must be required only where 457's function says 457 ran");
}

// ── migration 471: a resolution claim follows the claims it names ─────────

/// Dropped, with 471's functions still installed: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_471_trigger_is_refused(pool: PgPool) {
    let state = AppState::with_db(pool.clone(), ApiConfig::default());
    for (table, trigger) in [
        ("claims", "claims_resolutions_follow"),
        ("claims", "claims_resolution_width_guard"),
        ("claims", "claims_resolution_not_retired"),
        ("challenges", "challenges_resolution_withdrawn"),
        ("claim_encryption", "claim_encryption_scrubs_resolutions"),
    ] {
        state
            .assert_tenancy_triggers_armed()
            .await
            .expect("CONTROL: armed before the drop");
        let mut tx = pool.begin().await.expect("begin");
        let def: String =
            sqlx::query_scalar("SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = $1")
                .bind(trigger)
                .fetch_one(&mut *tx)
                .await
                .expect("the trigger's definition");
        sqlx::query(&format!("DROP TRIGGER {trigger} ON public.{table}"))
            .execute(&mut *tx)
            .await
            .expect("drop it");
        tx.commit().await.expect("commit");
        let msg = state
            .assert_tenancy_triggers_armed()
            .await
            .expect_err("a database at 471 without this trigger must not serve")
            .to_string();
        assert!(msg.contains(&format!("{table}.{trigger}")), "{msg}");
        sqlx::query(&def).execute(&pool).await.expect("restore it");
    }
}

/// The discriminator: a database with 471 undone is behind, not broken.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_471_undone_still_boots(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/471-undo.sql"),
    )
    .expect("471-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("run 471's undo");
    let state = AppState::with_db(pool, ApiConfig::default());
    assert!(state.assert_tenancy_triggers_armed().await.is_ok());
}

// ── migration 472: the analyses' tenancy triggers ─────────────────────────

/// A dropped follow trigger is silent on every write: refused, and named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_472_follow_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER claims_analyses_inherit_tenancy ON public.claims")
        .execute(&pool)
        .await
        .expect("drop the 472 follow trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 472 without its follow trigger must not serve")
        .to_string();
    assert!(
        msg.contains("MISSING: claims.claims_analyses_inherit_tenancy"),
        "the refusal must name the missing trigger; got: {msg}"
    );
}

/// The discriminator: a database with 472 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_472_undone_still_boots(pool: PgPool) {
    // 544's trigger on `analyses` names columns this undo drops.
    undo(&pool, "../../docs/runbooks/570-undo.sql").await;
    undo(&pool, "../../docs/runbooks/569-undo.sql").await;
    undo(&pool, "../../docs/runbooks/545-undo.sql").await;
    undo(&pool, "../../docs/runbooks/544-undo.sql").await;
    // 494 re-states 472's record oracle, so its undo runs first.
    undo(&pool, "../../docs/runbooks/494-undo.sql").await;
    // 546 re-states 491's propagation and reads columns of 472 and 426, so its
    // undo runs before theirs.
    undo(&pool, "../../docs/runbooks/546-undo.sql").await;
    undo(&pool, "../../docs/runbooks/472-undo.sql").await;
    let state = AppState::with_db(pool, ApiConfig::default());
    state
        .assert_tenancy_triggers_armed()
        .await
        .expect("472's triggers must be required only where 472's functions say 472 ran");
}

// ── migration 494: a run's ledger rows follow its pair ────────────────────

/// A dropped follow trigger is silent on every write: refused, and named.
///
/// Mutation: with `TENANCY_TRIGGERS_494` out of the required set the boot
/// check passes and `expect_err` fails.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_494_follow_trigger_is_refused(pool: PgPool) {
    sqlx::query("DROP TRIGGER experiments_provenance_log_inherit_tenancy ON public.experiments")
        .execute(&pool)
        .await
        .expect("drop the 494 follow trigger");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 494 without its follow trigger must not serve")
        .to_string();
    assert!(
        msg.contains("MISSING: experiments.experiments_provenance_log_inherit_tenancy"),
        "the refusal must name the missing trigger; got: {msg}"
    );
}

/// The discriminator: a database with 494 undone by its documented runbook is
/// behind, not broken, and boots.
///
/// Mutation: with 494's trigger required unconditionally this refuses.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_494_undone_still_boots(pool: PgPool) {
    undo(&pool, "../../docs/runbooks/494-undo.sql").await;
    let state = AppState::with_db(pool, ApiConfig::default());
    state
        .assert_tenancy_triggers_armed()
        .await
        .expect("494's trigger must be required only where 494's functions say 494 ran");
}

// ── migration 544: a change of audience waits for the links ───────────────

/// Dropped, either is silent on every write: refused, and named.
///
/// Mutation: with `TENANCY_TRIGGERS_544` out of the required set the boot
/// check passes and `expect_err` fails.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_544_trigger_is_refused(pool: PgPool) {
    sqlx::raw_sql(
        "DROP TRIGGER zz_waits_for_links ON public.papers; \
         DROP TRIGGER edges_ends_exist ON public.edges; \
         DROP TRIGGER edges_tenancy_no_widening ON public.edges;",
    )
    .execute(&pool)
    .await
    .expect("drop three of 544's triggers");
    let state = AppState::with_db(pool, ApiConfig::default());
    let msg = state
        .assert_tenancy_triggers_armed()
        .await
        .expect_err("a database at 544 without its triggers must not serve")
        .to_string();
    for name in [
        "papers.zz_waits_for_links",
        "edges.edges_ends_exist",
        "edges.edges_tenancy_no_widening",
    ] {
        assert!(msg.contains(name), "{name} is not named; got: {msg}");
    }
}

/// The discriminator: a database with 544 undone by its documented runbook is
/// behind, not broken, and boots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_with_544_undone_still_boots(pool: PgPool) {
    undo(&pool, "../../docs/runbooks/570-undo.sql").await;
    undo(&pool, "../../docs/runbooks/569-undo.sql").await;
    undo(&pool, "../../docs/runbooks/545-undo.sql").await;
    undo(&pool, "../../docs/runbooks/544-undo.sql").await;
    let state = AppState::with_db(pool, ApiConfig::default());
    state
        .assert_tenancy_triggers_armed()
        .await
        .expect("544's triggers must be required only where 544's functions say it ran");
}
