//! Migration 415 (backlog d96bf019): the fold provenance marker
//! (`claims.belief_folded_at`) and the BBA's first-stored time
//! (`mass_functions.first_stored_at`).
//!
//! * The backfill keeps today's behaviour: a cache and an inadmissible input
//!   that both exist when 415 is applied still vacate (R-80), and no claim row
//!   is rewritten by the migration. Only an input first stored AFTER the cache
//!   was written no longer vacates it.
//! * Every write of a cache column stamps the marker (a row trigger, so no
//!   writer can forget it, including one that writes `pignistic_prob` alone),
//!   a clear nulls it, and a direct write of the marker cannot date a cache
//!   earlier than its write.
//!   A write that leaves the cache columns as they were moves nothing, and an
//!   INSERT stamps a cache it carries and nulls a marker without one.
//! * A cache written while a concurrent transaction stores a row the fold can
//!   read is dated after that row (`clock_timestamp()`, not the writer's
//!   transaction start).
//! * `first_stored_at` survives an in-place rewrite of the row (a direct one
//!   and the BBA upsert's) and only moves earlier.
//!
//! A fresh database has no legacy rows, so this migrates to the last migration
//! below 415, seeds, then applies 415.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{DateTime, Utc};
use epigraph_db::visibility::Viewer;
use epigraph_db::{CachedBelief, MassFunctionRepository};
use epigraph_engine::derivation_scope::must_vacate_cache;
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The last migration below 415 in this tree.
fn below() -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 415)
        .max()
        .expect("migrations below 415")
}

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['TRUE','FALSE']::text[]) \
         RETURNING id",
    )
    .bind(format!("m415_{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .expect("seed a frame")
}

/// A believed cache on `claim`.
async fn plant_cache(pool: &PgPool, claim: Uuid, frame: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = 0.5, plausibility = 0.8, pignistic_prob = 0.65, \
                           belief_frame_id = $2, classification = 'supported' \
         WHERE id = $1",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("plant the cache");
}

/// A BBA on `claim` that may NOT enter its cache: the row itself is narrowed
/// to `group` (the claim is public). Returns its id.
async fn inadmissible_bba(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    group: Uuid,
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed a BBA");
    sqlx::query(
        "UPDATE mass_functions SET visibility = 'group', owner_group_id = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(group)
    .execute(pool)
    .await
    .expect("narrow the BBA");
    id
}

async fn updated_at(pool: &PgPool, claim: Uuid) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT updated_at FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read updated_at")
}

async fn marker(pool: &PgPool, claim: Uuid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT belief_folded_at FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the marker")
}

async fn first_stored(pool: &PgPool, row: Uuid) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT first_stored_at FROM mass_functions WHERE id = $1")
        .bind(row)
        .fetch_one(pool)
        .await
        .expect("read first_stored_at")
}

async fn vacates(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> bool {
    let mut conn = pool.acquire().await.expect("acquire");
    must_vacate_cache(&mut conn, viewer, claim)
        .await
        .expect("must_vacate_cache")
}

#[sqlx::test(migrations = false)]
async fn migration_415_keeps_every_existing_input_vacating_as_before(pool: PgPool) {
    migrate(&pool, &up_to(below())).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "m415").await;
    let f = frame(&pool).await;

    // Before 415: a cached public claim with an inadmissible input (vacated
    // today), and a cached public claim with no input yet.
    let legacy = fixture::seed_public_claim(&pool, agent, "m415 legacy cache + input").await;
    plant_cache(&pool, legacy, f).await;
    let legacy_row = inadmissible_bba(&pool, legacy, f, agent, group).await;
    let later = fixture::seed_public_claim(&pool, agent, "m415 legacy cache, later input").await;
    plant_cache(&pool, later, f).await;
    let stamps = (
        updated_at(&pool, legacy).await,
        updated_at(&pool, later).await,
    );

    migrate(&pool, &MIGRATOR).await;
    let (_scoped, bypass) = fixture::bypass(&pool).await;

    // The backfill rewrote no claim row (no `claims_updated_at` bump).
    assert_eq!(
        (
            updated_at(&pool, legacy).await,
            updated_at(&pool, later).await
        ),
        stamps,
        "415 must not rewrite claim rows"
    );
    // Existing cache and existing input share the migration time: today's
    // behaviour, the input could have been folded.
    let m = marker(&pool, legacy)
        .await
        .expect("a legacy cache is dated");
    assert_eq!(
        first_stored(&pool, legacy_row).await,
        m,
        "existing rows and existing caches read the same migration time"
    );
    assert!(
        vacates(&pool, &bypass, legacy).await,
        "an input that existed when 415 was applied still vacates the legacy cache (R-80)"
    );

    // An input first stored AFTER the legacy cache: the cache cannot carry it.
    let later_row = inadmissible_bba(&pool, later, f, agent, group).await;
    assert!(
        first_stored(&pool, later_row).await > m,
        "PREMISE: stored after 415"
    );
    assert!(
        !vacates(&pool, &bypass, later).await,
        "a cache written before its only inadmissible input existed is kept"
    );

    // A claim inserted after 415 with no cache starts without a marker.
    let fresh = fixture::seed_public_claim(&pool, agent, "m415 fresh").await;
    assert_eq!(marker(&pool, fresh).await, None, "no cache, no marker");

    // PREMISE of the "no rewrite" check above: a claim row write DOES move
    // `updated_at`, so an unchanged one means the migration wrote none.
    sqlx::query("UPDATE claims SET pignistic_prob = 0.66 WHERE id = $1")
        .bind(legacy)
        .execute(&pool)
        .await
        .expect("write the legacy cache");
    assert_ne!(
        updated_at(&pool, legacy).await,
        stamps.0,
        "PREMISE: a claim row write bumps updated_at"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_cache_write_stamps_the_marker_and_a_clear_nulls_it(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "m415-writers").await;
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let f = frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, agent, "m415 writers").await;
    assert_eq!(marker(&pool, claim).await, None, "PREMISE: no cache");

    // An inadmissible input stored while the claim has no cache.
    let row = inadmissible_bba(&pool, claim, f, agent, group).await;

    // Each cache column alone stamps the marker (BP apply's scalar arm
    // writes `pignistic_prob` alone).
    let mut last = first_stored(&pool, row).await;
    for set in [
        "pignistic_prob = 0.61",
        "belief = 0.4",
        "plausibility = 0.9",
    ] {
        sqlx::query(&format!("UPDATE claims SET {set} WHERE id = $1"))
            .bind(claim)
            .execute(&pool)
            .await
            .expect("write a cache column");
        let now = marker(&pool, claim)
            .await
            .expect("a cache write stamps the marker");
        assert!(now > last, "`{set}` must move the marker ({last} -> {now})");
        last = now;
    }
    assert!(
        vacates(&pool, &bypass, claim).await,
        "PREMISE: the cache was written after the input was stored, so it could have folded it"
    );

    // A direct write of the marker cannot date the cache before its write.
    sqlx::query("UPDATE claims SET belief_folded_at = '2000-01-01T00:00:00Z' WHERE id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("write the marker directly");
    let now = marker(&pool, claim).await.expect("marker");
    assert!(now > last, "a direct write is overridden by the write time");
    assert!(
        vacates(&pool, &bypass, claim).await,
        "still could have folded"
    );

    // A write that leaves every cache column as it was is no new fold: the
    // marker stays.
    sqlx::query(
        "UPDATE claims SET belief = belief, plausibility = plausibility, \
                           pignistic_prob = pignistic_prob WHERE id = $1",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("re-apply the cache value");
    assert_eq!(
        marker(&pool, claim).await,
        Some(now),
        "re-applying the same values must not move the marker"
    );

    // The owner's cache writer.
    let mut conn = pool.acquire().await.expect("acquire");
    let wrote = MassFunctionRepository::update_claim_belief(
        &mut *conn,
        claim,
        CachedBelief {
            belief: 0.3,
            plausibility: 0.7,
            mass_on_empty: 0.0,
            pignistic_prob: Some(0.5),
            mass_on_missing: 0.0,
            open_world_mass: 0.0,
            belief_frame_id: Some(f),
        },
    )
    .await
    .expect("update_claim_belief");
    assert!(wrote, "PREMISE: the owner writer wrote");
    let after_owner = marker(&pool, claim).await.expect("marker");
    assert!(after_owner > now, "update_claim_belief moves the marker");

    // The clear nulls it: there is no cache to date.
    let cleared = MassFunctionRepository::clear_claim_belief(&mut *conn, claim)
        .await
        .expect("clear_claim_belief");
    assert_eq!(cleared, 1, "PREMISE: cleared");
    assert_eq!(marker(&pool, claim).await, None, "a clear nulls the marker");
    drop(conn);
    assert!(
        !vacates(&pool, &bypass, claim).await,
        "no cache, nothing to vacate"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn first_stored_at_survives_a_rewrite_and_only_moves_earlier(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "m415-rows").await;
    let f = frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, agent, "m415 rows").await;
    let row = inadmissible_bba(&pool, claim, f, agent, group).await;
    let first = first_stored(&pool, row).await;

    // An in-place rewrite (what the keyed upsert does) restamps `created_at`
    // in a later transaction; `first_stored_at` stays.
    sqlx::query(
        "UPDATE mass_functions SET masses = '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb, \
                created_at = clock_timestamp() WHERE id = $1",
    )
    .bind(row)
    .execute(&pool)
    .await
    .expect("rewrite in place");
    assert_eq!(first_stored(&pool, row).await, first, "a rewrite keeps it");

    // Later is refused (kept); earlier is taken.
    sqlx::query(
        "UPDATE mass_functions SET first_stored_at = first_stored_at + interval '1 day' \
          WHERE id = $1",
    )
    .bind(row)
    .execute(&pool)
    .await
    .expect("try to move it later");
    assert_eq!(first_stored(&pool, row).await, first, "never moves later");
    sqlx::query(
        "UPDATE mass_functions SET first_stored_at = first_stored_at - interval '1 day' \
          WHERE id = $1",
    )
    .bind(row)
    .execute(&pool)
    .await
    .expect("move it earlier");
    assert!(first_stored(&pool, row).await < first, "moves earlier");

    // An insert that names a future time is stored at the insert's time.
    let future: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, first_stored_at) \
         VALUES ($1, $2, NULL, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, now() + interval '1 day') \
         RETURNING first_stored_at",
    )
    .bind(claim)
    .bind(f)
    .fetch_one(&pool)
    .await
    .expect("insert with a future time");
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .expect("now");
    assert!(
        future <= now,
        "a future first_stored_at is clamped to the insert"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_bba_upsert_keeps_first_stored_at_and_restamps_created_at(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "m415-upsert").await;
    let f = frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, agent, "m415 upsert").await;
    let store = |t: f64| {
        let pool = pool.clone();
        async move {
            MassFunctionRepository::store(
                &pool,
                claim,
                f,
                Some(agent),
                &serde_json::json!({"0": t, "0,1": 1.0 - t}),
                None,
                Some("auto_wire"),
                None,
                "unknown",
                None,
            )
            .await
            .expect("store")
        }
    };
    let created = |row: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, DateTime<Utc>>(
                "SELECT created_at FROM mass_functions WHERE id = $1",
            )
            .bind(row)
            .fetch_one(&pool)
            .await
            .expect("read created_at")
        }
    };

    let row = store(0.6).await;
    let (first, created_first) = (first_stored(&pool, row).await, created(row).await);
    let again = store(0.7).await;
    assert_eq!(again, row, "PREMISE: the same key is rewritten in place");
    assert!(
        created(row).await > created_first,
        "PREMISE: the upsert restamps created_at on a changed BBA"
    );
    assert_eq!(
        first_stored(&pool, row).await,
        first,
        "the upsert's rewrite keeps the first-stored time"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_insert_stamps_the_cache_it_carries_and_drops_a_marker_without_one(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "m415-insert").await;
    let insert = |cache: Option<f64>, forged: Option<&'static str>, what: &'static str| {
        let pool = pool.clone();
        async move {
            let content = format!("m415 insert {what} {}", Uuid::new_v4());
            let (id, at): (Uuid, Option<DateTime<Utc>>) = sqlx::query_as(
                "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                     visibility, owner_group_id, pignistic_prob, belief_folded_at) \
                 VALUES ($1, sha256($1::bytea), 0.6, $2, true, 'public', $3, $4, $5::timestamptz) \
                 RETURNING id, belief_folded_at",
            )
            .bind(&content)
            .bind(agent)
            .bind(group)
            .bind(cache)
            .bind(forged)
            .fetch_one(&pool)
            .await
            .expect("insert a claim");
            (id, at)
        }
    };
    let before: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .expect("clock");

    let (_, stamped) = insert(Some(0.6), Some("2000-01-01T00:00:00Z"), "cached").await;
    assert!(
        stamped.is_some_and(|t| t >= before),
        "an inserted cache is dated at its write, whatever the INSERT names: {stamped:?}"
    );
    let (_, none) = insert(None, Some("2000-01-01T00:00:00Z"), "uncached").await;
    assert_eq!(none, None, "a marker with no cache to date is dropped");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_written_beside_a_concurrent_bba_store_is_dated_after_it(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "m415-concurrent").await;
    let f = frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, agent, "m415 concurrent").await;

    // A: the cache writer's transaction starts (and reads) first.
    let mut a = pool.begin().await.expect("begin A");
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&mut *a)
        .await
        .expect("A reads its inputs");
    // B stores an input and commits while A is open. Under READ COMMITTED A's
    // next statement sees it, so A's fold may carry it.
    let row = inadmissible_bba(&pool, claim, f, agent, group).await;
    sqlx::query("UPDATE claims SET pignistic_prob = 0.62 WHERE id = $1")
        .bind(claim)
        .execute(&mut *a)
        .await
        .expect("A writes the cache");
    a.commit().await.expect("commit A");

    let m = marker(&pool, claim).await.expect("marker");
    assert!(
        first_stored(&pool, row).await <= m,
        "a row the fold could read must not be dated after the cache that read it \
         (the marker is the write's clock, not its transaction start)"
    );
}
