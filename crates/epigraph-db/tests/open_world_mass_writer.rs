//! `claims.open_world_mass` has a writer (backlog 9ad84331, migration 367).
//!
//! # The defect
//!
//! The column (001, `DEFAULT 0.0 NOT NULL`) is read by edge restriction, the
//! sheaf reads and the factor backfill as the source's open-world share of its
//! interval, but no cache writer set it: every claim read 0, so a source's
//! open-world (CDST complement) mass reached each edge BBA as closed-world
//! ignorance.
//!
//! # What is pinned
//!
//! * The owner's write (`MassFunctionRepository::update_claim_belief` on a
//!   privileged session) stores the cache's `open_world_mass`, overwrites a
//!   stale non-zero value with a POSITIVE zero for a closed-world fold, and
//!   `clear_claim_belief` resets it to 0.
//! * A non-owner's write of a public claim on the `epigraph_app` role goes
//!   through 367's eight-argument definer: it stores the value and audits the
//!   change (`belief_cache_open_world`); a write the seven-argument definer
//!   declines leaves the column as it was; a value that is NaN or outside
//!   [0, 1] is refused 22023 (FA09) with nothing written; the seven-argument
//!   definer (an older binary's call) still writes and leaves the column.
//! * The definer's catalog shape (172's path, owner, grants), and
//!   `docs/runbooks/367-undo.sql`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{CachedBelief, MassFunctionRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

const SIGNATURE_8: &str = "public.epigraph_foreign_belief_cache(uuid, double precision, \
                           double precision, double precision, double precision, \
                           double precision, uuid, double precision)";
const SIGNATURE_7: &str = "public.epigraph_foreign_belief_cache(uuid, double precision, \
                           double precision, double precision, double precision, \
                           double precision, uuid)";

async fn binary_frame(pool: &PgPool) -> Uuid {
    if let Some(id) =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM frames WHERE name = 'binary_truth'")
            .fetch_optional(pool)
            .await
            .expect("look the frame up")
    {
        return id;
    }
    epigraph_db::FrameRepository::create(
        pool,
        "binary_truth",
        Some("open_world_mass fixture"),
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("create binary_truth")
    .id
}

fn cache_with(open_world_mass: f64, frame: Uuid) -> CachedBelief {
    CachedBelief {
        belief: 0.5,
        plausibility: 0.7,
        mass_on_empty: 0.0,
        pignistic_prob: Some(0.6),
        mass_on_missing: 0.1,
        open_world_mass,
        belief_frame_id: Some(frame),
    }
}

async fn open_world_mass(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar("SELECT open_world_mass FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read open_world_mass")
}

async fn set_open_world_mass(pool: &PgPool, claim: Uuid, value: f64) {
    sqlx::query("UPDATE claims SET open_world_mass = $2 WHERE id = $1")
        .bind(claim)
        .bind(value)
        .execute(pool)
        .await
        .expect("seed open_world_mass");
}

/// The claim's foreign-write audit actions, sorted (two rows of one statement
/// share `created_at`, so their order is not observable).
async fn audit_actions(pool: &PgPool, claim: Uuid) -> Vec<String> {
    let mut actions: Vec<String> = sqlx::query_scalar(
        "SELECT details->>'action' FROM security_events \
          WHERE event_type = 'claims.foreign_aggregate_write' \
            AND details->>'claim_id' = $1::text",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read the audit rows");
    actions.sort();
    actions
}

/// An `epigraph_app` session stamped as `writer`, which does not own the
/// claim, so the cache write reaches the migration-114 / 367 definers.
async fn app_session(pool: &PgPool) -> ScopedPool {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app's rolbypassrls");
    assert!(!bypassrls, "CALIBRATION: epigraph_app must not bypass RLS");
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn write_as(pool: &PgPool, writer: Uuid, claim: Uuid, cached: CachedBelief) -> bool {
    let scoped = app_session(pool).await;
    let viewer = Viewer::resolve(pool, writer).await.expect("writer viewer");
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped app session");
    assert!(
        epigraph_db::repos::foreign_attach::is_foreign_public_claim(&mut tx, claim)
            .await
            .expect("read the foreign-public test"),
        "CALIBRATION: the writer is a non-owner on a public claim"
    );
    let written = MassFunctionRepository::update_claim_belief(&mut *tx, claim, cached)
        .await
        .expect("a declined write is a no-op, not an error");
    tx.commit().await.expect("commit");
    written
}

/// The owner's write stores the value; a closed-world fold overwrites a stale
/// non-zero value with +0.0 (a `-0.0` is normalized away); the clear resets it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owner_write_stores_open_world_mass_and_a_closed_world_fold_stores_zero(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "owm-owner").await;
    let frame = binary_frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, author, "owm owner write").await;
    set_open_world_mass(&pool, claim, 0.4).await;

    assert!(
        MassFunctionRepository::update_claim_belief(&pool, claim, cache_with(0.25, frame))
            .await
            .expect("owner write")
    );
    let got = open_world_mass(&pool, claim).await;
    assert!(
        (got - 0.25).abs() < 1e-12,
        "the cache's open-world mass is stored, got {got}"
    );

    assert!(
        MassFunctionRepository::update_claim_belief(&pool, claim, cache_with(-0.0, frame))
            .await
            .expect("owner write")
    );
    let got = open_world_mass(&pool, claim).await;
    assert_eq!(
        got.to_bits(),
        0.0_f64.to_bits(),
        "a closed-world fold stores a positive zero over the earlier value, got {got:?}"
    );

    set_open_world_mass(&pool, claim, 0.4).await;
    assert_eq!(
        MassFunctionRepository::clear_claim_belief(&pool, claim)
            .await
            .expect("clear"),
        1
    );
    assert_eq!(
        open_world_mass(&pool, claim).await.to_bits(),
        0.0_f64.to_bits(),
        "a cleared cache carries no open-world mass"
    );
}

/// A non-owner's seed of a public claim's empty cache on `binary_truth`
/// stores the value and audits the change; a refresh to closed-world stores
/// 0 and audits it again; a refresh that changes nothing writes no extra row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_owner_write_stores_and_audits_open_world_mass(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "owm-author").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "owm-writer").await;
    let frame = binary_frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, author, "owm non-owner write").await;

    assert!(
        write_as(&pool, writer, claim, cache_with(0.3, frame)).await,
        "PREMISE: a non-owner seeds an empty cache on binary_truth"
    );
    let got = open_world_mass(&pool, claim).await;
    assert!(
        (got - 0.3).abs() < 1e-12,
        "the non-owner's open-world mass is stored, got {got}"
    );
    let row: (Option<f64>, Option<f64>, Option<Uuid>) = sqlx::query_as(
        "SELECT (details->'before'->>'open_world_mass')::float8, \
                (details->'after'->>'open_world_mass')::float8, agent_id \
           FROM security_events \
          WHERE event_type = 'claims.foreign_aggregate_write' \
            AND details->>'action' = 'belief_cache_open_world' \
            AND details->>'claim_id' = $1::text",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("one open-world audit row");
    assert_eq!(row, (Some(0.0), Some(0.3), Some(writer)));

    assert!(write_as(&pool, writer, claim, cache_with(0.0, frame)).await);
    assert_eq!(
        open_world_mass(&pool, claim).await.to_bits(),
        0.0_f64.to_bits()
    );
    assert!(write_as(&pool, writer, claim, cache_with(0.0, frame)).await);
    assert_eq!(
        audit_actions(&pool, claim).await,
        vec![
            "belief_cache".to_string(),
            "belief_cache_open_world".to_string(),
            "belief_cache_open_world".to_string(),
        ],
        "seed (+ its open-world change), the change to 0; the no-op refresh adds nothing"
    );
}

/// A write the seven-argument definer declines (a frame of the writer's own
/// choosing on a claim whose cache records `binary_truth`) leaves the
/// open-world mass as it was, and writes no audit row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declined_non_owner_write_leaves_open_world_mass(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "owm-d-author").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "owm-d-writer").await;
    let frame = binary_frame(&pool).await;
    let own = epigraph_db::FrameRepository::create(
        &pool,
        &format!("owm-own-{}", Uuid::new_v4()),
        None,
        &["A".to_string(), "B".to_string()],
    )
    .await
    .expect("a frame of the writer's own")
    .id;
    let claim = fixture::seed_public_claim(&pool, author, "owm declined").await;
    assert!(
        MassFunctionRepository::update_claim_belief(&pool, claim, cache_with(0.2, frame))
            .await
            .expect("owner seeds the cache")
    );

    assert!(
        !write_as(&pool, writer, claim, cache_with(0.9, own)).await,
        "PREMISE: a non-owner may not re-point the cache to a frame of its own"
    );
    let got = open_world_mass(&pool, claim).await;
    assert!((got - 0.2).abs() < 1e-12, "left as it was, got {got}");
    assert!(audit_actions(&pool, claim).await.is_empty());
}

/// The definer refuses a value no fold can produce, before anything is
/// written; the seven-argument definer (an older binary) still writes the
/// cache and leaves the column.
#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_refuses_an_impossible_value_and_the_seven_argument_one_still_writes(
    pool: PgPool,
) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "owm-r-author").await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "owm-r-writer").await;
    let frame = binary_frame(&pool).await;
    let claim = fixture::seed_public_claim(&pool, author, "owm refused").await;
    let scoped = app_session(&pool).await;
    let viewer = Viewer::resolve(&pool, writer).await.expect("writer viewer");

    for bad in [f64::NAN, -0.01, 1.01, f64::INFINITY] {
        let mut tx = scoped.begin_as(&viewer).await.expect("stamped app session");
        let err = sqlx::query_scalar::<_, i32>(
            "SELECT public.epigraph_foreign_belief_cache($1, 0.5, 0.7, 0, 0.6, 0, $2, $3)",
        )
        .bind(claim)
        .bind(frame)
        .bind(bad)
        .fetch_one(&mut *tx)
        .await
        .expect_err("an impossible open-world mass is refused");
        let db = err.as_database_error().expect("a database error");
        assert_eq!(db.code().as_deref(), Some("22023"), "{bad}: {db}");
        assert!(
            db.message().starts_with("FA09: "),
            "{bad}: {}",
            db.message()
        );
    }
    let untouched: (Option<f64>, f64) =
        sqlx::query_as("SELECT belief, open_world_mass FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the claim");
    assert_eq!(untouched, (None, 0.0), "nothing was written");

    let mut tx = scoped.begin_as(&viewer).await.expect("stamped app session");
    let n: i32 = sqlx::query_scalar(
        "SELECT public.epigraph_foreign_belief_cache($1, 0.5, 0.7, 0, 0.6, 0, $2)",
    )
    .bind(claim)
    .bind(frame)
    .fetch_one(&mut *tx)
    .await
    .expect("the seven-argument definer");
    tx.commit().await.expect("commit");
    assert_eq!(n, 1);
    let after: (Option<f64>, f64) =
        sqlx::query_as("SELECT belief, open_world_mass FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the claim");
    assert_eq!(after, (Some(0.5), 0.0));
}

/// 172's form, the seven-argument definer's owner and grants, and no EXECUTE
/// for PUBLIC.
#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_has_the_pinned_catalog_shape(pool: PgPool) {
    let (secdef, path, owner, public_exec): (bool, Option<Vec<String>>, String, bool) =
        sqlx::query_as(
            "SELECT p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner)::text, \
                    has_function_privilege('public', p.oid, 'EXECUTE') \
               FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
        )
        .bind(SIGNATURE_8)
        .fetch_one(&pool)
        .await
        .expect("the eight-argument definer exists");
    assert!(secdef);
    assert_eq!(
        path,
        Some(vec!["search_path=pg_catalog, pg_temp".to_string()])
    );
    assert!(!public_exec, "EXECUTE revoked from PUBLIC");
    for role in ["epigraph_maintenance", "epigraph_app"] {
        let present: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
                .bind(role)
                .fetch_one(&pool)
                .await
                .expect("role probe");
        if !present {
            continue;
        }
        let can: bool = sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
            .bind(role)
            .bind(SIGNATURE_8)
            .fetch_one(&pool)
            .await
            .expect("privilege probe");
        assert!(can, "{role} may EXECUTE the definer");
        if role == "epigraph_maintenance" {
            assert_eq!(owner, role, "owned by epigraph_maintenance");
        }
    }
}

/// The undo drops the eight-argument definer only, twice without error.
#[sqlx::test(migrations = "../../migrations")]
async fn the_367_undo_drops_the_eight_argument_definer_only(pool: PgPool) {
    let undo = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/runbooks/367-undo.sql"
    ))
    .expect("read the undo");
    for _ in 0..2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .expect("apply the undo");
    }
    let (eight, seven): (bool, bool) =
        sqlx::query_as("SELECT to_regprocedure($1) IS NOT NULL, to_regprocedure($2) IS NOT NULL")
            .bind(SIGNATURE_8)
            .bind(SIGNATURE_7)
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert_eq!((eight, seven), (false, true));
}
