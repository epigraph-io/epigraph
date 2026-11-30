//! Migration 380 (backlog 7849aac6): `submit_idempotency_records`, the
//! durable answer to a repeat of a packet submit's idempotency key, and
//! `SubmitIdempotencyRepository`.
//!
//! Measured on the APPLICATION ROLE (`epigraph_app`, non-bypassing) wherever
//! row security is the claim; the superuser pool the harness hands out
//! bypasses every policy, so an isolation assertion there would be vacuous.
//!
//! * `the_table_is_forced_and_the_application_holds_select_and_insert_only`:
//!   ENABLE and FORCE, and the application role's privileges are exactly
//!   SELECT and INSERT.
//! * `a_principal_reads_and_writes_only_its_own_records`: stamped as A, the
//!   repository records, refuses a second record of the key and finds the
//!   first; stamped as B, A's record is invisible (to the repository and to an
//!   unfiltered SELECT) and a record naming A is refused; an unstamped
//!   application session reads none and writes none.
//! * `the_380_undo_returns_the_catalog_below_380`: `docs/runbooks/380-undo.sql`,
//!   run twice, leaves the catalog exactly as it is below 380.
//!
//! Verified to fail: with 380's two permissive policies rewritten to
//! `USING (true)` / `WITH CHECK (true)`, the isolation test fails (B reads A's
//! record and records under A's principal); with the GRANT widened to ALL,
//! the posture test fails; with the undo's DROP removed, the undo test fails.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_db::repos::SubmitIdempotencyRepository;
use epigraph_db::{ScopedPool, SessionGucMode, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const INSUFFICIENT_PRIVILEGE: &str = "42501";

fn db_code(e: &epigraph_db::DbError) -> Option<String> {
    match e {
        epigraph_db::DbError::QueryFailed { source } => source
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.to_string()),
        _ => None,
    }
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("application-role ScopedPool")
}

async fn superuser_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*)::bigint FROM public.submit_idempotency_records")
        .fetch_one(pool)
        .await
        .expect("count")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_table_is_forced_and_the_application_holds_select_and_insert_only(pool: PgPool) {
    let (enabled, forced): (bool, bool) = sqlx::query_as(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class \
          WHERE oid = 'public.submit_idempotency_records'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("the table exists");
    assert!(enabled && forced, "ENABLE and FORCE row security");

    let bypass: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("epigraph_app");
    assert!(
        !bypass,
        "CALIBRATION: epigraph_app must not bypass row security"
    );

    let mut held = BTreeSet::new();
    for privilege in [
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ] {
        let has: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('epigraph_app', \
                    'public.submit_idempotency_records', $1)",
        )
        .bind(privilege)
        .fetch_one(&pool)
        .await
        .expect("privilege probe");
        if has {
            held.insert(privilege);
        }
    }
    assert_eq!(
        held,
        BTreeSet::from(["INSERT", "SELECT"]),
        "the application role holds SELECT and INSERT only"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_reads_and_writes_only_its_own_records(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "idem-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "idem-b").await;
    let scoped = app_scoped(&pool).await;
    let viewer_a = Viewer::resolve(&pool, a).await.expect("viewer a");
    let viewer_b = Viewer::resolve(&pool, b).await.expect("viewer b");
    let key = "shared-key";
    let response_a = serde_json::json!({"claim_id": Uuid::new_v4(), "who": "a"});

    // A records its key, a second record of it writes nothing, and A finds
    // the first.
    let mut tx = scoped.begin_as(&viewer_a).await.expect("begin_as a");
    SubmitIdempotencyRepository::lock(&mut tx, a, key)
        .await
        .expect("lock");
    assert!(
        SubmitIdempotencyRepository::record(&mut tx, a, key, &response_a)
            .await
            .expect("A records its own key"),
        "the first record writes"
    );
    assert!(
        !SubmitIdempotencyRepository::record(&mut tx, a, key, &serde_json::json!({"x": 2}))
            .await
            .expect("a repeat is not an error"),
        "a second record of the key writes nothing"
    );
    assert_eq!(
        SubmitIdempotencyRepository::find(&mut tx, a, key)
            .await
            .expect("find"),
        Some(response_a.clone()),
        "A finds the first response, not the repeat's"
    );
    tx.commit().await.expect("commit a");
    assert_eq!(superuser_count(&pool).await, 1, "one row");

    // B cannot read A's record, by the repository or by an unfiltered read.
    let mut tx = scoped.begin_as(&viewer_b).await.expect("begin_as b");
    assert_eq!(
        SubmitIdempotencyRepository::find(&mut tx, a, key)
            .await
            .expect("find"),
        None,
        "B reads A's response by naming A's principal and key"
    );
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM public.submit_idempotency_records")
            .fetch_one(&mut *tx)
            .await
            .expect("count as b");
    assert_eq!(visible, 0, "an unfiltered read shows B none of A's rows");
    drop(tx);

    // B cannot write under A's principal.
    let mut tx = scoped.begin_as(&viewer_b).await.expect("begin_as b");
    let e = SubmitIdempotencyRepository::record(&mut tx, a, "b-forged", &serde_json::json!({}))
        .await
        .expect_err("B recorded a response under A's principal");
    assert_eq!(db_code(&e).as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{e}");
    drop(tx);

    // B's own record of the same key is a separate record.
    let mut tx = scoped.begin_as(&viewer_b).await.expect("begin_as b");
    assert!(
        SubmitIdempotencyRepository::record(&mut tx, b, key, &serde_json::json!({"who": "b"}))
            .await
            .expect("B records its own key"),
        "the same key from another principal is another record"
    );
    tx.commit().await.expect("commit b");
    assert_eq!(
        superuser_count(&pool).await,
        2,
        "two rows, one per principal"
    );

    // An unstamped application session reads none and writes none.
    let raw = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let unstamped: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM public.submit_idempotency_records")
            .fetch_one(&raw)
            .await
            .expect("count unstamped");
    assert_eq!(unstamped, 0, "an unstamped session reads no record");
    let mut conn = raw.acquire().await.expect("acquire");
    let e = SubmitIdempotencyRepository::record(&mut conn, a, "unstamped", &serde_json::json!({}))
        .await
        .expect_err("an unstamped session recorded a response");
    assert_eq!(db_code(&e).as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{e}");
    assert_eq!(superuser_count(&pool).await, 2, "nothing else was written");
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

/// The `public` catalog by name: relations (with ACL), policies, triggers and
/// constraints.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

#[sqlx::test(migrations = false)]
async fn the_380_undo_returns_the_catalog_below_380(pool: PgPool) {
    migrate(&pool, &up_to(379)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(380)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    let removed: BTreeSet<&String> = before.difference(&through).collect();
    for name in [
        "rel submit_idempotency_records r",
        "pol submit_idempotency_records.submit_idempotency_records_read",
        "pol submit_idempotency_records.submit_idempotency_records_insert",
        "trg submit_idempotency_records.role_agent_write_check",
        "con submit_idempotency_records.submit_idempotency_records_pkey",
    ] {
        assert!(
            added.iter().any(|e| e.starts_with(name)),
            "CALIBRATION: 380 adds {name}: {added:?}"
        );
    }
    assert!(
        removed.is_empty(),
        "CALIBRATION: 380 only adds; it changes nothing that existed: {removed:?}"
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/380-undo.sql"),
    )
    .expect("docs/runbooks/380-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 380"
        );
    }
}
