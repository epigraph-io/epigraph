//! Migration 395 (`claim_withdrawals`, backlog 83f392fd), its repository
//! (`epigraph_db::ClaimWithdrawalRepository`) and its rollback,
//! `docs/runbooks/395-undo.sql`.
//!
//! * The posture, on REAL logins: the application role reads and writes
//!   nothing; a maintenance login records a withdrawal and stamps its revert
//!   columns, and may change no other column and delete no row.
//! * The row: one LIVE record per claim, `retired_kind` admits only
//!   `withdrawal`, the three revert columns are set together, blank reasons
//!   and rulings are refused.
//! * `revive`: a withdrawn claim comes back current with its prior truth
//!   value and its record ended, in one statement; a claim with a successor,
//!   a claim the run did not withdraw, and a claim already current are each
//!   left alone and named.
//! * The undo returns the catalog to what it was below 395, twice, and 395
//!   re-applies.

#[path = "support/maintenance_login.rs"]
mod maintenance_login;

use epigraph_db::{ClaimWithdrawalRepository, NewClaimWithdrawal, ReviveOutcome};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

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

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// Relations, constraints, and the exemption registry: what 395 adds and
/// what its undo must take back.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'exempt ' || table_name FROM public.tenancy_exempt",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, sha256($2::text::bytea))")
        .bind(id)
        .bind(id.to_string())
        .execute(pool)
        .await
        .expect("seed agent");
    id
}

async fn seed_claim(pool: &PgPool, agent: Uuid, truth: f64) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, is_current) \
         VALUES ($1, $2, sha256($2::text::bytea), $3, $4, true)",
    )
    .bind(id)
    .bind(format!("withdrawal fixture {id}"))
    .bind(agent)
    .bind(truth)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// What `withdraw-claims` does to a claim, as the deprecation helper does it.
async fn retire(pool: &PgPool, id: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let n = epigraph_db::ClaimRepository::deprecate_claim_if_current(
        &mut *conn,
        epigraph_core::ClaimId::from_uuid(id),
    )
    .await
    .expect("retire");
    assert_eq!(n, 1, "PREMISE: the claim was current");
}

fn new<'a>(claim: Uuid, run: Uuid, by: Uuid, prior: f64) -> NewClaimWithdrawal<'a> {
    NewClaimWithdrawal {
        claim_id: claim,
        run_id: run,
        retired_by: by,
        reason: "fixture reason",
        ruling: "fixture ruling",
        prior_truth_value: Some(prior),
    }
}

async fn current_and_truth(pool: &PgPool, id: Uuid) -> (bool, f64) {
    sqlx::query_as("SELECT is_current, truth_value FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read claim")
}

/// The application role has no privilege on the table at all; a real
/// maintenance login records, reads and stamps the revert columns, and is
/// refused every other UPDATE and every DELETE.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_maintenance_role_writes_and_only_the_revert_columns_change(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let claim = seed_claim(&pool, agent, 0.7).await;
    let run = Uuid::new_v4();

    let (app_role, app) = maintenance_login::app_login(&pool, "cw395").await;
    let err = sqlx::query("SELECT count(*) FROM public.claim_withdrawals")
        .fetch_one(&app)
        .await
        .expect_err("the application role reads nothing");
    assert!(err.to_string().contains("permission denied"), "{err}");
    let mut conn = app.acquire().await.expect("acquire");
    let err = ClaimWithdrawalRepository::record(&mut conn, &new(claim, run, agent, 0.7))
        .await
        .expect_err("the application role records nothing");
    assert!(err.to_string().contains("permission denied"), "{err}");
    drop(conn);
    maintenance_login::drop_login(&pool, &app_role, app).await;

    let (maint_role, maint) = maintenance_login::maintenance_login(&pool, "cw395").await;
    let mut conn = maint.acquire().await.expect("acquire");
    let id = ClaimWithdrawalRepository::record(&mut conn, &new(claim, run, agent, 0.7))
        .await
        .expect("a maintenance login records a withdrawal");
    let live = ClaimWithdrawalRepository::live_among(&mut conn, &[claim, Uuid::new_v4()])
        .await
        .expect("live read");
    assert_eq!(live, vec![claim]);
    for stmt in [
        "UPDATE public.claim_withdrawals SET reason = 'rewritten' WHERE id = $1",
        "UPDATE public.claim_withdrawals SET prior_truth_value = 0.1 WHERE id = $1",
        "DELETE FROM public.claim_withdrawals WHERE id = $1",
    ] {
        let err = sqlx::query(stmt)
            .bind(id)
            .execute(&mut *conn)
            .await
            .expect_err(stmt);
        assert!(
            err.to_string().contains("permission denied"),
            "{stmt}: {err}"
        );
    }
    sqlx::query(
        "UPDATE public.claim_withdrawals \
            SET reverted_at = now(), reverted_by = $2, reverted_run_id = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(agent)
    .bind(Uuid::new_v4())
    .execute(&mut *conn)
    .await
    .expect("the revert columns are the maintenance role's to stamp");
    drop(conn);
    maintenance_login::drop_login(&pool, &maint_role, maint).await;
}

/// One live record per claim; a reverted one does not count; `retired_kind`
/// is `withdrawal` only; the revert columns move together; a blank reason or
/// ruling is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn the_row_shape_is_enforced(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let claim = seed_claim(&pool, agent, 0.7).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let first =
        ClaimWithdrawalRepository::record(&mut conn, &new(claim, Uuid::new_v4(), agent, 0.7))
            .await
            .expect("first record");
    let kind: String =
        sqlx::query_scalar("SELECT retired_kind FROM claim_withdrawals WHERE id = $1")
            .bind(first)
            .fetch_one(&mut *conn)
            .await
            .expect("kind");
    assert_eq!(kind, "withdrawal");
    let err = ClaimWithdrawalRepository::record(&mut conn, &new(claim, Uuid::new_v4(), agent, 0.7))
        .await
        .expect_err("a second live record of one claim");
    match err {
        epigraph_db::DbError::DuplicateKey { constraint, .. } => assert_eq!(
            constraint.as_deref(),
            Some("claim_withdrawals_one_live"),
            "the one-live index refuses it"
        ),
        other => panic!("a second live record must be a DuplicateKey: {other:?}"),
    }

    let err = sqlx::query("UPDATE claim_withdrawals SET reverted_at = now() WHERE id = $1")
        .bind(first)
        .execute(&mut *conn)
        .await
        .expect_err("a half-stamped revert");
    assert!(
        err.to_string().contains("claim_withdrawals_revert_whole"),
        "{err}"
    );
    sqlx::query(
        "UPDATE claim_withdrawals \
            SET reverted_at = now(), reverted_by = $2, reverted_run_id = $3 WHERE id = $1",
    )
    .bind(first)
    .bind(agent)
    .bind(Uuid::new_v4())
    .execute(&mut *conn)
    .await
    .expect("a whole revert");
    ClaimWithdrawalRepository::record(&mut conn, &new(claim, Uuid::new_v4(), agent, 0.7))
        .await
        .expect("once reverted, the claim may be withdrawn again");

    let other = seed_claim(&pool, agent, 0.5).await;
    let err = sqlx::query(
        "INSERT INTO claim_withdrawals (claim_id, retired_kind, run_id, retired_by, reason, ruling) \
         VALUES ($1, 'replaced', $2, $3, 'r', 'r')",
    )
    .bind(other)
    .bind(Uuid::new_v4())
    .bind(agent)
    .execute(&mut *conn)
    .await
    .expect_err("another kind");
    assert!(err.to_string().contains("claim_withdrawals_kind"), "{err}");
    for (reason, ruling, con) in [
        ("  ", "r", "claim_withdrawals_reason_present"),
        ("r", "", "claim_withdrawals_ruling_present"),
    ] {
        let w = NewClaimWithdrawal {
            reason,
            ruling,
            ..new(other, Uuid::new_v4(), agent, 0.5)
        };
        let err = ClaimWithdrawalRepository::record(&mut conn, &w)
            .await
            .expect_err("a blank reason or ruling");
        assert!(err.to_string().contains(con), "{err}");
    }
}

/// `revive` brings a withdrawn claim back with its prior truth value and
/// ends its record in one statement; every other case writes nothing and is
/// named.
#[sqlx::test(migrations = "../../migrations")]
async fn revive_restores_only_what_the_run_withdrew(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let run = Uuid::new_v4();
    let reversal = Uuid::new_v4();
    let withdrawn = seed_claim(&pool, agent, 0.83).await;
    let succeeded = seed_claim(&pool, agent, 0.6).await;
    let other_run = seed_claim(&pool, agent, 0.4).await;
    let never = seed_claim(&pool, agent, 0.3).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for (c, r, p) in [
        (withdrawn, run, 0.83),
        (succeeded, run, 0.6),
        (other_run, Uuid::new_v4(), 0.4),
    ] {
        retire(&pool, c).await;
        ClaimWithdrawalRepository::record(&mut conn, &new(c, r, agent, p))
            .await
            .expect("record");
    }
    // A successor names `succeeded` after its withdrawal.
    let successor = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, is_current, supersedes) \
         VALUES ($1, 'successor', sha256($1::text::bytea), $2, 0.5, true, $3)",
    )
    .bind(successor)
    .bind(agent)
    .bind(succeeded)
    .execute(&pool)
    .await
    .expect("successor");
    assert_eq!(
        current_and_truth(&pool, withdrawn).await,
        (false, 0.05),
        "PREMISE"
    );

    let out = ClaimWithdrawalRepository::revive(&mut conn, withdrawn, run, agent, reversal)
        .await
        .expect("revive");
    assert_eq!(out, ReviveOutcome::Revived);
    assert_eq!(current_and_truth(&pool, withdrawn).await, (true, 0.83));
    let (by, rev_run): (Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT reverted_by, reverted_run_id FROM claim_withdrawals WHERE claim_id = $1",
    )
    .bind(withdrawn)
    .fetch_one(&pool)
    .await
    .expect("record");
    assert_eq!((by, rev_run), (Some(agent), Some(reversal)));
    // Again: its record is no longer live.
    assert_eq!(
        ClaimWithdrawalRepository::revive(&mut conn, withdrawn, run, agent, reversal)
            .await
            .expect("revive twice"),
        ReviveOutcome::NotWithdrawnByRun
    );
    assert_eq!(
        ClaimWithdrawalRepository::revive(&mut conn, succeeded, run, agent, reversal)
            .await
            .expect("revive with a successor"),
        ReviveOutcome::HasSuccessor
    );
    assert_eq!(current_and_truth(&pool, succeeded).await, (false, 0.05));
    assert_eq!(
        ClaimWithdrawalRepository::revive(&mut conn, other_run, run, agent, reversal)
            .await
            .expect("revive another run's claim"),
        ReviveOutcome::NotWithdrawnByRun
    );
    assert_eq!(current_and_truth(&pool, other_run).await, (false, 0.05));
    assert_eq!(
        ClaimWithdrawalRepository::revive(&mut conn, never, run, agent, reversal)
            .await
            .expect("revive a claim never withdrawn"),
        ReviveOutcome::NotWithdrawnByRun
    );
    assert_eq!(
        ClaimWithdrawalRepository::revive(&mut conn, Uuid::new_v4(), run, agent, reversal)
            .await
            .expect("revive a missing claim"),
        ReviveOutcome::Missing
    );

    // A claim put back by another path keeps its live record.
    let back = seed_claim(&pool, agent, 0.9).await;
    retire(&pool, back).await;
    ClaimWithdrawalRepository::record(&mut conn, &new(back, run, agent, 0.9))
        .await
        .expect("record");
    sqlx::query("UPDATE claims SET is_current = true WHERE id = $1")
        .bind(back)
        .execute(&pool)
        .await
        .expect("put back by hand");
    assert_eq!(
        ClaimWithdrawalRepository::revive(&mut conn, back, run, agent, reversal)
            .await
            .expect("revive a current claim"),
        ReviveOutcome::AlreadyCurrent
    );
    assert_eq!(
        ClaimWithdrawalRepository::live_among(&mut conn, &[back])
            .await
            .expect("live"),
        vec![back]
    );
}

/// 395 adds the table and its exemption row; the undo returns the catalog to
/// what it was below 395, twice; 395 re-applies. The baseline is 394, not the
/// highest slot on this branch.
#[sqlx::test(migrations = false)]
async fn the_395_undo_returns_the_catalog_below_395(pool: PgPool) {
    migrate(&pool, &up_to(394)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(395)).await;
    let through = catalog(&pool).await;
    assert!(
        through.contains("rel claim_withdrawals r") && through.contains("exempt claim_withdrawals"),
        "CALIBRATION: 395 adds its table and its exemption row"
    );
    assert!(
        before.difference(&through).next().is_none(),
        "CALIBRATION: 395 removes nothing"
    );
    let undo = repo_file("docs/runbooks/395-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            catalog(&pool)
                .await
                .symmetric_difference(&before)
                .collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 395"
        );
    }
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 395")
        .execute(&pool)
        .await
        .expect("drop 395's ledger row");
    migrate(&pool, &up_to(395)).await;
    assert_eq!(
        catalog(&pool).await,
        through,
        "395 re-applies after its undo"
    );
}
