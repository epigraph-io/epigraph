//! Migration 547: a revert's order against the acts of a claim's owner, and the
//! coded refusal of a sealed claim.
//!
//! * The audit event of a publish, share and take back carries `audit_order`, a
//!   number from the sequence of `privatization_audit`; no other event does.
//! * Making a sealed claim public is refused as `PRV02`, a refusal about the
//!   claim's state. The other arm of the same trigger is unchanged.
//! * `docs/runbooks/547-undo.sql` restores the catalog below 547, and both files
//!   refuse (55000) over a body they do not know.
//!
//! What a revert does with both is in
//! `crates/epigraph-api/tests/privatization_revert.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::borrow::Cow;

use epigraph_db::refusal_codes::{guard_code, SEALED_CLAIM_WIDENING_REFUSED};
use epigraph_db::{DbError, RefusalKind};
use sqlx::migrate::Migrator;
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// One act of `agent` on `claim`, on the session its route stamps.
async fn act(pool: &PgPool, agent: Uuid, groups: &[Uuid], act: &str, claim: Uuid) -> String {
    let csv = groups
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, true), \
                set_config('epigraph.group_ids', $2, true), \
                set_config('epigraph.writable_group_ids', $2, true)",
    )
    .bind(agent.to_string())
    .bind(csv)
    .execute(&mut *tx)
    .await
    .expect("stamp the session");
    let outcome = sqlx::query_scalar(&format!("SELECT outcome FROM public.{act}"))
        .bind(vec![claim])
        .fetch_one(&mut *tx)
        .await
        .expect("the act");
    tx.commit().await.expect("commit");
    outcome
}

/// `(event type, number)` of the events that name `claim`, oldest number first.
async fn numbered(pool: &PgPool, claim: Uuid) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT event_type::text, (details ->> 'audit_order')::bigint FROM security_events \
          WHERE details -> 'claim_ids' @> jsonb_build_array($1::uuid) \
          ORDER BY 2",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("every event has a number")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_events_of_the_three_acts_are_numbered_with_the_plans_records(pool: PgPool) {
    let (agent, home) = fixture::seed_human_operator(&pool, "547-owner").await;
    let team = fixture::verb_team_group(&pool, "547 team", agent).await;
    let claim = fixture::seed_group_claim(&pool, agent, home, "547 a claim").await;
    let groups = [home, team];
    let share = format!("epigraph_share_claims_with_team($1::uuid[], '{team}', 'test')");
    assert_eq!(act(&pool, agent, &groups, &share, claim).await, "shared");
    let publish = "epigraph_publicize_claims($1::uuid[], 'test')";
    assert_eq!(
        act(&pool, agent, &groups, publish, claim).await,
        "publicized"
    );
    let take_back = "epigraph_narrow_claims($1::uuid[], 'group', 'test')";
    assert_eq!(
        act(&pool, agent, &groups, take_back, claim).await,
        "narrowed"
    );

    let events = numbered(&pool, claim).await;
    let kinds: Vec<&str> = events.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "claim.shared_with_team",
            "claim.publicized",
            "claim.narrowed"
        ]
    );
    let next: i64 = sqlx::query_scalar("SELECT nextval('privatization_audit_id_seq')")
        .fetch_one(&pool)
        .await
        .expect("the sequence");
    assert!(
        events[0].1 < events[1].1 && events[1].1 < events[2].1 && events[2].1 < next,
        "{events:?}, then {next}"
    );

    sqlx::query(
        "INSERT INTO security_events (event_type, success, details) VALUES ('auth.other', true, '{}')",
    )
    .execute(&pool)
    .await
    .expect("another event");
    let other: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM security_events WHERE event_type = 'auth.other'")
            .fetch_one(&pool)
            .await
            .expect("read");
    assert_eq!(other, serde_json::json!({}));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_made_public_is_a_coded_state_refusal(pool: PgPool) {
    let (agent, home) = fixture::seed_human_operator(&pool, "547-owner").await;
    let sealed = fixture::seed_group_claim(&pool, agent, home, "547 sealed").await;
    let plain = fixture::seed_group_claim(&pool, agent, home, "547 plain").await;
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(home)
    .execute(&pool)
    .await
    .expect("seed the key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(sealed)
    .bind(home)
    .execute(&pool)
    .await
    .expect("seal the claim");

    let widen = |claim: Uuid, allowed: &'static str| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SELECT set_config('epigraph.allow_declassify', $1, true)")
                .bind(allowed)
                .execute(&mut *tx)
                .await
                .expect("the switch");
            sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
                .bind(claim)
                .execute(&mut *tx)
                .await
                .map(|r| r.rows_affected())
                .map_err(DbError::from)
        }
    };
    let e = widen(sealed, "yes").await.expect_err("refused");
    assert_eq!(guard_code(&e), Some(SEALED_CLAIM_WIDENING_REFUSED), "{e:?}");
    assert!(
        matches!(&e, DbError::Refused { kind: RefusalKind::State, message }
                 if message.contains("is SEALED and cannot be made public")),
        "{e:?}"
    );
    let e = widen(plain, "").await.expect_err("not declassified");
    assert_eq!(guard_code(&e), None, "{e:?}");
    assert_eq!(widen(plain, "yes").await.expect("allowed"), 1);
}

fn up_to(max: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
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

async fn migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await.expect("acquire");
    let done = up_to(max).run(&mut *conn).await;
    if done.is_ok() {
        sqlx::query("RESET ALL")
            .execute(&mut *conn)
            .await
            .expect("RESET ALL");
    } else {
        drop(conn.detach());
    }
    done
}

/// Body, attributes, owner and ACL of 547's functions, and its trigger.
async fn catalog(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT concat_ws('|', p.proname, md5(p.prosrc), p.prosecdef, p.provolatile, \
                          p.proconfig, p.proowner::regrole, p.proacl) \
           FROM pg_proc p WHERE p.proname IN ('epigraph_claims_block_widening', \
                                              'epigraph_visibility_act_order') \
         UNION ALL \
         SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t \
          WHERE t.tgname = 'security_events_visibility_act_order' \
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("read the catalog")
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/547-undo.sql"),
    )
    .expect("the 547 undo runbook")
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    Some(e.as_database_error()?.code()?.into_owned())
}

const FOREIGN: &str = "CREATE OR REPLACE FUNCTION public.epigraph_claims_block_widening() \
     RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
     AS $$ BEGIN RETURN NEW; END $$";

#[sqlx::test(migrations = false)]
async fn the_547_undo_restores_the_catalog_below_547(pool: PgPool) {
    migrate(&pool, 546).await.expect("below 547");
    let before = catalog(&pool).await;
    assert_eq!(before.len(), 1, "PREMISE: 238's body alone: {before:?}");
    migrate(&pool, 547).await.expect("547");
    let at = catalog(&pool).await;
    assert_eq!(at.len(), 3, "{at:?}");
    for run in 1..=2 {
        sqlx::raw_sql(&undo_sql())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo, run {run}: {e}"));
        assert_eq!(catalog(&pool).await, before, "run {run}");
    }
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 547")
        .execute(&pool)
        .await
        .expect("forget 547");
    migrate(&pool, 547).await.expect("547 again");
    assert_eq!(catalog(&pool).await, at);
}

#[sqlx::test(migrations = false)]
async fn migration_547_and_its_undo_refuse_a_foreign_body(pool: PgPool) {
    migrate(&pool, 546).await.expect("below 547");
    sqlx::raw_sql(FOREIGN)
        .execute(&pool)
        .await
        .expect("foreign");
    let at = catalog(&pool).await;
    let e = migrate(&pool, 547).await.expect_err("547 refuses");
    let code = match &e {
        sqlx::migrate::MigrateError::Execute(e)
        | sqlx::migrate::MigrateError::ExecuteMigration(e, _) => sqlstate(e),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("55000"), "{e}");

    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses");
    drop(conn.detach());
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(catalog(&pool).await, at, "nothing changed");
}
