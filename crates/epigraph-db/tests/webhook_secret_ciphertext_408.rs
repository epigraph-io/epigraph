//! Migration 408 (backlog ec302794): `webhook_subscriptions` stores the
//! signing secret only as AES-256-GCM ciphertext, nonce and key id.
//!
//! * `the_408_guard_refuses_while_a_plaintext_row_exists`: on a database at the
//!   head below 408 with one pre-408 row, 408 raises (naming ec302794) and
//!   changes nothing; with the row gone it applies;
//! * `at_408_the_table_holds_no_plaintext_column_and_states_the_floors`: no
//!   `secret` column, the three new NOT NULL columns, and the nonce, ciphertext
//!   and key-id floors that replace 085's dropped CHECK; the application role
//!   still reaches the table;
//! * `the_408_undo_restores_085s_shape_and_refuses_a_row`: the runbook puts
//!   085's `secret` column and CHECK back, is idempotent, and refuses while the
//!   table has a row.
//!
//! On the code before 408 the first fails (nothing raises: there is no 408),
//! the second fails on the `secret` column, and the third fails on the
//! missing runbook.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The last migration below 408 in this tree (computed, so a migration merged
/// below 408 later is part of "below").
fn below() -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 408)
        .max()
        .expect("migrations below 408")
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
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = migrator.run(&mut *conn).await.map_err(|e| e.to_string());
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    out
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
    let agent = Uuid::new_v4();
    let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");
    agent
}

/// `(column, data_type, is_nullable)` of every column of the table, by name.
async fn columns(pool: &PgPool) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT column_name::text, data_type::text, is_nullable::text \
           FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'webhook_subscriptions' \
          ORDER BY column_name",
    )
    .fetch_all(pool)
    .await
    .expect("read columns")
}

fn has(cols: &[(String, String, String)], name: &str) -> Option<(String, String)> {
    cols.iter()
        .find(|(c, _, _)| c == name)
        .map(|(_, t, n)| (t.clone(), n.clone()))
}

async fn constraint_names(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT conname::text FROM pg_constraint \
          WHERE conrelid = 'public.webhook_subscriptions'::regclass AND contype = 'c' \
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("read constraints")
}

/// A sealed-secret row as a 408 writer stores it, with the given byte lengths.
async fn insert_sealed(
    pool: &PgPool,
    agent: Uuid,
    ciphertext_len: usize,
    nonce_len: usize,
    key_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO webhook_subscriptions \
             (id, agent_id, url, event_types, secret_ciphertext, secret_nonce, secret_key_id) \
         VALUES ($1, $2, 'https://sink.example/hook', ARRAY[]::text[], $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(agent)
    .bind(vec![7u8; ciphertext_len])
    .bind(vec![9u8; nonce_len])
    .bind(key_id)
    .execute(pool)
    .await
    .map(|_| ())
}

#[sqlx::test(migrations = false)]
async fn the_408_guard_refuses_while_a_plaintext_row_exists(pool: PgPool) {
    migrate(&pool, &up_to(below()))
        .await
        .expect("migrate to the head below 408");
    let agent = seed_agent(&pool).await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO webhook_subscriptions (id, agent_id, url, event_types, secret) \
         VALUES ($1, $2, 'https://sink.example/hook', ARRAY[]::text[], repeat('s', 32))",
    )
    .bind(id)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("a pre-408 row with a plaintext secret");

    let err = migrate(&pool, &up_to(408))
        .await
        .expect_err("408 must refuse while a plaintext row exists");
    assert!(
        err.contains("webhook_subscriptions has rows") && err.contains("ec302794"),
        "the refusal names the table and the backlog item: {err}"
    );
    let cols = columns(&pool).await;
    assert!(
        has(&cols, "secret").is_some() && has(&cols, "secret_ciphertext").is_none(),
        "a refused 408 changes nothing: {cols:?}"
    );
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM webhook_subscriptions WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(kept, 1, "the row and its secret survive the refusal");

    sqlx::query("DELETE FROM webhook_subscriptions")
        .execute(&pool)
        .await
        .expect("empty the table");
    migrate(&pool, &up_to(408))
        .await
        .expect("408 applies once the table is empty");
    let cols = columns(&pool).await;
    assert!(
        has(&cols, "secret").is_none(),
        "408 drops the plaintext column"
    );
    assert!(
        has(&cols, "secret_ciphertext").is_some(),
        "408 adds the ciphertext"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn at_408_the_table_holds_no_plaintext_column_and_states_the_floors(pool: PgPool) {
    let cols = columns(&pool).await;
    assert_eq!(has(&cols, "secret"), None, "no plaintext column: {cols:?}");
    for (name, ty) in [
        ("secret_ciphertext", "bytea"),
        ("secret_nonce", "bytea"),
        ("secret_key_id", "text"),
    ] {
        assert_eq!(
            has(&cols, name),
            Some((ty.to_string(), "NO".to_string())),
            "{name} is {ty} NOT NULL"
        );
    }

    let agent = seed_agent(&pool).await;
    insert_sealed(&pool, agent, 48, 12, "k1")
        .await
        .expect("a 32-byte secret sealed (48 bytes with its tag) under a 12-byte nonce");
    for (ct, nonce, key_id, why) in [
        (
            47,
            12,
            "k1",
            "a ciphertext shorter than a 32-byte secret plus its tag",
        ),
        (48, 11, "k1", "a nonce that is not 12 bytes"),
        (48, 13, "k1", "a nonce that is not 12 bytes"),
        (48, 12, "  ", "a blank key id"),
    ] {
        let err = insert_sealed(&pool, agent, ct, nonce, key_id)
            .await
            .expect_err(why);
        assert!(
            err.to_string().contains("violates check constraint"),
            "{why}: refused by a CHECK, got {err}"
        );
    }

    let names = constraint_names(&pool).await;
    assert!(
        !names
            .iter()
            .any(|n| n == "webhook_subscriptions_secret_min_len"),
        "085's CHECK went with its column: {names:?}"
    );

    let reachable: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('epigraph_app', 'public.webhook_subscriptions', 'SELECT') \
            AND has_table_privilege('epigraph_app', 'public.webhook_subscriptions', 'INSERT') \
            AND has_table_privilege('epigraph_app', 'public.webhook_subscriptions', 'DELETE')",
    )
    .fetch_one(&pool)
    .await
    .expect("privilege probe");
    assert!(reachable, "the application role keeps its table grants");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_408_undo_restores_085s_shape_and_refuses_a_row(pool: PgPool) {
    let undo = repo_file("docs/runbooks/408-undo.sql");

    let agent = seed_agent(&pool).await;
    insert_sealed(&pool, agent, 48, 12, "k1")
        .await
        .expect("a sealed row");
    // On its own connection: the refusal aborts the runbook's open
    // transaction, which is rolled back here as `psql` would on exit.
    let mut conn = pool.acquire().await.expect("acquire");
    let err = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses while a row exists");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("roll the refused undo back");
    drop(conn);
    assert!(
        err.to_string().contains("valid only on an empty table"),
        "the refusal says why: {err}"
    );
    assert!(
        has(&columns(&pool).await, "secret_ciphertext").is_some(),
        "a refused undo changes nothing"
    );
    sqlx::query("DELETE FROM webhook_subscriptions")
        .execute(&pool)
        .await
        .expect("empty the table");

    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
    }
    let cols = columns(&pool).await;
    assert_eq!(
        has(&cols, "secret"),
        Some(("text".to_string(), "NO".to_string())),
        "085's secret text NOT NULL is back: {cols:?}"
    );
    for gone in ["secret_ciphertext", "secret_nonce", "secret_key_id"] {
        assert_eq!(has(&cols, gone), None, "{gone} is dropped");
    }
    assert!(
        constraint_names(&pool)
            .await
            .iter()
            .any(|n| n == "webhook_subscriptions_secret_min_len"),
        "085's secret floor is back"
    );
    let short = sqlx::query(
        "INSERT INTO webhook_subscriptions (id, agent_id, url, event_types, secret) \
         VALUES ($1, $2, 'https://sink.example/hook', ARRAY[]::text[], repeat('s', 31))",
    )
    .bind(Uuid::new_v4())
    .bind(agent)
    .execute(&pool)
    .await;
    assert!(
        short.is_err(),
        "the restored CHECK refuses a 31-byte secret"
    );
}
