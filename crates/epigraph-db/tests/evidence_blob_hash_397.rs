//! Migration 397 (`evidence.blob_hash`, backlog 6e68279f) and its rollback,
//! `docs/runbooks/397-undo.sql`.
//!
//! On a database migrated through 397 the column is exactly a nullable
//! `bytea` with no default, an evidence row that existed before 397 reads
//! NULL, a 32-byte digest is stored and read back while a digest of any other
//! width is refused by the CHECK, the undo leaves the `public` catalog exactly
//! as it was below 397, a second run of the undo changes nothing, and 397
//! applies again afterwards.

#[path = "viewer_fixture.rs"]
mod fixture;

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

async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col evidence.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) \
                || ' ' || a.attnotnull::text || ' ' \
                || COALESCE(pg_get_expr(d.adbin, d.adrelid), '-') \
           FROM pg_attribute a \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
          WHERE a.attrelid = 'public.evidence'::regclass AND a.attnum > 0 \
            AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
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

/// A group claim and one evidence row on it, written as the superuser harness.
async fn seed_evidence(pool: &PgPool, tag: &str) -> Uuid {
    let (agent, group) = fixture::seed_agent_with_group(pool, &format!("397-{tag}")).await;
    let claim = fixture::seed_group_claim(
        pool,
        agent,
        group,
        &format!("blob-hash-397 claim {tag} {}", Uuid::new_v4()),
    )
    .await;
    fixture::seed_evidence(pool, claim, "document").await
}

/// 397 adds exactly its column and CHECK; a row from before it reads NULL;
/// the undo returns the catalog to what it was below 397, twice; and 397
/// applies again on the undone schema. The baseline is 396, not the highest
/// migration on the branch that added 397: slots below it may land later, and
/// must not count as 397's change.
#[sqlx::test(migrations = false)]
async fn the_397_column_is_a_nullable_digest_and_its_undo_returns_the_catalog_below_397(
    pool: PgPool,
) {
    migrate(&pool, &up_to(396)).await;
    let before = catalog(&pool).await;
    let existing = seed_evidence(&pool, "pre-397").await;

    migrate(&pool, &up_to(397)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    assert_eq!(
        added,
        BTreeSet::from([
            &"col evidence.blob_hash bytea false -".to_string(),
            &"con evidence.evidence_blob_hash_is_blake3 CHECK (((blob_hash IS NULL) OR \
              (octet_length(blob_hash) = 32)))"
                .to_string(),
        ]),
        "397 adds exactly its nullable, default-less column and its width CHECK"
    );
    assert!(
        before.difference(&through).next().is_none(),
        "397 removes nothing"
    );
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT blob_hash FROM evidence WHERE id = $1")
            .bind(existing)
            .fetch_one(&pool)
            .await
            .expect("the existing row's digest");
    assert_eq!(stored, None, "a row from before 397 names no blob");

    let undo = repo_file("docs/runbooks/397-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 397"
        );
    }

    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 397")
        .execute(&pool)
        .await
        .expect("drop 397's ledger row");
    migrate(&pool, &up_to(397)).await;
    assert_eq!(
        catalog(&pool).await,
        through,
        "397 re-applies after its undo"
    );
}

/// A BLAKE3-width digest is stored and read back byte for byte; a digest of
/// any other width (a hex string's bytes, a truncated digest, an empty value)
/// is refused with the CHECK's violation (23514) and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn blob_hash_stores_a_blake3_digest_and_refuses_any_other_width(pool: PgPool) {
    let evidence = seed_evidence(&pool, "width").await;
    let digest = blake3::hash(b"blob-hash-397 artifact bytes");

    sqlx::query("UPDATE evidence SET blob_hash = $2 WHERE id = $1")
        .bind(evidence)
        .bind(digest.as_bytes().as_slice())
        .execute(&pool)
        .await
        .expect("a 32-byte digest is stored");
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT blob_hash FROM evidence WHERE id = $1")
            .bind(evidence)
            .fetch_one(&pool)
            .await
            .expect("read the digest");
    assert_eq!(stored.as_deref(), Some(digest.as_bytes().as_slice()));

    let hex = digest.to_hex();
    for (what, bad) in [
        ("the hex text's bytes", hex.as_bytes().to_vec()),
        ("a 31-byte prefix", digest.as_bytes()[..31].to_vec()),
        ("an empty value", Vec::new()),
    ] {
        let err = sqlx::query("UPDATE evidence SET blob_hash = $2 WHERE id = $1")
            .bind(evidence)
            .bind(&bad)
            .execute(&pool)
            .await
            .expect_err(what);
        let code = err
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.into_owned()));
        assert_eq!(code.as_deref(), Some("23514"), "{what}: {err}");
    }
    let still: Option<Vec<u8>> = sqlx::query_scalar("SELECT blob_hash FROM evidence WHERE id = $1")
        .bind(evidence)
        .fetch_one(&pool)
        .await
        .expect("re-read the digest");
    assert_eq!(
        still.as_deref(),
        Some(digest.as_bytes().as_slice()),
        "a refused write leaves the stored digest"
    );
}
