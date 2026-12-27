//! Migration 477: a sealed claim takes no new plaintext evidence in its own
//! group.
//!
//! A seal-commit covers the evidence that exists when it takes its locks. The
//! trigger `evidence_under_seal_guard` refuses (`EVS01`, 42501) a row of the
//! claim's own group that arrives afterwards, or that is re-pointed to a sealed
//! claim, for every session. Evidence another group holds is admitted as before,
//! because the seal leaves such rows alone.
//!
//! The trigger `sealed_claim_owner_guard` refuses (`EVS02`, 42501) the other way
//! the two could meet: the sealed claim moving to a group that holds a plaintext
//! row on it.
//!
//! Red on the base (migration 477 absent): the INSERT of
//! `a_sealed_claims_group_adds_no_evidence_to_it` is written.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_db::refusal_codes::{EVIDENCE_UNDER_SEAL_REFUSED, SEALED_CLAIM_OWNER_REFUSED};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// A group claim, with a ciphertext row when `sealed`.
async fn group_claim(pool: &PgPool, agent: Uuid, group: Uuid, text: &str, sealed: bool) -> Uuid {
    let claim = fixture::seed_group_claim(pool, agent, group, text).await;
    if sealed {
        sqlx::query(
            "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                           encrypted_content) \
             VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
        )
        .bind(claim)
        .bind(group)
        .execute(pool)
        .await
        .expect("seed a ciphertext row");
    }
    claim
}

/// An agent and its group, with an active key epoch.
async fn keyed_group(pool: &PgPool) -> (Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, "477").await;
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed the key epoch");
    (agent, group)
}

async fn insert_evidence<'e, X>(ex: X, claim: Uuid, body: &str) -> Result<Uuid, sqlx::Error>
where
    X: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id) \
         VALUES ($1, 'document', $2, $3) RETURNING id",
    )
    .bind(blake3::hash(body.as_bytes()).as_bytes().as_slice())
    .bind(body)
    .bind(claim)
    .fetch_one(ex)
    .await
}

fn assert_refused<T: std::fmt::Debug>(got: Result<T, sqlx::Error>, what: &str) {
    assert_refused_as(EVIDENCE_UNDER_SEAL_REFUSED, got, what);
}

fn assert_refused_as<T: std::fmt::Debug>(code: &str, got: Result<T, sqlx::Error>, what: &str) {
    let err = got.expect_err(what);
    let db = err.as_database_error().expect("a database refusal");
    assert_eq!(db.code().as_deref(), Some("42501"), "{what}: {db}");
    assert!(
        db.message().starts_with(&format!("{code}: ")),
        "{what}: {db}"
    );
}

/// On the harness's superuser pool on purpose: the guard has no exemption for a
/// privileged session, so the most privileged one is the strongest case.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claims_group_adds_no_evidence_to_it(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let sealed = group_claim(&pool, agent, group, "a sealed subject", true).await;
    let open = group_claim(&pool, agent, group, "an open subject", false).await;

    assert_refused(
        insert_evidence(&pool, sealed, "late").await,
        "an INSERT under a sealed claim",
    );
    let elsewhere = insert_evidence(&pool, open, "on the open claim")
        .await
        .expect("an unsealed claim takes evidence");
    assert_refused(
        sqlx::query("UPDATE evidence SET claim_id = $2 WHERE id = $1")
            .bind(elsewhere)
            .bind(sealed)
            .execute(&pool)
            .await,
        "a row re-pointed to a sealed claim",
    );
    sqlx::query("UPDATE evidence SET raw_content = 'edited' WHERE id = $1")
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("an UPDATE that does not name claim_id is not judged");

    // Unsealed again, the claim takes evidence.
    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("drop the ciphertext row");
    insert_evidence(&pool, sealed, "late")
        .await
        .expect("after an unseal the row is admitted");
}

/// The seal leaves evidence another group holds in plaintext, so a new row of
/// that kind is no different from the ones already there.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_evidence_row_may_be_repointed_to_a_sealed_claim(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "477 other").await;
    let sealed = group_claim(&pool, agent, group, "a sealed subject", true).await;
    let open = group_claim(&pool, agent, group, "an open subject", false).await;
    let held = insert_evidence(&pool, open, "held").await.expect("seed");
    // Held the way the operator `hide` holds a row: a pin, then the owner.
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test')",
    )
    .bind(held)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("pin");
    sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
        .bind(held)
        .bind(other)
        .execute(&pool)
        .await
        .expect("hold it in the other group");
    sqlx::query("UPDATE evidence SET claim_id = $2 WHERE id = $1")
        .bind(held)
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("another group's row is admitted");
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE id = $1")
        .bind(held)
        .fetch_one(&pool)
        .await
        .expect("read the owner");
    assert_eq!(
        owner, other,
        "CALIBRATION: the row is still the other group's"
    );
}

/// An INSERT that starts while a seal holds the claim waits for it, and is then
/// judged against what the seal committed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_insert_that_races_a_seal_is_judged_after_it(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let claim = group_claim(&pool, agent, group, "a racing subject", false).await;

    let mut seal = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(claim)
        .execute(&mut *seal)
        .await
        .expect("the seal's claim lock");
    let mut insert = Box::pin(insert_evidence(&pool, claim, "racing"));
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut insert).await;
    assert!(early.is_err(), "the INSERT must wait: {early:?}");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(&mut *seal)
    .await
    .expect("the ciphertext row");
    seal.commit().await.expect("the seal commits");
    assert_refused(insert.await, "the INSERT that waited");
}

/// Give an evidence row its own ciphertext record, as the seal does.
async fn encrypt_evidence(pool: &PgPool, evidence: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                          encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(evidence)
    .bind(group)
    .execute(pool)
    .await
    .expect("the evidence row's ciphertext record");
    sqlx::query("UPDATE evidence SET raw_content = '[sealed]' WHERE id = $1")
        .bind(evidence)
        .execute(pool)
        .await
        .expect("blank the body");
}

async fn seal_claim(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("the claim's ciphertext record");
}

/// Hold a row in another group the way the operator `hide` does: a pin, then
/// the owner.
async fn hold(pool: &PgPool, evidence: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test')",
    )
    .bind(evidence)
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .expect("pin");
    sqlx::query("UPDATE evidence SET owner_group_id = $2, visibility = 'group' WHERE id = $1")
        .bind(evidence)
        .bind(group)
        .execute(pool)
        .await
        .expect("hold it in the other group");
}

async fn owner_of(pool: &PgPool, evidence: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE id = $1")
        .bind(evidence)
        .fetch_one(pool)
        .await
        .expect("read the owner")
}

/// The owner judged is the one the row ends the statement with. An INSERT may
/// name any owner; the tenancy triggers then give the row its claim's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_settles_in_the_claims_group_is_refused_whatever_owner_it_named(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "477 other").await;
    let sealed = group_claim(&pool, agent, group, "a sealed subject", true).await;
    let open = group_claim(&pool, agent, group, "an open subject", false).await;
    let insert = |claim: Uuid| {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id, \
                                   owner_group_id, visibility) \
             VALUES ($1, 'document', 'late', $2, $3, 'group') RETURNING id",
        )
        .bind(blake3::hash(b"late").as_bytes().to_vec())
        .bind(claim)
        .bind(other)
        .fetch_one(&pool)
    };
    let settled = insert(open).await.expect("an open claim takes it");
    assert_eq!(
        owner_of(&pool, settled).await,
        group,
        "CALIBRATION: the row ends in its claim's group, not the one it named"
    );
    assert_refused(insert(sealed).await, "an INSERT naming another owner");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(sealed)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 0);
}

/// A held row that returns to its claim's group is judged when it returns.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_row_does_not_return_to_a_claim_sealed_since(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "477 other").await;
    let claim = group_claim(&pool, agent, group, "sealed later", false).await;
    let held = insert_evidence(&pool, claim, "held").await.expect("seed");
    let writers = insert_evidence(&pool, claim, "a writer's")
        .await
        .expect("seed");
    hold(&pool, held, other).await;
    sqlx::query("UPDATE evidence SET writer_owned = true, owner_group_id = $2 WHERE id = $1")
        .bind(writers)
        .bind(other)
        .execute(&pool)
        .await
        .expect("a writer-owned row");
    seal_claim(&pool, claim, group).await;

    // The two statements the operator's reverse of `hide` runs.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("DELETE FROM evidence_visibility_pins WHERE evidence_id = $1")
        .bind(held)
        .execute(&mut *tx)
        .await
        .expect("drop the pin");
    assert_refused(
        sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
            .bind(held)
            .bind(group)
            .execute(&mut *tx)
            .await,
        "un-hiding a plaintext row",
    );
    drop(tx);

    // The flag alone moves no row: it stays the writer's. Its owner is judged
    // when it changes.
    sqlx::query("UPDATE evidence SET writer_owned = false WHERE id = $1")
        .bind(writers)
        .execute(&pool)
        .await
        .expect("the flag alone");
    assert_eq!(owner_of(&pool, writers).await, other);
    assert_refused(
        sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
            .bind(writers)
            .bind(group)
            .execute(&pool)
            .await,
        "a writer's row re-owned to the claim's group",
    );
    for id in [held, writers] {
        assert_eq!(owner_of(&pool, id).await, other);
    }
}

/// A sealed claim still changes group, and its encrypted evidence with it. A
/// plaintext row the move would carry into the claim's group stops it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_moves_group_with_its_encrypted_evidence(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, next) = fixture::seed_agent_with_group(&pool, "477 next").await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "477 other").await;
    let claim = group_claim(&pool, agent, group, "a sealed subject", false).await;
    let own = insert_evidence(&pool, claim, "own").await.expect("seed");
    let held = insert_evidence(&pool, claim, "held").await.expect("seed");
    hold(&pool, held, other).await;
    encrypt_evidence(&pool, own, group).await;
    seal_claim(&pool, claim, group).await;

    let move_to = |to: Uuid| {
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(to)
            .execute(&pool)
    };
    move_to(next).await.expect("the sealed claim moves");
    assert_eq!(owner_of(&pool, own).await, next, "its evidence follows it");
    assert_eq!(owner_of(&pool, held).await, other, "the held row does not");

    // Without its ciphertext record the same row is plaintext, and stays put.
    sqlx::query("DELETE FROM evidence_encryption WHERE evidence_id = $1")
        .bind(own)
        .execute(&pool)
        .await
        .expect("drop the record");
    assert_refused(move_to(group).await, "a move that carries a plaintext row");
    assert_eq!(owner_of(&pool, own).await, next);
}

/// A row that stays another group's is admitted under a sealed claim.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_writer_owned_row_is_admitted_under_a_sealed_claim(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "477 other").await;
    let sealed = group_claim(&pool, agent, group, "a sealed subject", true).await;
    let open = group_claim(&pool, agent, group, "an open subject", false).await;
    let row = insert_evidence(&pool, open, "the writer's")
        .await
        .expect("seed");
    sqlx::query("UPDATE evidence SET writer_owned = true, owner_group_id = $2 WHERE id = $1")
        .bind(row)
        .bind(other)
        .execute(&pool)
        .await
        .expect("a writer-owned row");
    sqlx::query("UPDATE evidence SET claim_id = $2 WHERE id = $1")
        .bind(row)
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("admitted");
    assert_eq!(owner_of(&pool, row).await, other);
}

/// An owner UPDATE of an evidence row takes no foreign-key lock on the claim, so
/// the guard's own lock is what makes it wait for a seal in progress.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_change_that_races_a_seal_is_judged_after_it(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "477 other").await;
    let claim = group_claim(&pool, agent, group, "a racing subject", false).await;
    let held = insert_evidence(&pool, claim, "held").await.expect("seed");
    hold(&pool, held, other).await;

    let mut seal = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(claim)
        .execute(&mut *seal)
        .await
        .expect("the seal's claim lock");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(&mut *seal)
    .await
    .expect("the ciphertext row");
    let mut change = Box::pin(
        sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
            .bind(held)
            .bind(group)
            .execute(&pool),
    );
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut change).await;
    assert!(early.is_err(), "the owner UPDATE must wait: {early:?}");
    seal.commit().await.expect("the seal commits");
    assert_refused(change.await, "the owner UPDATE that waited");
    assert_eq!(owner_of(&pool, held).await, other);
}

/// A sealed claim does not move to a group that holds a plaintext row on it. It
/// moves to any other, and to that one once the row is gone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_does_not_move_to_a_group_that_holds_plaintext_on_it(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, holder) = fixture::seed_agent_with_group(&pool, "477 holder").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "477 third").await;
    let sealed = group_claim(&pool, agent, group, "a sealed subject", false).await;
    let open = group_claim(&pool, agent, group, "an open subject", false).await;
    for claim in [sealed, open] {
        let held = insert_evidence(&pool, claim, "held").await.expect("seed");
        hold(&pool, held, holder).await;
    }
    seal_claim(&pool, sealed, group).await;
    let move_to = |claim: Uuid, group: Uuid| {
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(group)
            .execute(&pool)
    };
    assert_refused_as(
        SEALED_CLAIM_OWNER_REFUSED,
        move_to(sealed, holder).await,
        "a move to the holder's group",
    );
    move_to(open, holder).await.expect("an open claim moves");
    move_to(sealed, third)
        .await
        .expect("a sealed claim moves to a group that holds nothing on it");
    sqlx::query("DELETE FROM evidence WHERE claim_id = $1")
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("drop the held row");
    move_to(sealed, holder)
        .await
        .expect("nothing in plaintext there any more");
}

/// A plaintext row on its way into the group a sealed claim is moving to waits for
/// the move, and is judged against the claim's new owner.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_change_that_races_the_claims_move_is_judged_after_it(pool: PgPool) {
    let (agent, group) = keyed_group(&pool).await;
    let (_, holder) = fixture::seed_agent_with_group(&pool, "477 holder").await;
    let (_, next) = fixture::seed_agent_with_group(&pool, "477 next").await;
    let claim = group_claim(&pool, agent, group, "a moving subject", false).await;
    let held = insert_evidence(&pool, claim, "held").await.expect("seed");
    hold(&pool, held, holder).await;
    seal_claim(&pool, claim, group).await;

    let mut moving = pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(next)
        .execute(&mut *moving)
        .await
        .expect("nothing in plaintext there yet");
    let mut change = Box::pin(
        sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
            .bind(held)
            .bind(next)
            .execute(&pool),
    );
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut change).await;
    assert!(early.is_err(), "the evidence must wait: {early:?}");
    moving.commit().await.expect("the move commits");
    assert_refused(change.await, "a row into the claim's new group");
    assert_eq!(owner_of(&pool, held).await, holder);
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

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// This migration's number: the undo test compares the ladder up to it with the
/// ladder below it.
const MIGRATION: i64 = 477;

/// The `public` catalog 477 can touch: relations with their ACL, triggers,
/// and functions with their ACL.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'fn ' || p.oid::regprocedure::text || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

#[sqlx::test(migrations = false)]
async fn the_477_undo_returns_the_catalog_below_477(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION - 1)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(MIGRATION)).await;
    let through = catalog(&pool).await;
    let added: Vec<&String> = through.difference(&before).collect();
    assert_eq!(added.len(), 4, "two functions, two triggers: {added:?}");
    for name in [
        "trg evidence.evidence_under_seal_guard",
        "fn epigraph_evidence_under_seal_guard()",
        "trg claims.sealed_claim_owner_guard",
        "fn epigraph_sealed_claim_owner_guard()",
    ] {
        assert!(
            added.iter().any(|e| e.starts_with(name)),
            "CALIBRATION: 477 adds {name}: {added:?}"
        );
    }

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/477-undo.sql"),
    )
    .expect("docs/runbooks/477-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            catalog(&pool).await,
            before,
            "after the {run} run the catalog is exactly the one below 477"
        );
    }
}
