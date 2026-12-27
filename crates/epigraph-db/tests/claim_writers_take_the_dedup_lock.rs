//! Every claim writer of this crate takes the `(content_hash, agent_id)` dedup
//! lock before it INSERTs (backlog 5ff7a0c9), and a claim an act inserts is
//! signed with the act's key (backlog 953d5707).
//!
//! `ClaimRepository::create_or_get` finds and inserts under that lock. A
//! writer that inserted without it was invisible to a find running at the same
//! time, which then wrote a second row of the pair.
//!
//! Each writer runs while another transaction holds its pair:
//!
//! * it waits on that lock (`pg_locks`), and the row it inserts appears only
//!   after the release;
//! * a writer that retires a claim waits BEFORE it locks that claim's row
//!   (the pair first, then rows: the order that keeps the lock out of a
//!   deadlock cycle).
//!
//! A writer whose row may be public waits the same way on the lock of its text
//! (`TEXT_LOCK_HOLDER`), which a public legacy create of any agent takes.
//!
//! The ingest-executor's writers are pinned in
//! `epigraph-ingest-executor/tests/workflow_claims_lock_and_sign.rs`, the
//! transports' in the `epigraph-api` and `epigraph-mcp` suites.
//!
//! Runs on the superuser harness: the lock is a pure advisory lock and the
//! writers' tenancy is not what is under test.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::future::Future;
use std::time::Duration;

use epigraph_core::{AgentId, Claim, ClaimId, TenancyDecl, TruthValue};
use epigraph_crypto::{
    AgentSigner, ContentHasher, SignatureScheme, SignatureVerifier, SignedEntity,
};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{
    ClaimRepository, ConsolidateMode, PolicyRepository, SupersedeActor, SupersedeTool,
    TEXT_LOCK_HOLDER,
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

fn truth() -> TruthValue {
    TruthValue::new(0.5).expect("truth")
}

fn claim(content: &str, agent: Uuid) -> Claim {
    Claim::new(
        content.to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        truth(),
    )
}

/// `(waiting, granted)` dedup locks of `pid`.
async fn dedup_locks(pool: &PgPool, pid: i32) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE NOT granted), count(*) FILTER (WHERE granted) \
           FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = $1 AND objsubid = 2 \
            AND classid::bigint = (hashtext('epigraph.claim_dedup')::bigint & 4294967295)",
    )
    .bind(pid)
    .fetch_one(pool)
    .await
    .expect("pg_locks")
}

async fn rows_of(pool: &PgPool, hash: &[u8], agent: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE content_hash = $1 AND agent_id = $2")
        .bind(hash)
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// Run `write` in its own transaction while another one holds the dedup lock
/// of `content` by `agent`. It must wait on that lock, with no row lock on
/// `retired` yet, and complete once the lock is free.
async fn waits_for_the_pair<F, Fut, T>(
    pool: &PgPool,
    what: &str,
    content: &str,
    agent: Uuid,
    retired: &[Uuid],
    write: F,
) -> T
where
    F: FnOnce(Transaction<'static, Postgres>) -> Fut,
    Fut: Future<Output = (Transaction<'static, Postgres>, T)> + Send + 'static,
    T: Send + 'static,
{
    waits_for_the_lock(pool, what, content, agent, agent, retired, write).await
}

/// [`waits_for_the_pair`] for the lock `lock_holder` stands for: `agent`'s pair,
/// or the text ([`TEXT_LOCK_HOLDER`]).
async fn waits_for_the_lock<F, Fut, T>(
    pool: &PgPool,
    what: &str,
    content: &str,
    agent: Uuid,
    lock_holder: Uuid,
    retired: &[Uuid],
    write: F,
) -> T
where
    F: FnOnce(Transaction<'static, Postgres>) -> Fut,
    Fut: Future<Output = (Transaction<'static, Postgres>, T)> + Send + 'static,
    T: Send + 'static,
{
    let hash = ContentHasher::hash(content.as_bytes());
    let before = rows_of(pool, &hash, agent).await;
    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, &hash, lock_holder)
        .await
        .expect("hold the lock");

    let mut tx = pool.begin().await.expect("writer");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");
    let write = write(tx);
    let task = tokio::spawn(async move {
        let (tx, out) = write.await;
        tx.commit().await.expect("commit");
        out
    });
    let mut waited = false;
    for _ in 0..200 {
        if dedup_locks(pool, pid).await.0 > 0 {
            waited = true;
            break;
        }
        if task.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(waited, "{what}: inserted without waiting on the lock");
    if !retired.is_empty() {
        let mut probe = pool.begin().await.expect("probe");
        let free: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM claims WHERE id = ANY($1) ORDER BY id FOR UPDATE SKIP LOCKED",
        )
        .bind(retired)
        .fetch_all(&mut *probe)
        .await
        .expect("probe the retired rows");
        assert_eq!(
            free.len(),
            retired.len(),
            "{what}: waits holding a lock on a row it retires"
        );
    }
    holder.commit().await.expect("release");
    let out = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .unwrap_or_else(|_| panic!("{what}: never finished"))
        .expect("the writer succeeds");
    assert_eq!(
        rows_of(pool, &hash, agent).await,
        before + 1,
        "{what}: one new row of the pair"
    );
    out
}

/// `(content_hash, signature, signer_id)` of a claim.
async fn attestation(pool: &PgPool, id: Uuid) -> (Vec<u8>, Option<Vec<u8>>, Option<Uuid>) {
    sqlx::query_as("SELECT content_hash, signature, signer_id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the claim row")
}

/// `id` carries a v1 claim signature by `public_key` over its stored digest.
async fn assert_signed(
    pool: &PgPool,
    id: Uuid,
    public_key: &[u8; 32],
    signer_id: Uuid,
    what: &str,
) {
    let (hash, signature, by) = attestation(pool, id).await;
    assert_eq!(by, Some(signer_id), "{what}: the signer");
    let signature: [u8; 64] = signature
        .unwrap_or_else(|| panic!("{what}: unsigned"))
        .try_into()
        .expect("64 bytes");
    let digest: [u8; 32] = hash.try_into().expect("32 bytes");
    let scheme =
        SignatureVerifier::verify_entity(public_key, SignedEntity::Claim, &digest, &signature)
            .expect("well-formed");
    assert_eq!(scheme, Some(SignatureScheme::V1), "{what}: the signature");
}

async fn assert_unsigned(pool: &PgPool, id: Uuid, what: &str) {
    let (_, signature, by) = attestation(pool, id).await;
    assert_eq!(
        (signature, by),
        (None, None),
        "{what}: no key, no signature"
    );
}

/// A signer whose key is registered to the agent it returns.
async fn registered_signer(pool: &PgPool) -> (AgentSigner, Uuid) {
    let signer = AgentSigner::generate();
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(id)
        .bind(signer.public_key().to_vec())
        .execute(pool)
        .await
        .expect("seed the signer's agent");
    (signer, id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn supersede_locks_the_pair_first_and_signs_the_replacement(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "supersede-lock").await;
    for keyed in [true, false] {
        let (signer, signer_id) = registered_signer(&pool).await;
        let public_key = signer.public_key();
        let old = fixture::seed_public_claim(&pool, agent, &format!("retired {keyed}")).await;
        let content = format!("the replacement {keyed}");
        let text = content.clone();
        let new = waits_for_the_pair(
            &pool,
            "supersede",
            &content,
            agent,
            &[old],
            |mut tx| async move {
                let key = keyed.then_some(EdgeSigningKey {
                    signer: &signer,
                    signer_id,
                });
                let (new, _) = ClaimRepository::supersede_act_conn(
                    &mut tx,
                    key,
                    ClaimId::from_uuid(old),
                    &text,
                    truth(),
                    "lock probe",
                    SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
                )
                .await
                .expect("supersede");
                (tx, new)
            },
        )
        .await;
        if keyed {
            assert_signed(&pool, new, &public_key, signer_id, "supersede").await;
        } else {
            assert_unsigned(&pool, new, "supersede").await;
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn evolve_step_locks_the_pair_first_and_signs_the_step(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "evolve-lock").await;
    for (edge_type, keyed) in [("supersedes", true), ("revises", true), ("revises", false)] {
        let what = format!("evolve_step {edge_type} keyed={keyed}");
        let (signer, signer_id) = registered_signer(&pool).await;
        let public_key = signer.public_key();
        let parent = fixture::seed_public_claim(&pool, agent, &format!("parent of {what}")).await;
        let content = format!("the step of {what}");
        let text = content.clone();
        let new = waits_for_the_pair(
            &pool,
            &what,
            &content,
            agent,
            &[parent],
            |mut tx| async move {
                let key = keyed.then_some(EdgeSigningKey {
                    signer: &signer,
                    signer_id,
                });
                let r = ClaimRepository::evolve_step_conn(
                    &mut tx,
                    key,
                    ClaimId::from_uuid(parent),
                    &text,
                    edge_type,
                    None,
                    2,
                    agent,
                )
                .await
                .expect("evolve_step");
                (tx, r.new_claim_id)
            },
        )
        .await;
        if keyed {
            assert_signed(&pool, new, &public_key, signer_id, &what).await;
        } else {
            assert_unsigned(&pool, new, &what).await;
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_consolidation_locks_the_pair_first_and_signs_the_merged_claim(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "consolidate-lock").await;
    for keyed in [true, false] {
        let (signer, signer_id) = registered_signer(&pool).await;
        let public_key = signer.public_key();
        let a = fixture::seed_public_claim(&pool, agent, &format!("source a {keyed}")).await;
        let b = fixture::seed_public_claim(&pool, agent, &format!("source b {keyed}")).await;
        let content = format!("the merged claim {keyed}");
        let text = content.clone();
        let new = waits_for_the_pair(
            &pool,
            "consolidate",
            &content,
            agent,
            &[a, b],
            |mut tx| async move {
                let key = keyed.then_some(EdgeSigningKey {
                    signer: &signer,
                    signer_id,
                });
                let r = ClaimRepository::consolidate_act_conn(
                    &mut tx,
                    key,
                    &[a, b],
                    &text,
                    0.6,
                    ConsolidateMode::Merge,
                    "lock probe",
                    agent,
                )
                .await
                .expect("consolidate");
                (tx, r.merged_id)
            },
        )
        .await;
        if keyed {
            assert_signed(&pool, new, &public_key, signer_id, "consolidate").await;
        } else {
            assert_unsigned(&pool, new, "consolidate").await;
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_strict_create_locks_the_pair(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "insert-lock").await;

    let c = claim("a strict create", agent);
    waits_for_the_pair(
        &pool,
        "create_strict",
        "a strict create",
        agent,
        &[],
        |mut tx| async move {
            ClaimRepository::create_strict(&mut tx, &c, TenancyDecl::Inherited)
                .await
                .expect("create_strict");
            (tx, ())
        },
    )
    .await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_policy_challenge_locks_the_pair(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "challenge-lock").await;
    let content = "a policy challenge";
    waits_for_the_pair(
        &pool,
        "insert_challenge",
        content,
        agent,
        &[],
        |mut tx| async move {
            insert_challenge(&mut tx, content, agent, None).await;
            (tx, ())
        },
    )
    .await;
}

/// A public legacy create resolves to any agent's public row of its text and
/// locks the text alone, so the writers whose row may be public take that lock
/// too, and before the rows they retire.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_a_row_that_may_be_public_locks_its_text(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "text-lock").await;
    let old = fixture::seed_public_claim(&pool, agent, "retired by a replacement").await;
    let actor = SupersedeActor::new(agent, SupersedeTool::SupersedeClaim);
    let text = "the replacement's text";
    waits_for_the_lock(
        &pool,
        "supersede",
        text,
        agent,
        TEXT_LOCK_HOLDER,
        &[old],
        |mut tx| async move {
            let old = ClaimId::from_uuid(old);
            ClaimRepository::supersede_act_conn(&mut tx, None, old, text, truth(), "probe", actor)
                .await
                .expect("supersede");
            (tx, ())
        },
    )
    .await;

    let parent = fixture::seed_public_claim(&pool, agent, "an evolved step").await;
    let text = "the new step's text";
    waits_for_the_lock(
        &pool,
        "evolve_step",
        text,
        agent,
        TEXT_LOCK_HOLDER,
        &[parent],
        |mut tx| async move {
            let parent = ClaimId::from_uuid(parent);
            let edge = "supersedes";
            ClaimRepository::evolve_step_conn(&mut tx, None, parent, text, edge, None, 2, agent)
                .await
                .expect("evolve_step");
            (tx, ())
        },
    )
    .await;

    let c = claim("a public strict create", agent);
    waits_for_the_lock(
        &pool,
        "create_strict",
        "a public strict create",
        agent,
        TEXT_LOCK_HOLDER,
        &[],
        |mut tx| async move {
            ClaimRepository::create_strict(&mut tx, &c, TenancyDecl::public(group))
                .await
                .expect("create_strict");
            (tx, ())
        },
    )
    .await;

    let text = "a public policy challenge";
    waits_for_the_lock(
        &pool,
        "insert_challenge",
        text,
        agent,
        TEXT_LOCK_HOLDER,
        &[],
        |mut tx| async move {
            insert_challenge(&mut tx, text, agent, Some(("public", group))).await;
            (tx, ())
        },
    )
    .await;

    let content = "a public claim by id";
    waits_for_the_lock(
        &pool,
        "create by id",
        content,
        agent,
        TEXT_LOCK_HOLDER,
        &[],
        |mut tx| async move {
            ClaimRepository::create_with_id_if_absent_conn(
                &mut tx,
                Uuid::new_v4(),
                content,
                &ContentHasher::hash(content.as_bytes()),
                agent,
                truth(),
                &[],
                TenancyDecl::public(group),
            )
            .await
            .expect("create by id");
            (tx, ())
        },
    )
    .await;

    let content = "a public batch create";
    let mut holder = pool.begin().await.expect("holder");
    let hash = ContentHasher::hash(content.as_bytes());
    ClaimRepository::lock_content_hash_agent(&mut holder, &hash, TEXT_LOCK_HOLDER)
        .await
        .expect("hold the text");
    let (batch_pool, batch) = (pool.clone(), claim(content, agent));
    let task = tokio::spawn(async move {
        ClaimRepository::batch_create(&batch_pool, &[batch], TenancyDecl::public(group)).await
    });
    assert!(
        a_dedup_lock_is_awaited(&pool).await,
        "batch_create: inserted without waiting on the text's lock"
    );
    holder.commit().await.expect("release");
    task.await.expect("join").expect("batch_create");
}

/// A private row answers no public create of its text, so its writer leaves the
/// text's lock alone: another transaction holds it throughout.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_a_private_row_does_not_wait_for_its_text(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "private-text").await;
    let decl = TenancyDecl::group(group);
    let text = "a private text";
    let hash = ContentHasher::hash(text.as_bytes());
    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, &hash, TEXT_LOCK_HOLDER)
        .await
        .expect("hold the text");
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut tx = pool.begin().await.expect("begin");
        ClaimRepository::create_strict(&mut tx, &claim(text, agent), decl)
            .await
            .expect("create_strict");
        insert_challenge(&mut tx, text, agent, Some(("group", group))).await;
        tx.commit().await.expect("commit");
        ClaimRepository::batch_create(&pool, &[claim(text, agent)], decl)
            .await
            .expect("batch_create");
    })
    .await
    .expect("no private writer waits on the text");
    assert_eq!(rows_of(&pool, &hash, agent).await, 3);
}

async fn insert_challenge(
    tx: &mut Transaction<'static, Postgres>,
    content: &str,
    agent: Uuid,
    tenancy: Option<(&str, Uuid)>,
) {
    PolicyRepository::insert_challenge(
        &mut *tx,
        content,
        &ContentHasher::hash(content.as_bytes()),
        agent,
        &serde_json::json!({"status": "pending"}),
        tenancy.map(|(visibility, _)| visibility),
        tenancy.map(|(_, group)| group),
    )
    .await
    .expect("insert_challenge");
}

/// `batch_create` opens its own transaction: observed as a waiter that is not
/// this test's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_create_locks_the_pair(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "batch-lock").await;
    let content = "a batch create";
    let hash = ContentHasher::hash(content.as_bytes());
    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, &hash, agent)
        .await
        .expect("hold the pair");
    let (batch_pool, batch) = (pool.clone(), claim(content, agent));
    let task = tokio::spawn(async move {
        ClaimRepository::batch_create(&batch_pool, &[batch], TenancyDecl::Inherited).await
    });
    assert!(
        a_dedup_lock_is_awaited(&pool).await,
        "batch_create: inserted without waiting on the pair's lock"
    );
    holder.commit().await.expect("release");
    let written = task.await.expect("join").expect("batch_create");
    assert_eq!(written.len(), 1);
}

/// Whether some backend of this test's database comes to wait on a dedup lock.
async fn a_dedup_lock_is_awaited(pool: &PgPool) -> bool {
    for _ in 0..100 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks \
              WHERE locktype = 'advisory' AND NOT granted AND objsubid = 2 \
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                AND classid::bigint = (hashtext('epigraph.claim_dedup')::bigint & 4294967295)",
        )
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waiting > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A create by deterministic id locks when it will write, and takes no lock
/// when the id is stored: a re-ingest of an unchanged document holds none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_by_id_locks_only_a_new_id(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "by-id-lock").await;
    let id = Uuid::new_v4();
    let content = "a claim by id";
    let hash = ContentHasher::hash(content.as_bytes());
    waits_for_the_pair(
        &pool,
        "create by id",
        content,
        agent,
        &[],
        |mut tx| async move {
            let new = ClaimRepository::create_with_id_if_absent_conn(
                &mut tx,
                id,
                content,
                &hash,
                agent,
                truth(),
                &[],
                TenancyDecl::Inherited,
            )
            .await
            .expect("create by id");
            assert!(new);
            (tx, ())
        },
    )
    .await;

    let mut tx = pool.begin().await.expect("begin");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");
    let new = ClaimRepository::create_with_id_if_absent_conn(
        &mut tx,
        id,
        content,
        &hash,
        agent,
        truth(),
        &[],
        TenancyDecl::Inherited,
    )
    .await
    .expect("the id is stored");
    assert!(!new, "CALIBRATION: a hit");
    assert_eq!(
        dedup_locks(&pool, pid).await,
        (0, 0),
        "a create that finds its id takes no dedup lock"
    );
    // The pre-lock decides by the same rule: by id where the entry has one,
    // else by content.
    let other = ContentHasher::hash(b"nothing stores this text").to_vec();
    let locked = ClaimRepository::lock_new_claims(
        &mut tx,
        &[
            (Some(id), other.clone(), agent),
            (None, hash.to_vec(), agent),
            (Some(Uuid::new_v4()), hash.to_vec(), agent),
            (None, other, agent),
        ],
        TenancyDecl::Inherited,
    )
    .await
    .expect("pre-lock");
    assert_eq!(
        locked, 2,
        "the stored id and the stored text are skipped; the new id and the new text are locked"
    );
}

/// The pool entry point holds the lock until its row commits, so it waits like
/// the others (it opens its own transaction).
#[sqlx::test(migrations = "../../migrations")]
async fn a_pooled_create_by_id_locks_the_pair(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "pooled-lock").await;
    let pooled = "a pooled claim by id";
    let pooled_hash = ContentHasher::hash(pooled.as_bytes());
    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, &pooled_hash, agent)
        .await
        .expect("hold the pair");
    let writer = pool.clone();
    let task = tokio::spawn(async move {
        ClaimRepository::create_with_id_if_absent(
            &writer,
            Uuid::new_v4(),
            pooled,
            &pooled_hash,
            agent,
            truth(),
            &[],
            TenancyDecl::Inherited,
        )
        .await
    });
    assert!(
        a_dedup_lock_is_awaited(&pool).await,
        "create by id (pool): inserted without waiting on the pair's lock"
    );
    holder.commit().await.expect("release");
    assert!(task.await.expect("join").expect("the pooled create"));
}

/// What the lock is for: a `create_or_get` that starts while a supersession of
/// the same text by the same agent is still open returns the supersession's
/// row. Without the lock it would find nothing and write a second one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_or_get_converges_on_an_open_supersession(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "supersede-converge").await;
    let viewer = fixture::public_viewer(&pool).await;
    let old = fixture::seed_public_claim(&pool, agent, "to be replaced").await;
    let content = "the same text from two writers";
    let mut act = pool.begin().await.expect("act");
    let (new, _) = ClaimRepository::supersede_act_conn(
        &mut act,
        None,
        ClaimId::from_uuid(old),
        content,
        truth(),
        "converge probe",
        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");

    let (writer, second) = (pool.clone(), claim(content, agent));
    let task = tokio::spawn(async move {
        let mut tx = writer.begin().await.expect("begin");
        let out = ClaimRepository::create_or_get(&mut tx, &viewer, &second, TenancyDecl::Inherited)
            .await
            .expect("create_or_get");
        tx.commit().await.expect("commit");
        out
    });
    assert!(
        a_dedup_lock_is_awaited(&pool).await,
        "the create_or_get waits for the open supersession"
    );
    act.commit().await.expect("commit the act");
    let (found, created) = task.await.expect("join");
    assert_eq!(
        (found.id, created),
        (ClaimId::from_uuid(new), false),
        "it returns the supersession's row"
    );
    let hash = ContentHasher::hash(content.as_bytes());
    assert_eq!(rows_of(&pool, &hash, agent).await, 1, "one row of the pair");
}
