//! The executor's two claim writers, the workflow ingest and `add_step`, take
//! the `(content_hash, agent_id)` dedup lock before they INSERT (backlog
//! 5ff7a0c9) and sign the claims they create with the caller's key (backlog
//! 953d5707).
//!
//! The pair is the digest the row stores (scoped to the workflow, except an
//! atom's) and its author. The ingest takes every new claim's lock at once, in key order,
//! before the `workflows` row; `add_step` takes its one lock before the
//! workflow's plan lock.

use std::time::Duration;

use epigraph_crypto::{AgentSigner, SignatureScheme, SignatureVerifier, SignedEntity};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{ClaimRepository, TEXT_LOCK_HOLDER};
use epigraph_ingest::common::ids::{compound_content_hash, content_hash};
use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::builder::build_ingest_plan;
use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;
use sqlx::PgPool;
use uuid::Uuid;

fn extraction(canonical_name: &str) -> WorkflowExtraction {
    WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical_name.to_string(),
            goal: "Lock and sign a workflow's claims".to_string(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: Some("Every claim is locked, then written".to_string()),
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Phase 1".to_string(),
            summary: "One phase with one step".to_string(),
            steps: vec![Step {
                compound: "Write the claims".to_string(),
                rationale: "They are what the test reads".to_string(),
                // An atom is shared by every workflow that states it; these are not.
                operations: vec![
                    format!("Take the locks of {canonical_name}"),
                    format!("Insert the rows of {canonical_name}"),
                ],
                generality: vec![2, 1],
                confidence: 0.9,
                evidence_type: None,
            }],
        }],
        relationships: vec![],
    }
}

/// `(pid, key as objid, granted)` of every dedup lock in this test's database.
async fn dedup_locks(pool: &PgPool) -> Vec<(i32, i64, bool)> {
    sqlx::query_as(
        "SELECT pid, objid::bigint, granted FROM pg_locks \
          WHERE locktype = 'advisory' AND objsubid = 2 \
            AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
            AND classid::bigint = (hashtext('epigraph.claim_dedup')::bigint & 4294967295)",
    )
    .fetch_all(pool)
    .await
    .expect("pg_locks")
}

/// The key a backend waits on, and the keys it holds, once one waits.
async fn waiter(pool: &PgPool) -> Option<(i64, Vec<i64>)> {
    for _ in 0..200 {
        let locks = dedup_locks(pool).await;
        if let Some((pid, key, _)) = locks.iter().find(|(_, _, granted)| !granted) {
            let held = locks
                .iter()
                .filter(|(p, _, granted)| p == pid && *granted)
                .map(|(_, k, _)| *k)
                .collect();
            return Some((*key, held));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

async fn key_of(pool: &PgPool, hash: &[u8], agent: Uuid) -> i32 {
    sqlx::query_scalar("SELECT hashtext(encode($1, 'hex') || $2::text)")
        .bind(hash)
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("key")
}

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

/// `(content_hash, signature, signer_id)`.
type StoredSignature = (Vec<u8>, Option<Vec<u8>>, Option<Uuid>);

/// Each claim carries a v1 claim signature by `public_key` over the digest it
/// stores.
async fn assert_signed(pool: &PgPool, ids: &[Uuid], public_key: &[u8; 32], signer_id: Uuid) {
    let rows: Vec<StoredSignature> =
        sqlx::query_as("SELECT content_hash, signature, signer_id FROM claims WHERE id = ANY($1)")
            .bind(ids)
            .fetch_all(pool)
            .await
            .expect("rows");
    assert_eq!(rows.len(), ids.len(), "every claim is stored");
    for (hash, signature, by) in rows {
        assert_eq!(by, Some(signer_id), "the signer");
        let signature: [u8; 64] = signature.expect("signed").try_into().expect("64 bytes");
        let digest: [u8; 32] = hash.try_into().expect("32 bytes");
        assert_eq!(
            SignatureVerifier::verify_entity(public_key, SignedEntity::Claim, &digest, &signature)
                .expect("well-formed"),
            Some(SignatureScheme::V1),
            "the signature verifies over the stored digest"
        );
    }
}

async fn assert_unsigned(pool: &PgPool, ids: &[Uuid]) {
    let signed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims \
          WHERE id = ANY($1) AND (signature IS NOT NULL OR signer_id IS NOT NULL)",
    )
    .bind(ids)
    .fetch_one(pool)
    .await
    .expect("count");
    assert_eq!(signed, 0, "no key, no signature");
}

/// Ingest `name` on its own transaction; the author is the system agent.
async fn ingest(pool: &PgPool, name: &str, key: Option<(&AgentSigner, Uuid)>) -> Vec<Uuid> {
    let e = extraction(name);
    let plan = build_ingest_plan(&e);
    let ids = plan.claims.iter().map(|c| c.id).collect();
    let mut tx = pool.begin().await.expect("begin");
    let key = key.map(|(signer, signer_id)| EdgeSigningKey { signer, signer_id });
    epigraph_ingest_executor::execute_workflow_ingest_plan(&mut tx, key, &plan, &e)
        .await
        .expect("ingest");
    tx.commit().await.expect("commit");
    ids
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_ingest_signs_its_claims_with_the_callers_key(pool: PgPool) {
    let (signer, signer_id) = registered_signer(&pool).await;
    let signed = ingest(&pool, "signed-workflow", Some((&signer, signer_id))).await;
    assert!(signed.len() > 3, "CALIBRATION: the plan has several claims");
    assert_signed(&pool, &signed, &signer.public_key(), signer_id).await;
    let unsigned = ingest(&pool, "unsigned-workflow", None).await;
    assert_unsigned(&pool, &unsigned).await;
}

/// With the LOWEST key of the plan held elsewhere, the ingest waits on it
/// holding no other dedup lock and before it writes the `workflows` row. The
/// plan is public, so its claims' locks are their texts'.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_ingest_takes_every_dedup_lock_first_in_key_order(pool: PgPool) {
    let plan = build_ingest_plan(&extraction("locked-workflow"));
    let mut keys = Vec::new();
    for c in &plan.claims {
        let key = key_of(&pool, &c.content_hash, TEXT_LOCK_HOLDER).await;
        keys.push((key, c.content_hash));
    }
    keys.sort_unstable();
    let (lowest, hash) = keys[0];

    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, &hash, TEXT_LOCK_HOLDER)
        .await
        .expect("hold the lowest text");
    let writer = pool.clone();
    let task = tokio::spawn(async move { ingest(&writer, "locked-workflow", None).await });
    let (key, held) = waiter(&pool)
        .await
        .expect("the ingest waits on a dedup lock");
    assert_eq!(key, i64::from(lowest) & 0xffff_ffff, "on the lowest key");
    assert!(held.is_empty(), "holding no other dedup lock: {held:?}");
    let touched: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks l WHERE l.granted \
            AND l.relation = 'workflows'::regclass AND l.mode = 'RowExclusiveLock' \
            AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_locks");
    assert!(!touched, "the workflows row is written after the locks");
    holder.commit().await.expect("release");
    let written = task.await.expect("the ingest succeeds");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = ANY($1)")
        .bind(&written)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(stored, i64::try_from(plan.claims.len()).expect("count"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn add_step_takes_its_dedup_locks_before_the_plan_and_signs_the_step(pool: PgPool) {
    let name = "add-step-workflow";
    let ids = ingest(&pool, name, None).await;
    let caller: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(ids[0])
        .fetch_one(&pool)
        .await
        .expect("the plan's author");
    let workflow: Uuid = sqlx::query_scalar("SELECT id FROM workflows WHERE canonical_name = $1")
        .bind(name)
        .fetch_one(&pool)
        .await
        .expect("the workflow");

    // The pair, then the text: a step of a public workflow is public.
    for (keyed, lock) in [(true, caller), (false, TEXT_LOCK_HOLDER)] {
        let (signer, signer_id) = registered_signer(&pool).await;
        let public_key = signer.public_key();
        let text = format!("Added step, keyed {keyed}");
        let hash = compound_content_hash(&content_hash(&text), name);
        let mut holder = pool.begin().await.expect("holder");
        ClaimRepository::lock_content_hash_agent(&mut holder, &hash, lock)
            .await
            .expect("hold the lock");
        let writer = pool.clone();
        let task = tokio::spawn(async move {
            let mut tx = writer.begin().await.expect("begin");
            let key = keyed.then_some(EdgeSigningKey {
                signer: &signer,
                signer_id,
            });
            let r = epigraph_ingest_executor::add_step(&mut tx, key, caller, name, &text, None)
                .await
                .expect("add_step");
            tx.commit().await.expect("commit");
            r.step_claim_id
        });
        waiter(&pool).await.expect("add_step waits on its lock");
        // Its plan lock is still free: another plan edit gets it at once.
        let mut probe = pool.begin().await.expect("probe");
        tokio::time::timeout(
            Duration::from_secs(10),
            epigraph_db::WorkflowRepository::lock_for_plan_edit(&mut probe, workflow),
        )
        .await
        .expect("add_step waits holding the plan lock")
        .expect("plan lock");
        probe.rollback().await.expect("rollback");
        holder.commit().await.expect("release");
        let step = task.await.expect("add_step succeeds");
        if keyed {
            assert_signed(&pool, &[step], &public_key, signer_id).await;
        } else {
            assert_unsigned(&pool, &[step]).await;
        }
    }
}
