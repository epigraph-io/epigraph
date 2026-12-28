//! `reembed` must never select a sealed row, on either table.
//!
//! # Why this is worth a test of its own
//!
//! `reembed` is the documented recovery path for the 3072-d column a
//! privatization unseal does not restore, so it is deliberately run over
//! corpora that contain sealed rows. A seal nulls `embedding_3072` and replaces
//! the text column with a constant-shaped sentinel — which is exactly the shape
//! `embedding_3072 IS NULL AND length(<text>) > 0` selects. The tool's selection
//! rule and the seal's output agree unless something says otherwise.
//!
//! What a missing exclusion costs is not a failed run: it is a successful one
//! that writes a vector into a live ANN column on every sealed row, permanently
//! (the column is no longer NULL, so no later run revisits it) and silently.
//!
//! # The fixture seals the two tables SEPARATELY, and that is the point
//!
//! A claim is sealed iff `claim_encryption` holds its id; an evidence row is
//! sealed iff `evidence_encryption` holds ITS OWN id. The fixture therefore
//! seeds a sealed evidence row under an unsealed claim, and an unsealed one under
//! a SEALED claim. Neither is sent: the second is held for its claim, by the
//! rule of the API's evidence job.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use epigraph_cli::reembed::{run, ReembedConfig, ReembedTarget};
use epigraph_embeddings::{
    EmbeddingConfig, EmbeddingError, EmbeddingService, MockProvider, TokenUsage,
};

const EPOCH: i32 = 0;

struct Corpus {
    plain_claim: Uuid,
    sealed_claim: Uuid,
    /// An unsealed evidence row of the unsealed claim.
    plain_evidence: Uuid,
    /// An unsealed evidence row hanging off the SEALED claim.
    evidence_of_sealed: Uuid,
    sealed_evidence: Uuid,
}

async fn seed_claim(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, \
                             visibility, owner_group_id, embedding_3072) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, 'group', $3, NULL) \
         RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn seed_evidence(pool: &PgPool, claim_id: Uuid, raw: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content, \
                               embedding_3072) \
         VALUES ($1, 'document', sha256($2::bytea), $2, NULL) \
         RETURNING id",
    )
    .bind(claim_id)
    .bind(raw)
    .fetch_one(pool)
    .await
    .expect("seed evidence")
}

async fn seed(pool: &PgPool) -> Corpus {
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'reembed-seal-test', 'system', \
                 ARRAY['test']) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent");

    // A `personal` group carries an empty `public_key` (only `kind='team'` may
    // carry 32 bytes, per `groups_public_key_shape`). Nothing here exercises the
    // key ceremony; the group and its epoch exist because `claim_encryption`
    // and `evidence_encryption` have foreign keys onto them.
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ('reembed seal target', 'did:epigraph:personal:' || $1::text, ''::bytea, \
                 'personal', $1) \
         RETURNING id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed group");

    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(group)
        .bind(EPOCH)
        .execute(pool)
        .await
        .expect("seed active key epoch");

    let plain_claim = seed_claim(pool, agent, group, "reembed-seal-test plaintext claim").await;
    let sealed_claim = seed_claim(
        pool,
        agent,
        group,
        "reembed-seal-test claim about to be sealed",
    )
    .await;

    let plain_evidence =
        seed_evidence(pool, plain_claim, "reembed-seal-test evidence plaintext").await;
    // Hung off the claim that is sealed next: this row is NOT sealed and its text
    // is real. Written before the seal, because a sealed claim's group adds no
    // plaintext evidence to it (migration 477).
    let evidence_of_sealed =
        seed_evidence(pool, sealed_claim, "reembed-seal-test evidence left open").await;

    // The sentinel the seal actually writes, so the `length(content) > 0` guard
    // is exercised against the real shape rather than against a string this
    // test invented.
    sqlx::query("UPDATE claims SET content = $2 WHERE id = $1")
        .bind(sealed_claim)
        .bind(format!(
            "[sealed:x{}]",
            sealed_claim.to_string().replace('-', "")
        ))
        .execute(pool)
        .await
        .expect("write the seal sentinel");

    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, $3, 'fully_private', ''::bytea)",
    )
    .bind(sealed_claim)
    .bind(group)
    .bind(EPOCH)
    .execute(pool)
    .await
    .expect("seal the claim");

    let sealed_evidence = seed_evidence(pool, plain_claim, "[sealed]").await;

    sqlx::query(
        "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                          encrypted_content) \
         VALUES ($1, $2, $3, 'fully_private', ''::bytea)",
    )
    .bind(sealed_evidence)
    .bind(group)
    .bind(EPOCH)
    .execute(pool)
    .await
    .expect("seal the evidence row");

    Corpus {
        plain_claim,
        sealed_claim,
        plain_evidence,
        evidence_of_sealed,
        sealed_evidence,
    }
}

async fn has_vector(pool: &PgPool, table: &str, id: Uuid) -> bool {
    let present: bool = sqlx::query_scalar(&format!(
        "SELECT embedding_3072 IS NOT NULL FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read embedding_3072");
    present
}

async fn reembed(pool: &PgPool, target: ReembedTarget) {
    run(
        pool,
        ReembedConfig {
            target,
            batch_size: 16,
            embedding_provider: Arc::new(MockProvider::new(EmbeddingConfig::openai(3072))),
            checkpoint_path: None,
            send_held: Vec::new(),
        },
    )
    .await
    .expect("reembed run");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reembed_run_writes_no_vector_onto_a_sealed_row(pool: PgPool) {
    let corpus = seed(&pool).await;

    reembed(&pool, ReembedTarget::Claims).await;
    reembed(&pool, ReembedTarget::Evidence).await;

    // POSITIVE ARM FIRST. An exclusion that selected nothing would satisfy
    // every assertion below it, and the observable result — a corpus that is
    // never re-embedded — is the failure this tool exists to prevent.
    assert!(
        has_vector(&pool, "claims", corpus.plain_claim).await,
        "an unsealed claim must still be re-embedded"
    );
    assert!(
        has_vector(&pool, "evidence", corpus.plain_evidence).await,
        "an unsealed evidence row of an unsealed claim must still be re-embedded"
    );

    assert!(
        !has_vector(&pool, "claims", corpus.sealed_claim).await,
        "a sealed claim must not be given a vector derived from its seal sentinel"
    );
    assert!(
        !has_vector(&pool, "evidence", corpus.sealed_evidence).await,
        "a sealed evidence row must not be given a vector derived from its seal sentinel"
    );
    assert!(
        !has_vector(&pool, "evidence", corpus.evidence_of_sealed).await,
        "an evidence row under a sealed claim is held"
    );
}

/// A `MockProvider` that SEALS one claim the first time it is asked for
/// vectors: inside the window between `fetch_batch` selecting the row and the
/// UPDATE writing its vector (the provider round trip on every batch), where a
/// concurrent privatization seal can land.
struct SealingProvider {
    inner: MockProvider,
    pool: PgPool,
    victim: Uuid,
    group: Uuid,
    fired: AtomicBool,
}

#[async_trait]
impl EmbeddingService for SealingProvider {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.inner.generate(text).await
    }

    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        if !self.fired.swap(true, Ordering::SeqCst) {
            sqlx::query(
                "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                               encrypted_content) \
                 VALUES ($1, $2, $3, 'fully_private', ''::bytea)",
            )
            .bind(self.victim)
            .bind(self.group)
            .bind(EPOCH)
            .execute(&self.pool)
            .await
            .expect("seal the victim mid-batch");
        }
        self.inner.batch_generate(texts).await
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn token_usage(&self) -> TokenUsage {
        self.inner.token_usage()
    }

    fn reset_token_usage(&self) {
        self.inner.reset_token_usage();
    }

    async fn health_check(&self) -> Result<(), EmbeddingError> {
        self.inner.health_check().await
    }
}

/// An evidence row whose CLAIM is sealed while the provider answers is not given
/// the vector either.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_of_a_claim_sealed_mid_batch_is_not_written(pool: PgPool) {
    let corpus = seed(&pool).await;
    let group: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(corpus.plain_claim)
        .fetch_one(&pool)
        .await
        .expect("the claim's group");
    let provider = Arc::new(SealingProvider {
        inner: MockProvider::new(EmbeddingConfig::openai(3072)),
        pool: pool.clone(),
        victim: corpus.plain_claim,
        group,
        fired: AtomicBool::new(false),
    });
    let summary = run(
        &pool,
        ReembedConfig {
            target: ReembedTarget::Evidence,
            batch_size: 10,
            embedding_provider: provider.clone(),
            checkpoint_path: None,
            send_held: Vec::new(),
        },
    )
    .await
    .expect("reembed run");
    assert!(provider.fired.load(Ordering::SeqCst), "calibration");
    assert_eq!((summary.rows_written, summary.rows_skipped), (0, 1));
    assert!(!has_vector(&pool, "evidence", corpus.plain_evidence).await);
}

/// A claim sealed AFTER `fetch_batch` selected it must neither get a vector
/// nor abort the run. Without the write-time seal re-check, migration 212's
/// row trigger refuses the UPDATE (42501) and `run` returns Err, stopping the
/// whole corpus pass; before 212 the same UPDATE wrote a plaintext-derived
/// vector onto the now-sealed row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_sealed_mid_batch_is_skipped_not_fatal(pool: PgPool) {
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'reembed-seal-race', 'system', \
                 ARRAY['test']) \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed agent");
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ('reembed seal race', 'did:epigraph:personal:' || $1::text, ''::bytea, \
                 'personal', $1) \
         RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed group");
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(group)
        .bind(EPOCH)
        .execute(&pool)
        .await
        .expect("seed active key epoch");
    let live = seed_claim(&pool, agent, group, "reembed-seal-race live claim").await;
    let victim = seed_claim(&pool, agent, group, "reembed-seal-race sealed mid-batch").await;

    let provider = Arc::new(SealingProvider {
        inner: MockProvider::new(EmbeddingConfig::openai(3072)),
        pool: pool.clone(),
        victim,
        group,
        fired: AtomicBool::new(false),
    });
    let summary = run(
        &pool,
        ReembedConfig {
            target: ReembedTarget::Claims,
            batch_size: 10,
            embedding_provider: provider.clone(),
            checkpoint_path: None,
            send_held: Vec::new(),
        },
    )
    .await
    .expect("a claim sealed between fetch and update must not abort the run");

    assert!(
        provider.fired.load(Ordering::SeqCst),
        "calibration: the seal really ran inside the batch window"
    );
    let has_3072 = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT embedding_3072 IS NOT NULL FROM claims WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("read embedding_3072")
        }
    };
    assert!(
        has_3072(live).await,
        "calibration: the claim still unsealed at update time is re-embedded"
    );
    assert!(
        !has_3072(victim).await,
        "a claim sealed mid-batch must not be given a 3072 vector"
    );
    assert_eq!(
        summary.rows_written, 1,
        "rows_written counts rows actually written, not rows fetched"
    );
}
