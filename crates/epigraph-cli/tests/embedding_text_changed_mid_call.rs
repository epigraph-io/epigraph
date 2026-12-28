//! The embedding maintenance tools store a vector only over the text it was
//! computed from, and only on a claim still owed one, whatever happens to the
//! claim while the provider answers.
//!
//! Both tools read a text, call the provider, then write. A claim edited in
//! that window got the old text's vector, and since both select only rows with
//! no vector, no later run replaced it. The provider here makes the change
//! itself, so it always lands in the window.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::Arc;

use async_trait::async_trait;
use epigraph_cli::embed_backfill::backfill_claims;
use epigraph_cli::reembed::{run, ReembedConfig, ReembedTarget};
use epigraph_embeddings::{
    EmbeddingConfig, EmbeddingError, EmbeddingService, MockProvider, TokenUsage,
};
use sqlx::PgPool;
use uuid::Uuid;

/// Runs `change` on the database during every call, then answers.
struct ChangingProvider {
    inner: MockProvider,
    pool: PgPool,
    change: String,
}

impl ChangingProvider {
    fn new(pool: &PgPool, dimension: usize, change: String) -> Self {
        Self {
            inner: MockProvider::new(EmbeddingConfig::openai(dimension)),
            pool: pool.clone(),
            change,
        }
    }

    async fn change(&self) {
        sqlx::raw_sql(&self.change)
            .execute(&self.pool)
            .await
            .expect("change the claim during the provider call");
    }
}

#[async_trait]
impl EmbeddingService for ChangingProvider {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.change().await;
        self.inner.generate(text).await
    }

    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        self.change().await;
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

fn edit(id: Uuid) -> String {
    format!(
        "UPDATE claims SET content = 'edited', content_hash = sha256('edited'::bytea) \
          WHERE id = '{id}'"
    )
}

/// The claim's vector in `column`, as text.
async fn vector(pool: &PgPool, column: &str, id: Uuid) -> Option<String> {
    sqlx::query_scalar(&format!("SELECT {column}::text FROM claims WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the vector")
}

#[sqlx::test(migrations = "../../migrations")]
async fn reembed_stores_no_vector_of_a_text_the_claim_no_longer_says(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "mid-call").await;
    let edited = fixture::seed_public_claim(&pool, agent, "mid-call edited").await;
    let kept = fixture::seed_public_claim(&pool, agent, "mid-call kept").await;
    let config = |provider: Arc<dyn EmbeddingService>| ReembedConfig {
        target: ReembedTarget::Claims,
        batch_size: 10,
        embedding_provider: provider,
        checkpoint_path: None,
        send_held: Vec::new(),
    };

    let provider = ChangingProvider::new(&pool, 3072, edit(edited));
    let summary = run(&pool, config(Arc::new(provider))).await.expect("run");
    assert_eq!(
        vector(&pool, "embedding_3072", edited).await,
        None,
        "the old text's vector was stored"
    );
    assert!(vector(&pool, "embedding_3072", kept).await.is_some());
    assert_eq!(summary.rows_written, 1);

    // Still owed one: the next run embeds what it says now.
    let provider = MockProvider::new(EmbeddingConfig::openai(3072));
    let summary = run(&pool, config(Arc::new(provider))).await.expect("run");
    assert_eq!(summary.rows_written, 1);
    assert!(vector(&pool, "embedding_3072", edited).await.is_some());
}

/// Run the claims leg over one new claim, with `change` during the call.
async fn backfill_one(pool: &PgPool, change: impl Fn(Uuid) -> String) -> (Uuid, (usize, usize)) {
    let (scoped, viewer) = fixture::bypass(pool).await;
    let (agent, _) = fixture::seed_agent_with_group(pool, "mid-call").await;
    let claim = fixture::seed_public_claim(pool, agent, "mid-call backfill").await;
    let provider = ChangingProvider::new(pool, 1536, change(claim));
    let rows = vec![(claim, String::new())];
    let counts = backfill_claims(pool, &viewer, &provider, rows, &[]).await;
    drop(scoped);
    (claim, counts)
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_stores_no_vector_of_a_text_the_claim_no_longer_says(pool: PgPool) {
    let (claim, counts) = backfill_one(&pool, edit).await;
    assert_eq!(vector(&pool, "embedding", claim).await, None);
    assert_eq!(counts, (0, 0), "neither written nor failed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_skips_a_claim_retired_during_the_call(pool: PgPool) {
    let (claim, counts) = backfill_one(&pool, |id| {
        format!("UPDATE claims SET is_current = false WHERE id = '{id}'")
    })
    .await;
    assert_eq!(vector(&pool, "embedding", claim).await, None);
    assert_eq!(counts, (0, 0), "neither written nor failed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_keeps_a_vector_another_writer_stored_during_the_call(pool: PgPool) {
    let theirs = format!("[1{}]", ",0".repeat(1535));
    let (claim, counts) = backfill_one(&pool, |id| {
        format!("UPDATE claims SET embedding = '{theirs}' WHERE id = '{id}'")
    })
    .await;
    assert_eq!(
        vector(&pool, "embedding", claim).await,
        Some(theirs.clone())
    );
    assert_eq!(counts, (0, 0), "neither written nor failed");
}

/// Control: with nothing changed, the vector is stored.
#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_stores_the_vector_of_an_unchanged_claim(pool: PgPool) {
    let (claim, counts) = backfill_one(&pool, |_| "SELECT 1".to_string()).await;
    assert!(vector(&pool, "embedding", claim).await.is_some());
    assert_eq!(counts, (1, 0));
}
