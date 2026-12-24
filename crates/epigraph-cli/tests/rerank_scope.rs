//! Which claims the reranker shows its model: candidates are pairs of public,
//! current claims (`ClaimScope::PublicCurrent`), when they are read and again
//! just before each model call.
//!
//! The model is a provider registered by each test, which keeps the prompts it
//! was given. It answers "supports" about pair 0 of every batch.

#![cfg(feature = "genai")]

mod viewer_fixture;

use std::sync::{Arc, Mutex};

use epigraph_cli::matching_client::RerankBridgesClient;
use epigraph_cli::rerank::{
    find_candidates_from_table, rerank_candidates, rerank_candidates_table, rerank_global_join,
    ClaimScope, RerankConfig,
};
use epigraph_engine::matching::verifier::VerifierClient;
use epigraph_interfaces::{register_llm_provider, LlmError, LlmProvider};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

struct Recorder {
    name: String,
    prompts: Mutex<Vec<String>>,
    /// Claim retired while the first call is being answered.
    retire_on_first_call: Option<(PgPool, Uuid)>,
}

#[async_trait::async_trait]
impl LlmProvider for Recorder {
    fn name(&self) -> &str {
        &self.name
    }
    fn model_name(&self) -> &str {
        "recorder"
    }
    fn is_active(&self) -> bool {
        true
    }
    async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
        let first = {
            let mut prompts = self.prompts.lock().unwrap();
            prompts.push(prompt.to_string());
            prompts.len() == 1
        };
        if let (true, Some((pool, claim))) = (first, &self.retire_on_first_call) {
            retire(pool, *claim).await;
        }
        Ok(serde_json::json!([{
            "pair_index": 0, "valid": true, "relationship": "supports",
            "strength": 0.7, "rationale": "recorded answer"
        }]))
    }
}

impl Recorder {
    fn register(retire_on_first_call: Option<(PgPool, Uuid)>) -> Arc<Self> {
        let recorder = Arc::new(Self {
            name: format!("recorder-{}", Uuid::new_v4()),
            prompts: Mutex::default(),
            retire_on_first_call,
        });
        register_llm_provider(recorder.clone());
        recorder
    }

    fn config(&self) -> RerankConfig {
        RerankConfig {
            provider: self.name.clone(),
            ..RerankConfig::default()
        }
    }

    fn prompts(&self) -> Vec<String> {
        self.prompts.lock().unwrap().clone()
    }
}

async fn retire(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false, embedding = NULL WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("retire claim");
}

/// Two claims far above the similarity floor of each other and unlike every
/// other axis.
async fn embed(pool: &PgPool, claim: Uuid, axis: usize, jitter: f32) {
    let mut v = vec![0.0f32; 1536];
    v[axis] = 1.0;
    v[axis + 1] = jitter;
    let body: Vec<String> = v.iter().map(f32::to_string).collect();
    fixture::set_claim_embedding(pool, claim, &format!("[{}]", body.join(","))).await;
}

struct Corpus {
    /// Both ends public.
    open: (Uuid, Uuid),
    /// Second end readable by a group only.
    mixed: (Uuid, Uuid),
}

async fn corpus(pool: &PgPool) -> Corpus {
    let (agent, group) = fixture::seed_agent_with_group(pool, "rerank-scope").await;
    let open = (
        fixture::seed_public_claim(pool, agent, "open pair left").await,
        fixture::seed_public_claim(pool, agent, "open pair right").await,
    );
    let mixed = (
        fixture::seed_public_claim(pool, agent, "mixed pair open end").await,
        fixture::seed_group_claim(pool, agent, group, "mixed pair group end").await,
    );
    embed(pool, open.0, 0, 0.0).await;
    embed(pool, open.1, 0, 0.1).await;
    embed(pool, mixed.0, 10, 0.0).await;
    embed(pool, mixed.1, 10, 0.01).await;
    Corpus { open, mixed }
}

async fn table_of(pool: &PgPool, pairs: &[(Uuid, Uuid)]) {
    sqlx::query("CREATE TABLE scope_pairs (source_id uuid, target_id uuid)")
        .execute(pool)
        .await
        .unwrap();
    for (a, b) in pairs {
        sqlx::query("INSERT INTO scope_pairs VALUES ($1, $2)")
            .bind(a)
            .bind(b)
            .execute(pool)
            .await
            .unwrap();
    }
}

fn assert_only_the_open_pair(prompts: &[String]) {
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains("open pair left"), "{}", prompts[0]);
    assert!(prompts[0].contains("open pair right"), "{}", prompts[0]);
    assert!(!prompts[0].contains("mixed pair"), "{}", prompts[0]);
}

/// `out_of_scope == 0` is part of the claim: the pair was never read, rather
/// than read and dropped by the check before the call.
#[sqlx::test(migrations = "../../migrations")]
async fn the_global_join_proposes_public_claims_only(pool: PgPool) {
    corpus(&pool).await;
    // The operator's filters narrow the scope, an OR in one included.
    let any = "c1.id IS NULL OR c1.id IS NOT NULL";
    let any2 = "c2.id IS NULL OR c2.id IS NOT NULL";
    for (source, target) in [(None, None), (Some(any), None), (None, Some(any2))] {
        let model = Recorder::register(None);
        let config = RerankConfig {
            dry_run: true,
            ..model.config()
        };
        let summary = rerank_global_join(&pool, source, target, &config)
            .await
            .unwrap();
        assert_only_the_open_pair(&model.prompts());
        assert_eq!(
            (summary.candidates_evaluated, summary.out_of_scope),
            (1, 0),
            "{source:?} {target:?}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_candidates_table_proposes_public_claims_only(pool: PgPool) {
    let c = corpus(&pool).await;
    // The mixed pair both ways round: neither end is exempt.
    table_of(&pool, &[c.open, c.mixed, (c.mixed.1, c.mixed.0)]).await;
    let model = Recorder::register(None);
    let summary = rerank_candidates_table(&pool, "scope_pairs", &model.config())
        .await
        .unwrap();
    assert_only_the_open_pair(&model.prompts());
    assert_eq!((summary.candidates_evaluated, summary.out_of_scope), (1, 0));
    assert_eq!(summary.edges_created, 1);
}

/// A caller that chose its pairs under its own rule gets all of them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_corpus_scope_reads_every_listed_pair(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open, c.mixed]).await;
    let config = RerankConfig {
        scope: ClaimScope::Corpus,
        ..RerankConfig::default()
    };
    let mut conn = pool.acquire().await.unwrap();
    let found = find_candidates_from_table(&mut conn, "scope_pairs", &config)
        .await
        .unwrap();
    assert_eq!(found.len(), 2);
}

/// The cross-source verifier keeps the scope its caller asked for: the pair
/// outside it is not sent, and comes back as "no answer".
#[sqlx::test(migrations = "../../migrations")]
async fn the_verifier_keeps_the_scope_it_was_given(pool: PgPool) {
    let c = corpus(&pool).await;
    let model = Recorder::register(None);
    let config = RerankConfig {
        scope: ClaimScope::PublicCurrent,
        ..model.config()
    };
    let slots = RerankBridgesClient::with_config(pool.clone(), config)
        .verify(&[c.mixed, c.open])
        .await
        .unwrap();
    assert_only_the_open_pair(&model.prompts());
    assert!(slots[0].is_none(), "{slots:?}");
    assert!(slots[1].is_some(), "{slots:?}");
}

/// The claims are read again before the call: a pair whose end was retired
/// after the candidate read is left out, and the answer about "pair 0" is then
/// about the first pair that WAS sent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_retired_after_the_read_is_not_sent(pool: PgPool) {
    let c = corpus(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "rerank-scope-late").await;
    let late = (
        fixture::seed_public_claim(&pool, agent, "late pair left").await,
        fixture::seed_public_claim(&pool, agent, "late pair right").await,
    );
    embed(&pool, late.0, 20, 0.0).await;
    embed(&pool, late.1, 20, 0.01).await;
    table_of(&pool, &[late, c.open]).await;

    let model = Recorder::register(None);
    let config = model.config();
    let found = {
        let mut conn = pool.acquire().await.unwrap();
        find_candidates_from_table(&mut conn, "scope_pairs", &config)
            .await
            .unwrap()
    };
    assert_eq!(
        found[0].source_id, late.0,
        "the late pair is pair 0 as read"
    );
    retire(&pool, late.1).await;

    let summary = rerank_candidates(&pool, found, &config).await.unwrap();
    assert_only_the_open_pair(&model.prompts());
    assert!(!model.prompts()[0].contains("late pair"));
    assert_eq!((summary.candidates_evaluated, summary.out_of_scope), (1, 1));
    assert_eq!(summary.errors, 0);
    let edges: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT source_id, target_id FROM edges WHERE relationship = 'supports'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(edges, vec![c.open]);
}

/// An accepted edge the database refuses is counted on its own, and makes the
/// run incomplete.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_edge_makes_the_run_incomplete(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    let model = Recorder::register(None);
    let config = model.config();
    let found = {
        let mut conn = pool.acquire().await.unwrap();
        find_candidates_from_table(&mut conn, "scope_pairs", &config)
            .await
            .unwrap()
    };
    sqlx::query("ALTER TABLE edges ADD CONSTRAINT refuse_all CHECK (false) NOT VALID")
        .execute(&pool)
        .await
        .unwrap();
    let summary = rerank_candidates(&pool, found, &config).await.unwrap();
    assert_eq!((summary.llm_accepted, summary.edges_created), (1, 0));
    assert_eq!((summary.edge_failures, summary.errors), (1, 1));
    assert!(!summary.is_complete());
}

/// The check is made per batch, not once per run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_retired_during_the_run_is_not_sent(pool: PgPool) {
    let c = corpus(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "rerank-scope-during").await;
    let first = (
        fixture::seed_public_claim(&pool, agent, "first pair left").await,
        fixture::seed_public_claim(&pool, agent, "first pair right").await,
    );
    // Closer than the open pair, so it is the first batch.
    embed(&pool, first.0, 30, 0.0).await;
    embed(&pool, first.1, 30, 0.01).await;
    table_of(&pool, &[c.open, first]).await;

    let model = Recorder::register(Some((pool.clone(), c.open.1)));
    let config = RerankConfig {
        batch_size: 1,
        dry_run: true,
        ..model.config()
    };
    let summary = rerank_candidates_table(&pool, "scope_pairs", &config)
        .await
        .unwrap();
    let prompts = model.prompts();
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains("first pair left"), "{}", prompts[0]);
    assert_eq!((summary.candidates_evaluated, summary.out_of_scope), (1, 1));
}
