//! Which claims the reranker shows its model: candidates are pairs of public,
//! current claims (`ClaimScope::PublicCurrent`), when they are read and again
//! just before each model call, whose prompt is written from that second read.
//!
//! The model is a provider registered by each test, which keeps the prompts it
//! was given. It answers "supports" about pair 0 of every batch.

#![cfg(feature = "genai")]

mod viewer_fixture;

use std::sync::{Arc, Mutex};

use epigraph_cli::matching_client::RerankBridgesClient;
use epigraph_cli::rerank::candidates::CandidatePair;
use epigraph_cli::rerank::{
    find_candidates_from_table, rerank_candidates, rerank_candidates_table, rerank_global_join,
    ClaimScope, DiscardReason, RerankConfig,
};
use epigraph_engine::matching::verifier::VerifierClient;
use epigraph_interfaces::{register_llm_provider, LlmError, LlmProvider};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

#[derive(Clone, Copy)]
enum Fault {
    Refused,
    NotJson,
    /// An empty list.
    Nothing,
}

#[derive(Default)]
struct Recorder {
    name: String,
    prompts: Mutex<Vec<String>>,
    /// Claim retired while the first call is being answered.
    retire_on_first_call: Option<(PgPool, Uuid)>,
    /// Claims reworded while the first call is being answered.
    reword_on_first_call: Option<(PgPool, (Uuid, Uuid))>,
    /// Answer the first this many calls with a rate limit instead.
    rate_limited_calls: usize,
    /// What every later call gets in place of an answer.
    fault: Option<Fault>,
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
        let call = {
            let mut prompts = self.prompts.lock().unwrap();
            prompts.push(prompt.to_string());
            prompts.len()
        };
        if let (true, Some((pool, claim))) = (call == 1, &self.retire_on_first_call) {
            retire(pool, *claim).await;
        }
        if let (true, Some((pool, claims))) = (call == 1, &self.reword_on_first_call) {
            reword(pool, *claims).await;
        }
        if call <= self.rate_limited_calls {
            return Err(LlmError::RateLimited {
                retry_after_secs: 0,
            });
        }
        match self.fault {
            Some(Fault::Refused) => {
                return Err(LlmError::Refusal {
                    message: "declined".into(),
                })
            }
            Some(Fault::NotJson) => {
                return Err(LlmError::MalformedResponse {
                    message: "prose".into(),
                })
            }
            Some(Fault::Nothing) => return Ok(serde_json::json!([])),
            None => {}
        }
        Ok(serde_json::json!([{
            "pair_index": 0, "valid": true, "relationship": "supports",
            "strength": 0.7, "rationale": "recorded answer"
        }]))
    }
}

impl Recorder {
    fn register(retire_on_first_call: Option<(PgPool, Uuid)>) -> Arc<Self> {
        Self::register_with(retire_on_first_call, 0)
    }

    fn register_with(
        retire_on_first_call: Option<(PgPool, Uuid)>,
        rate_limited_calls: usize,
    ) -> Arc<Self> {
        Self {
            retire_on_first_call,
            rate_limited_calls,
            ..Self::default()
        }
        .start()
    }

    fn start(mut self) -> Arc<Self> {
        self.name = format!("recorder-{}", Uuid::new_v4());
        let recorder = Arc::new(self);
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

async fn reword(pool: &PgPool, claims: (Uuid, Uuid)) {
    for (claim, end) in [(claims.0, "left"), (claims.1, "right")] {
        sqlx::query(
            "UPDATE claims SET content = $2, \
                    properties = COALESCE(properties, '{}'::jsonb) || $3 WHERE id = $1",
        )
        .bind(claim)
        .bind(format!("reworded {end}"))
        .bind(serde_json::json!({ "paper_doi": format!("10.1/{end}") }))
        .execute(pool)
        .await
        .expect("reword claim");
    }
}

fn assert_reworded(prompt: &str) {
    for (end, label) in [("left", "Source"), ("right", "Target")] {
        let line = format!("{label} [10.1/{end}]: \"reworded {end}\"");
        assert!(prompt.contains(&line), "{line} is not in {prompt}");
    }
    assert!(!prompt.contains("open pair"), "{prompt}");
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

/// The verifier's batches are one model call each, in the order of the pairs
/// it was given. A pair an edge already joins is in none.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verifiers_batches_are_one_call_each(pool: PgPool) {
    let c = corpus(&pool).await;
    let joined = (c.open.0, c.mixed.0);
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports')",
    )
    .bind(joined.0)
    .bind(joined.1)
    .execute(&pool)
    .await
    .unwrap();
    // The mixed pair is the more similar one, and comes last here.
    let pairs = [c.open, joined, c.mixed];
    for (batch_size, batches) in [(1, vec![vec![0], vec![2]]), (10, vec![vec![0, 2]])] {
        let model = Recorder::register_with(None, 1);
        let config = RerankConfig {
            scope: ClaimScope::Corpus,
            batch_size,
            ..model.config()
        };
        let verifier = RerankBridgesClient::with_config(pool.clone(), config);
        assert_eq!(verifier.batches(&pairs).await.unwrap(), batches);
        // The first call is repeated after its rate limit; the next is not.
        for (i, calls) in batches.iter().zip([2, 1]) {
            let batch: Vec<_> = i.iter().map(|&i| pairs[i]).collect();
            let report = verifier.verify_reporting(&batch).await.unwrap();
            assert_eq!((report.model_calls, report.call_failed), (calls, false));
            assert_eq!(report.slots.len(), batch.len());
        }
        assert_eq!(model.prompts().len(), batches.len() + 1);
    }
}

/// The verifier tells a call that failed from an answer without a verdict.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verifier_reports_a_failed_call(pool: PgPool) {
    let c = corpus(&pool).await;
    // Limited on the first try and on the one repeat.
    let model = Recorder::register_with(None, 2);
    let report = RerankBridgesClient::with_config(pool.clone(), model.config())
        .verify_reporting(&[c.open])
        .await
        .unwrap();
    assert_eq!((report.model_calls, report.call_failed), (2, true));
    // The verifier names a pair smaller id first.
    let (a, b) = c.open;
    assert_eq!(report.unanswered, vec![(a.min(b), a.max(b))]);
}

/// Two verifiers are the same when they put the same question to the same model.
#[sqlx::test(migrations = "../../migrations")]
async fn a_verifier_is_named_after_its_model(pool: PgPool) {
    let id = |config: RerankConfig| {
        RerankBridgesClient::with_config(pool.clone(), config)
            .verifier_id()
            .expect("a registered provider")
    };
    let config = Recorder::register(None).config();
    let same = RerankConfig {
        batch_size: 3,
        ..config.clone()
    };
    let other = RerankConfig {
        model: Some("another".into()),
        ..config.clone()
    };
    assert_eq!(id(config.clone()), id(same));
    assert_ne!(id(config), id(other));
}

/// A refusal, an answer that is not JSON and an empty list are not failed
/// calls. Only the empty list says nothing about the pair.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verifier_tells_a_refusal_from_a_failed_call_and_from_silence(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    for (fault, silent, reason) in [
        (Fault::Refused, 0, Some(DiscardReason::AnswerRefused)),
        (Fault::NotJson, 0, Some(DiscardReason::AnswerUnreadable)),
        (Fault::Nothing, 1, None),
    ] {
        let model = Recorder {
            fault: Some(fault),
            ..Recorder::default()
        }
        .start();
        let config = model.config();
        let report = RerankBridgesClient::with_config(pool.clone(), config.clone())
            .verify_reporting(&[c.open])
            .await
            .unwrap();
        assert!(!report.call_failed, "{reason:?}");
        assert_eq!(report.unanswered.len(), 1, "{reason:?}");
        assert_eq!(report.silent.len(), silent, "{reason:?}");

        let summary = rerank_candidates_table(&pool, "scope_pairs", &config)
            .await
            .unwrap();
        let reasons: Vec<_> = summary.per_pair_discards.iter().map(|d| d.reason).collect();
        assert_eq!(reasons, Vec::from_iter(reason));
        assert_eq!(summary.batches_lost, 1, "{reason:?}");
    }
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
    let found = read_candidates(&pool, &config).await;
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

/// Read the candidates of `scope_pairs` the way the bridge programs do.
async fn read_candidates(pool: &PgPool, config: &RerankConfig) -> Vec<CandidatePair> {
    let mut conn = pool.acquire().await.unwrap();
    find_candidates_from_table(&mut conn, "scope_pairs", config)
        .await
        .unwrap()
}

/// The prompt holds the text and the DOI the claims have when it is sent.
#[sqlx::test(migrations = "../../migrations")]
async fn the_prompt_holds_the_text_of_the_second_read(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    for scope in [ClaimScope::PublicCurrent, ClaimScope::Corpus] {
        let model = Recorder::register(None);
        let config = RerankConfig {
            scope,
            dry_run: true,
            ..model.config()
        };
        let found = read_candidates(&pool, &config).await;
        // As read before, whatever the previous round left in the claims.
        let found = found
            .into_iter()
            .map(|p| CandidatePair {
                source_content: "open pair left".into(),
                target_content: "open pair right".into(),
                ..p
            })
            .collect();
        reword(&pool, c.open).await;
        rerank_candidates(&pool, found, &config).await.unwrap();
        assert_reworded(&model.prompts()[0]);
    }
}

/// So does the prompt of a call repeated after a rate limit, in either scope.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeated_call_holds_the_text_of_its_own_read(pool: PgPool) {
    for scope in [ClaimScope::PublicCurrent, ClaimScope::Corpus] {
        let c = corpus(&pool).await;
        sqlx::query("DROP TABLE IF EXISTS scope_pairs")
            .execute(&pool)
            .await
            .unwrap();
        table_of(&pool, &[c.open]).await;
        let model = Recorder {
            reword_on_first_call: Some((pool.clone(), c.open)),
            rate_limited_calls: 1,
            ..Recorder::default()
        }
        .start();
        let config = RerankConfig {
            scope,
            dry_run: true,
            ..model.config()
        };
        rerank_candidates_table(&pool, "scope_pairs", &config)
            .await
            .unwrap();
        let prompts = model.prompts();
        assert_eq!(prompts.len(), 2, "{scope:?}");
        assert!(prompts[0].contains("open pair left"), "{}", prompts[0]);
        assert_reworded(&prompts[1]);
    }
}

/// The claims are read again before the second send as well, and the answer is
/// then about the pairs of the second prompt.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_retired_during_a_rate_limit_is_not_sent_again(pool: PgPool) {
    let c = corpus(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "rerank-scope-wait").await;
    let first = (
        fixture::seed_public_claim(&pool, agent, "first pair left").await,
        fixture::seed_public_claim(&pool, agent, "first pair right").await,
    );
    embed(&pool, first.0, 30, 0.0).await;
    embed(&pool, first.1, 30, 0.01).await;
    table_of(&pool, &[first, c.open]).await;

    let model = Recorder::register_with(Some((pool.clone(), first.1)), 1);
    let summary = rerank_candidates_table(&pool, "scope_pairs", &model.config())
        .await
        .unwrap();
    let prompts = model.prompts();
    assert_eq!(prompts.len(), 2, "{prompts:?}");
    assert!(prompts[0].contains("first pair left"), "{}", prompts[0]);
    assert_only_the_open_pair(&prompts[1..]);
    assert!(!prompts[1].contains("first pair"), "{}", prompts[1]);
    assert_eq!((summary.candidates_evaluated, summary.out_of_scope), (1, 1));
    assert_eq!(summary.per_pair_verdicts.len(), 1);
    assert_eq!(summary.per_pair_verdicts[0].source_id, c.open.0);
    assert!(summary.is_complete());
}

/// When the wait leaves nothing to ask about, nothing is sent and no batch is
/// lost.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_emptied_during_a_rate_limit_is_not_sent_again(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    let model = Recorder::register_with(Some((pool.clone(), c.open.1)), 1);
    let summary = rerank_candidates_table(&pool, "scope_pairs", &model.config())
        .await
        .unwrap();
    assert_eq!(model.prompts().len(), 1);
    assert_eq!((summary.candidates_evaluated, summary.out_of_scope), (0, 1));
    assert_eq!(summary.errors, 0);
    assert!(summary.is_complete());
}

/// The scope holds for the edge too: a pair whose end was retired while the
/// model answered gets a verdict and no edge, which is not a failure.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_retired_during_the_answer_gets_no_edge(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    let model = Recorder::register(Some((pool.clone(), c.open.1)));
    let summary = rerank_candidates_table(&pool, "scope_pairs", &model.config())
        .await
        .unwrap();
    let edges: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1")
        .bind(c.open.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(edges, 0);
    assert_eq!((summary.llm_accepted, summary.edges_created), (1, 0));
    assert_eq!(summary.edges_withheld, 1);
    assert_eq!(summary.errors, 0);
    assert!(summary.is_complete());
}

/// When the claims cannot be read again nothing is sent, and the batch is
/// recorded as lost with its reason.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_whose_claims_cannot_be_checked_is_not_sent(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    let model = Recorder::register(None);
    let config = model.config();
    let found = read_candidates(&pool, &config).await;
    sqlx::query("ALTER TABLE claims RENAME TO claims_away")
        .execute(&pool)
        .await
        .unwrap();
    let summary = rerank_candidates(&pool, found, &config).await.unwrap();
    assert!(model.prompts().is_empty(), "{:?}", model.prompts());
    assert_eq!(summary.per_pair_discards.len(), 1);
    assert_eq!(
        summary.per_pair_discards[0].reason,
        DiscardReason::ScopeCheckFailed
    );
    assert_eq!(summary.errors, 1);
    assert!(!summary.is_complete());
}

/// An accepted pair whose existing edges cannot be looked up is a failed edge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_edge_lookup_makes_the_run_incomplete(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    let model = Recorder::register(None);
    let config = model.config();
    let found = read_candidates(&pool, &config).await;
    sqlx::query("ALTER TABLE edges RENAME TO edges_away")
        .execute(&pool)
        .await
        .unwrap();
    let summary = rerank_candidates(&pool, found, &config).await.unwrap();
    assert_eq!((summary.llm_accepted, summary.edges_created), (1, 0));
    assert_eq!((summary.edge_failures, summary.errors), (1, 1));
    assert!(!summary.is_complete());
}

/// An accepted edge the database refuses is counted on its own, and makes the
/// run incomplete.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_edge_makes_the_run_incomplete(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    let model = Recorder::register(None);
    let config = model.config();
    let found = read_candidates(&pool, &config).await;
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
