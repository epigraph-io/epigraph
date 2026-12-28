//! Which claims the reranker shows its model: candidates are pairs of public,
//! current claims (`ClaimScope::PublicCurrent`), when they are read and again
//! just before each model call, whose prompt is written from that second read.
//!
//! The model is a provider registered by each test, which keeps the prompts it
//! was given. It answers "supports" about pair 0 of every batch.

#![cfg(feature = "genai")]

mod viewer_fixture;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use epigraph_cli::cross_source_recent::{sweep_seeds, SweepInputs};
use epigraph_cli::enrichment::rate_limit::RateLimitBudget;
use epigraph_cli::matching_client::RerankBridgesClient;
use epigraph_cli::rerank::candidates::CandidatePair;
use epigraph_cli::rerank::{
    find_candidates_from_table, rerank_candidates, rerank_candidates_table, rerank_global_join,
    ClaimScope, DiscardReason, RerankConfig,
};
use epigraph_engine::matching::calibration::MatcherConfig;
use epigraph_engine::matching::pipeline::{NoUsableVerdict, RunReport};
use epigraph_engine::matching::verifier::VerifierClient;
use epigraph_interfaces::{register_llm_provider, LlmError, LlmProvider};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

#[derive(Debug, Clone, Copy)]
enum Fault {
    Refused,
    NotJson,
    /// No reply: the request fails.
    CallFails,
    /// An empty list.
    Nothing,
    /// The list inside an object.
    Wrapped,
    /// `pair_index` counted from 1.
    FromOne,
    /// A relationship outside the vocabulary: [`QUOTED`].
    OtherWords,
    /// Entries whose `valid` is a text: [`QUOTED`].
    NoValid,
    /// Entries that are a text: [`QUOTED`].
    Texts,
    /// None: a usable verdict on every pair.
    Works,
    /// The same, but prose about any batch with an "odd" claim in it.
    ProseAboutOdd,
}

/// Stands for text of the model's reply in the message of a provider's error.
const QUOTED: &str = "quoted-from-the-reply";

impl Fault {
    /// The reply to `prompt`.
    fn reply(self, prompt: &str) -> Result<serde_json::Value, LlmError> {
        let prose = || {
            Err(LlmError::MalformedResponse {
                message: format!("not JSON: {QUOTED}"),
            })
        };
        let entry = |index: usize| {
            serde_json::json!({
                "pair_index": index, "valid": true, "relationship": "supports",
                "strength": 0.7, "rationale": "recorded answer"
            })
        };
        let mut entries: Vec<_> = (0..prompt.matches("(cosine similarity:").count())
            .map(|i| entry(i + usize::from(matches!(self, Self::FromOne))))
            .collect();
        match self {
            Self::Refused => {
                return Err(LlmError::Refusal {
                    message: format!("declined: {QUOTED}"),
                })
            }
            Self::CallFails => {
                return Err(LlmError::RequestFailed {
                    message: format!("HTTP 500: {QUOTED}"),
                })
            }
            Self::NotJson => return prose(),
            Self::ProseAboutOdd if prompt.contains("odd") => return prose(),
            Self::Nothing => entries.clear(),
            Self::Wrapped => return Ok(serde_json::json!({ "results": entries })),
            Self::OtherWords => {
                for e in &mut entries {
                    e["relationship"] = QUOTED.into();
                }
            }
            Self::NoValid => {
                for e in &mut entries {
                    e["valid"] = QUOTED.into();
                }
            }
            Self::Texts => entries.iter_mut().for_each(|e| *e = QUOTED.into()),
            Self::FromOne | Self::Works | Self::ProseAboutOdd => {}
        }
        Ok(entries.into())
    }
}

#[derive(Default)]
struct Recorder {
    name: String,
    prompts: Mutex<Vec<String>>,
    /// Claim retired while the first call is being answered.
    retire_on_first_call: Option<(PgPool, Uuid)>,
    /// Claims reworded while the first call is being answered.
    reword_on_first_call: Option<(PgPool, (Uuid, Uuid))>,
    /// Claim of this group sealed while the first call is being answered.
    seal_on_first_call: Option<(PgPool, Uuid, Uuid)>,
    /// Answer the first this many calls with a rate limit instead.
    rate_limited_calls: usize,
    /// Answer every call but each this many-th, if set, with a rate limit instead.
    answers_every: Option<usize>,
    /// Answer every call after this many, if set, with a rate limit instead.
    rate_limited_after: Option<usize>,
    /// The wait those rate limits state, 0 for none.
    stated_secs: u64,
    /// The waiting time each [`Recorder::config`] allows, 1200 unless set.
    budget_secs: Option<u64>,
    /// The waits, on a clock that only notes them.
    waits: Arc<Mutex<Vec<u64>>>,
    /// Answer the first this many calls in prose instead.
    prose_calls: usize,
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
        if let (true, Some((pool, group, claim))) = (call == 1, &self.seal_on_first_call) {
            let mut conn = pool.acquire().await.unwrap();
            fixture::seal_bare_claim(&mut conn, *group, *claim).await;
        }
        if call <= self.rate_limited_calls
            || self.rate_limited_after.is_some_and(|n| call > n)
            || self.answers_every.is_some_and(|n| call % n != 0)
        {
            return Err(LlmError::RateLimited {
                retry_after_secs: self.stated_secs,
            });
        }
        if call <= self.prose_calls {
            return Fault::NotJson.reply(prompt);
        }
        if let Some(fault) = self.fault {
            return fault.reply(prompt);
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
        self.start_as_named()
    }

    fn start_as_named(self) -> Arc<Self> {
        let recorder = Arc::new(self);
        register_llm_provider(recorder.clone());
        recorder
    }

    fn config(&self) -> RerankConfig {
        let waits = self.waits.clone();
        let total = Duration::from_secs(self.budget_secs.unwrap_or(1_200));
        RerankConfig {
            provider: self.name.clone(),
            rate_limit: RateLimitBudget::with_sleep(total, move |wait| {
                waits.lock().unwrap().push(wait.as_secs());
                Box::pin(std::future::ready(()))
            }),
            ..RerankConfig::default()
        }
    }

    fn waits(&self) -> Vec<u64> {
        self.waits.lock().unwrap().clone()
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

/// Every claim the connection reads, less the sealed ones: such a pair is not
/// proposed, not sent when the seal lands after the read, and gets no edge when
/// it lands during the answer.
#[sqlx::test(migrations = "../../migrations")]
async fn the_corpus_scope_leaves_out_a_sealed_claim(pool: PgPool) {
    for sealed_is_source in [true, false] {
        for during_the_answer in [false, true] {
            let c = corpus(&pool).await;
            let pair = if sealed_is_source {
                (c.mixed.1, c.mixed.0)
            } else {
                c.mixed
            };
            sqlx::query("DROP TABLE IF EXISTS scope_pairs")
                .execute(&pool)
                .await
                .unwrap();
            table_of(&pool, &[pair]).await;
            let group: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
                .bind(c.mixed.1)
                .fetch_one(&pool)
                .await
                .unwrap();
            let model = Recorder {
                seal_on_first_call: during_the_answer.then(|| (pool.clone(), group, c.mixed.1)),
                ..Recorder::default()
            }
            .start();
            let config = RerankConfig {
                scope: ClaimScope::Corpus,
                ..model.config()
            };
            let found = read_candidates(&pool, &config).await;
            assert_eq!(found.len(), 1, "CONTROL: proposed while open");
            if !during_the_answer {
                let mut conn = pool.acquire().await.unwrap();
                fixture::seal_bare_claim(&mut conn, group, c.mixed.1).await;
            }

            let summary = rerank_candidates(&pool, found, &config).await.unwrap();
            let case = format!("source {sealed_is_source}, during {during_the_answer}");
            assert_eq!(
                (
                    model.prompts().len(),
                    summary.out_of_scope,
                    summary.edges_created,
                    summary.edges_withheld
                ),
                if during_the_answer {
                    (1, 0, 0, 1)
                } else {
                    (0, 1, 0, 0)
                },
                "{case}"
            );
        }
    }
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

/// The verifier tells a call that failed from an answer without a verdict, and
/// from a rate limit it could not wait out, after which it makes no call.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verifier_reports_a_failed_call(pool: PgPool) {
    let c = corpus(&pool).await;
    // The verifier names a pair smaller id first.
    let (a, b) = c.open;
    let open = vec![(a.min(b), a.max(b))];
    let failing = answering(Fault::CallFails);
    let client = RerankBridgesClient::with_config(pool.clone(), failing.config());
    let report = client.verify_reporting(&[c.open]).await.unwrap();
    assert_eq!((report.model_calls, report.call_failed), (1, true));
    assert_eq!(
        (report.unanswered, client.rate_limited()),
        (open.clone(), false)
    );

    let limited = Recorder {
        rate_limited_calls: 2,
        budget_secs: Some(50),
        ..Recorder::default()
    }
    .start();
    let client = RerankBridgesClient::with_config(pool.clone(), limited.config());
    for calls in [2, 0] {
        let report = client.verify_reporting(&[c.open]).await.unwrap();
        assert_eq!((report.model_calls, report.call_failed), (calls, false));
        assert_eq!(
            (report.unanswered, client.rate_limited()),
            (open.clone(), true)
        );
    }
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
/// calls: the pair has no verdict, whatever the reason.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verifier_tells_a_reply_without_a_verdict_from_a_failed_call(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open]).await;
    for (fault, reason) in [
        (Fault::Refused, Some(DiscardReason::AnswerRefused)),
        (Fault::NotJson, Some(DiscardReason::AnswerUnreadable)),
        (Fault::Nothing, None),
    ] {
        let config = answering(fault).config();
        let report = RerankBridgesClient::with_config(pool.clone(), config.clone())
            .verify_reporting(&[c.open])
            .await
            .unwrap();
        assert!(!report.call_failed, "{reason:?}");
        assert_eq!(report.unanswered.len(), 1, "{reason:?}");

        let summary = rerank_candidates_table(&pool, "scope_pairs", &config)
            .await
            .unwrap();
        let reasons: Vec<_> = summary.per_pair_discards.iter().map(|d| d.reason).collect();
        assert_eq!(reasons, Vec::from_iter(reason));
        assert_eq!(summary.batches_lost, 1, "{reason:?}");
    }
}

fn answering(fault: Fault) -> Arc<Recorder> {
    Recorder {
        fault: Some(fault),
        ..Recorder::default()
    }
    .start()
}

/// Every way a model can reply without a usable verdict.
const FAULTS: [Fault; 8] = [
    Fault::Refused,
    Fault::NotJson,
    Fault::Nothing,
    Fault::Wrapped,
    Fault::FromOne,
    Fault::OtherWords,
    Fault::NoValid,
    Fault::Texts,
];

/// The control question is answered by a usable verdict on both of its pairs,
/// and repeated after rate limits until the waiting time is used up.
#[sqlx::test(migrations = "../../migrations")]
async fn the_control_question_tells_a_working_model(pool: PgPool) {
    let ask = |model: Arc<Recorder>| {
        let client = RerankBridgesClient::with_config(pool.clone(), model.config());
        async move {
            let control = client.ask_control().await.unwrap();
            (control.answered, control.model_calls)
        }
    };
    for fault in FAULTS {
        assert_eq!(ask(answering(fault)).await, (false, 1), "{fault:?}");
    }
    assert_eq!(ask(answering(Fault::Works)).await, (true, 1));
    assert_eq!(
        ask(Recorder::register(None)).await,
        (false, 1),
        "a verdict on one of the two is not enough"
    );
    for (rate_limited_calls, answered, calls) in [(1, true, 2), (3, true, 4), (4, false, 4)] {
        let model = Recorder {
            fault: Some(Fault::Works),
            rate_limited_calls,
            stated_secs: 60,
            budget_secs: Some(200),
            ..Recorder::default()
        }
        .start();
        assert_eq!(ask(model).await, (answered, calls));
    }
}

/// A question about one claim blames it when the model refuses, or replies twice
/// without a usable verdict in whatever way, and not when a second reply is
/// usable, the call fails or is rate limited, or the claim is gone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_question_about_one_claim_tells_whether_it_is_declined(pool: PgPool) {
    let claims = matched_claims(&pool, &["first", "odd"]).await;
    let ask = |model: Arc<Recorder>, claim| {
        let client = RerankBridgesClient::with_config(pool.clone(), model.config());
        async move {
            let check = client.ask_about_claim(claim).await.unwrap();
            (check.declined, check.model_calls, check.call_failed)
        }
    };
    for fault in FAULTS {
        let calls = if matches!(fault, Fault::Refused) {
            1
        } else {
            2
        };
        assert_eq!(
            ask(answering(fault), claims[0]).await,
            (true, calls, false),
            "{fault:?}"
        );
    }
    let once = Recorder {
        fault: Some(Fault::Works),
        prose_calls: 1,
        ..Recorder::default()
    };
    assert_eq!(ask(once.start(), claims[0]).await, (false, 2, false));
    let model = answering(Fault::ProseAboutOdd);
    assert_eq!(ask(model.clone(), claims[0]).await, (false, 1, false));
    assert_eq!(ask(model.clone(), claims[1]).await, (true, 2, false));
    assert!(model.prompts()[1].contains("odd left"));
    let limited = |rate_limited_calls| {
        Recorder {
            fault: Some(Fault::Works),
            rate_limited_calls,
            budget_secs: Some(50),
            ..Recorder::default()
        }
        .start()
    };
    assert_eq!(ask(limited(1), claims[0]).await, (false, 2, false));
    assert_eq!(ask(limited(2), claims[0]).await, (false, 2, false));
    retire(&pool, claims[0]).await;
    let silent = answering(Fault::Refused);
    assert_eq!(ask(silent, claims[0]).await, (false, 0, false));
}

/// `n` claims, each matched by one claim of another source, all unscanned.
/// Returns the first of each two.
async fn matched_claims(pool: &PgPool, names: &[&str]) -> Vec<Uuid> {
    let mut seeds = Vec::new();
    for (n, name) in names.iter().enumerate() {
        for end in ["left", "right"] {
            let content = format!("{name} {end}");
            // An agent of its own makes the claim's source its own.
            let (agent, _) = fixture::seed_agent_with_group(pool, &content).await;
            let id = fixture::seed_public_claim(pool, agent, &content).await;
            embed(pool, id, 20 + 10 * n, 0.0).await;
            if end == "left" {
                seeds.push(id);
            }
        }
    }
    seeds
}

/// One stamping sweep of `seeds` with the production verifier on `model`, and
/// the number of `seeds` still due after it.
async fn sweep_with(
    pool: &PgPool,
    model: &Recorder,
    seeds: &[Uuid],
) -> (anyhow::Result<RunReport>, i64) {
    sweep_in_batches(pool, model, seeds, 10).await
}

async fn sweep_in_batches(
    pool: &PgPool,
    model: &Recorder,
    seeds: &[Uuid],
    batch_size: usize,
) -> (anyhow::Result<RunReport>, i64) {
    let calibration =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../calibration.toml");
    let mut cfg = MatcherConfig::load_from(&calibration).expect("calibration");
    cfg.bands.high = 0.50;
    cfg.bands.mid = 0.30;
    let scoped = fixture::scoped_pool(pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance session");
    let config = RerankConfig {
        scope: ClaimScope::Corpus,
        batch_size,
        ..model.config()
    };
    let outcome = sweep_seeds(
        pool,
        &mut session,
        seeds,
        SweepInputs {
            cfg,
            verifier: Box::new(RerankBridgesClient::with_config(pool.clone(), config)),
            auto_promote: false,
            probe_embedder: None,
            stamp: true,
            max_model_calls: 100,
        },
    )
    .await;
    let due = sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE id = ANY($1) AND last_match_scan_at IS NULL",
    )
    .bind(seeds)
    .fetch_one(pool)
    .await
    .expect("count");
    (outcome, due)
}

/// A model that gives no usable verdict on anything uses up no claim, whether it
/// replies in whatever way or every call fails: the run fails after one call and
/// the control question, every seed stays due, and no pair is noted. Once the model works
/// again, the same seeds are finished.
#[sqlx::test(migrations = "../../migrations")]
async fn a_model_that_does_not_work_uses_up_no_claim(pool: PgPool) {
    let seeds = matched_claims(&pool, &["first", "second", "third", "fourth"]).await;
    for fault in FAULTS.into_iter().chain([Fault::CallFails]) {
        let (outcome, due) = sweep_with(&pool, &answering(fault), &seeds).await;
        let err = outcome.expect_err("no usable verdict");
        let report = &err.downcast_ref::<NoUsableVerdict>().expect("kind").report;
        assert_eq!(report.model_calls, 2, "{fault:?}: {report:?}");
        assert_eq!(report.control_answered, Some(false), "{fault:?}");
        if matches!(fault, Fault::CallFails) {
            let (failed, unasked) = (&report.failed_pairs, &report.unasked_pairs);
            assert_eq!((failed.len(), unasked.len()), (4, 0), "{report:?}");
        }
        assert_eq!(due, 4, "{fault:?}");
        let noted: i64 = sqlx::query_scalar("SELECT count(*) FROM match_candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(noted, 0, "{fault:?}");
    }
    let (outcome, due) = sweep_with(&pool, &answering(Fault::Works), &seeds).await;
    assert_eq!((outcome.expect("sweep").staged, due), (4, 0));
}

/// Pairs with a note or a verdict on their candidate.
async fn noted_pairs(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM match_candidates")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A run waits as long as the provider states, or longer each time when it
/// states nothing, and then goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sweep_waits_out_several_rate_limits_in_a_row(pool: PgPool) {
    let seeds = matched_claims(&pool, &["stated", "unstated"]).await;
    for (stated_secs, seed) in [(45, seeds[0]), (0, seeds[1])] {
        let model = Recorder {
            fault: Some(Fault::Works),
            rate_limited_calls: 3,
            stated_secs,
            ..Recorder::default()
        }
        .start();
        let (outcome, due) = sweep_with(&pool, &model, &[seed]).await;
        let report = outcome.expect("sweep");
        assert_eq!((report.verdicts_given, report.model_calls), (1, 4));
        assert_eq!((report.rate_limited, due), (false, 0));
        let waits = model.waits();
        assert_eq!(waits.len(), 3, "{waits:?}");
        if stated_secs > 0 {
            assert!(waits.iter().all(|w| (45..=49).contains(w)), "{waits:?}");
        } else {
            assert!(waits.is_sorted_by(|a, b| a < b), "{waits:?}");
            assert!(waits[0] >= 22, "{waits:?}");
        }
    }
}

/// An answered batch ends the row of rate limits: the next one is waited for as
/// the first is, and not twice as long as the last.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rate_limit_after_an_answer_starts_with_a_short_wait(pool: PgPool) {
    let seeds = matched_claims(&pool, &["first", "second", "third"]).await;
    let model = Recorder {
        fault: Some(Fault::Works),
        answers_every: Some(2),
        ..Recorder::default()
    }
    .start();
    let (outcome, due) = sweep_in_batches(&pool, &model, &seeds, 1).await;
    assert_eq!((outcome.expect("sweep").verdicts_given, due), (3, 0));
    // 30 s, a quarter more or less. The second in a row is at least 45 s.
    let waits = model.waits();
    assert_eq!(waits.len(), 3, "{waits:?}");
    assert!(waits.iter().all(|w| (22..=37).contains(w)), "{waits:?}");
}

/// A rate limit that outlasts the waiting time ends the asking and fails
/// nothing: the verdicts so far are kept, no pair is noted as failed, and the
/// next run asks about the pairs left and no other.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rate_limited_sweep_goes_on_in_the_next_run(pool: PgPool) {
    let seeds = matched_claims(&pool, &["first", "second", "third"]).await;
    let model = Recorder {
        fault: Some(Fault::Works),
        rate_limited_after: Some(1),
        stated_secs: 5_000,
        ..Recorder::default()
    }
    .start();
    let (outcome, due) = sweep_in_batches(&pool, &model, &seeds, 1).await;
    let report = outcome.expect("a rate limit is not a failure");
    assert!(report.rate_limited);
    assert_eq!((report.verdicts_given, report.unasked_pairs.len()), (1, 2));
    assert!(report.unanswered_pairs.is_empty() && report.attention().is_empty());
    assert_eq!((due, noted_pairs(&pool).await), (2, 1));
    // The refused call is the last one, without a wait: it states too long a one.
    assert_eq!((model.prompts().len(), model.waits().len()), (2, 0));
    let judged = &model.prompts()[0];
    let judged = ["first", "second", "third"]
        .into_iter()
        .find(|name| judged.contains(&format!("{name} left")))
        .expect("the first prompt names a pair");

    // Under the same name: another verifier would ask about every pair.
    let later = Recorder {
        name: model.name.clone(),
        fault: Some(Fault::Works),
        ..Recorder::default()
    }
    .start_as_named();
    let (outcome, due) = sweep_in_batches(&pool, &later, &seeds, 1).await;
    let report = outcome.expect("sweep");
    assert_eq!((report.verdicts_given, report.verdicts_reused), (2, 1));
    assert_eq!((report.rate_limited, due), (false, 0));
    let prompts = later.prompts();
    assert_eq!(prompts.len(), 2);
    assert!(!prompts.concat().contains(judged), "{prompts:?}");
}

/// The same when it comes before any verdict, or during the control question:
/// "no verdict" is then no finding about the model.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rate_limit_before_any_verdict_is_not_an_outage(pool: PgPool) {
    let seeds = matched_claims(&pool, &["first", "second"]).await;
    for answers in [0, 1] {
        let model = Recorder {
            fault: Some(Fault::NotJson),
            rate_limited_after: Some(answers),
            budget_secs: Some(0),
            ..Recorder::default()
        }
        .start();
        let (outcome, due) = sweep_with(&pool, &model, &seeds).await;
        let report = outcome.expect("a rate limit is not an outage");
        assert_eq!(model.prompts().len(), answers + 1, "{report:?}");
        assert!(report.rate_limited && report.attention().is_empty());
        assert_eq!(report.control_answered, None);
        assert_eq!((due, noted_pairs(&pool).await), (2, 0));
    }
}

/// A call that fails for another reason after a rate limit is a failure.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_call_after_a_rate_limit_is_an_outage(pool: PgPool) {
    let seeds = matched_claims(&pool, &["first"]).await;
    let model = Recorder {
        fault: Some(Fault::CallFails),
        rate_limited_calls: 1,
        ..Recorder::default()
    }
    .start();
    let (outcome, due) = sweep_with(&pool, &model, &seeds).await;
    let err = outcome.expect_err("the call failed");
    let report = &err.downcast_ref::<NoUsableVerdict>().expect("kind").report;
    assert_eq!(
        (report.rate_limited, model.waits().len(), due),
        (false, 1, 1)
    );
}

/// Once the waiting time is used up, no batch of the rerank is sent, nor one of
/// a later rerank on a copy of the config, and the summary says why.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rate_limited_rerank_sends_no_further_batch(pool: PgPool) {
    let c = corpus(&pool).await;
    table_of(&pool, &[c.open, c.mixed]).await;
    let model = Recorder {
        rate_limited_after: Some(0),
        budget_secs: Some(0),
        ..Recorder::default()
    }
    .start();
    let config = RerankConfig {
        scope: ClaimScope::Corpus,
        batch_size: 1,
        ..model.config()
    };
    for _ in 0..2 {
        let summary = rerank_candidates_table(&pool, "scope_pairs", &config.clone())
            .await
            .unwrap();
        assert_eq!(summary.batches_lost, 2);
        assert!(!summary.is_complete());
        assert_eq!(
            summary.discard_breakdown(),
            [(DiscardReason::RateLimited.as_str(), 2)].into()
        );
    }
    assert_eq!(model.prompts().len(), 1);
}

/// A pair the model only ever answers in prose is settled like a declined one:
/// the others get their verdicts, and the next run finishes its seed without a
/// call.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_answered_in_prose_is_settled(pool: PgPool) {
    let seeds = matched_claims(&pool, &["first", "odd", "third"]).await;
    let model = answering(Fault::ProseAboutOdd);
    let (outcome, due) = sweep_with(&pool, &model, &seeds).await;
    let report = outcome.expect("the others have verdicts");
    assert_eq!((report.staged, report.given_up_pairs.len()), (2, 1));
    assert_eq!(due, 1, "the odd one, which has no verdict");

    let calls = model.prompts().len();
    let (outcome, due) = sweep_with(&pool, &model, &seeds).await;
    let report = outcome.expect("nothing is left to ask");
    assert_eq!((report.verdicts_reused, report.declined_before), (2, 1));
    assert_eq!((model.prompts().len(), due), (calls, 0));
}

/// Runs against models that reply with an error, for their output. What they
/// store does not hold the text of the error.
async fn runs_with_model_errors(pool: &PgPool) {
    let seeds = matched_claims(pool, &["first", "odd", "third"]).await;
    println!("odd claim: {}", seeds[1]);
    let c = corpus(pool).await;
    table_of(pool, &[c.open]).await;
    println!("open claim: {}", c.open.0);
    for fault in FAULTS.into_iter().chain([Fault::CallFails]) {
        let model = answering(fault);
        let summary = rerank_candidates_table(pool, "scope_pairs", &model.config()).await;
        println!("{fault:?}: {summary:?}");
        let (outcome, _) = sweep_with(pool, &model, &seeds).await;
        println!("{fault:?}: {outcome:?}");
    }
    let (outcome, _) = sweep_with(pool, &answering(Fault::ProseAboutOdd), &seeds).await;
    println!("{:?}", outcome.expect("the others have verdicts"));

    let rows: Vec<String> = sqlx::query_scalar("SELECT m::text FROM match_candidates m")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 3, "two verdicts and a note: {rows:?}");
    assert!(!rows.concat().contains(QUOTED), "{rows:?}");
}

/// A provider's error may quote the model's reply, and so does the parser's. The
/// output of a run names the kind of failure, and the claims or the place in the
/// reply, and leaves the text out.
///
/// The test starts itself again to read the output. The second process makes and
/// drops the test's database, so this one leaves it first.
#[sqlx::test(migrations = "../../migrations")]
async fn the_text_of_a_model_error_is_not_printed(pool: PgPool) {
    const INNER: &str = "RERANK_SCOPE_PRINTS_MODEL_ERRORS";
    if std::env::var_os(INNER).is_some() {
        return runs_with_model_errors(&pool).await;
    }
    pool.close().await;
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_text_of_a_model_error_is_not_printed"])
        .arg("--nocapture")
        .env(INNER, "1")
        .output()
        .expect("run this test program");
    let text = [out.stdout, out.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
    let text = text.concat();
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
    assert!(!text.contains(QUOTED), "{text}");

    let claim = |label: &str| {
        let (_, rest) = text.split_once(label).expect(label);
        rest.lines().next().unwrap().to_string()
    };
    let logged = |asked: &str, reason: DiscardReason, claim: &str| {
        text.lines().any(|line| {
            line.contains(asked) && line.contains(reason.as_str()) && line.contains(claim)
        })
    };
    let open = claim("open claim: ");
    for reason in [
        DiscardReason::AnswerUnreadable,
        DiscardReason::AnswerRefused,
        DiscardReason::BatchCallFailed,
    ] {
        assert!(logged("a batch", reason, &open), "{reason:?}\n{text}");
    }
    for reason in [
        DiscardReason::RelationshipOutOfVocabulary,
        DiscardReason::EntrySchemaMismatch,
        DiscardReason::UnattributableEntry,
    ] {
        assert!(
            logged("entry 0 of the reply", reason, ""),
            "{reason:?}\n{text}"
        );
    }
    let odd = claim("odd claim: ");
    assert!(logged("a batch", DiscardReason::AnswerUnreadable, &odd));
    assert!(logged("a check question", DiscardReason::AnswerRefused, ""));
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
