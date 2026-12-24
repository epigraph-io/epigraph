//! `ConfigurableEmbeddingHandler` classifies its errors for the runners' retry
//! decision (`JobError::should_retry`): an error a later run will hit again is
//! PERMANENT, so the job is failed on its first occurrence instead of spending
//! its whole retry budget, one drain run (and one exit 1) per attempt; a
//! provider or database error stays TRANSIENT, so the budget the unseal's
//! `embedding_generation` jobs carry still absorbs a 429 or a 503.
//!
//! Before this classification every service error became
//! `JobError::ProcessingFailed`, which `should_retry` treats as transient.

use epigraph_jobs::{
    async_trait, ConfigurableEmbeddingHandler, EmbeddingJobError, EmbeddingJobService,
    EmbeddingTokenUsage, EpiGraphJob, Job, JobError, JobHandler,
};
use std::sync::Arc;
use uuid::Uuid;

/// A service whose text read answers `text` (`Ok(None)`: the claim is not in
/// the embedded population; `Err`: the read could not run), whose
/// `already_embedded` pre-check fails with `check` (or answers `false` when it
/// is `None`), and whose store fails with `error` (or succeeds when it is
/// `None`).
struct Service {
    text: Result<Option<String>, EmbeddingJobError>,
    check: Option<EmbeddingJobError>,
    error: Option<EmbeddingJobError>,
}

#[async_trait]
impl EmbeddingJobService for Service {
    async fn get_claim_text(&self, _claim_id: Uuid) -> Result<Option<String>, EmbeddingJobError> {
        self.text.clone()
    }

    async fn already_embedded(&self, _claim_id: Uuid) -> Result<bool, EmbeddingJobError> {
        match &self.check {
            Some(e) => Err(e.clone()),
            None => Ok(false),
        }
    }

    async fn embedding_declined(&self, _claim_id: Uuid) -> Result<bool, EmbeddingJobError> {
        Ok(false)
    }

    async fn generate_and_store(
        &self,
        _claim_id: Uuid,
        _text: &str,
    ) -> Result<Vec<f32>, EmbeddingJobError> {
        match &self.error {
            Some(e) => Err(e.clone()),
            None => Ok(vec![0.0; 4]),
        }
    }

    fn dimension(&self) -> usize {
        4
    }

    fn token_usage(&self) -> EmbeddingTokenUsage {
        EmbeddingTokenUsage::default()
    }
}

fn embedding_job(claim_id: Uuid) -> Job {
    Job::new(
        "embedding_generation",
        serde_json::to_value(EpiGraphJob::EmbeddingGeneration { claim_id }).unwrap(),
    )
}

/// A rate limit and an unavailable provider hit every queued claim alike, so
/// the handler reports them as a provider outage, which uses up no attempt
/// (backlog c1cea5b6). The rate limit's retry-after is passed on.
#[tokio::test]
async fn a_rate_limit_and_an_unavailable_provider_are_an_outage() {
    for (error, want) in [
        (
            EmbeddingJobError::RateLimitExceeded {
                retry_after_secs: 30,
            },
            30,
        ),
        (
            EmbeddingJobError::ProviderUnavailable {
                message: "HTTP 503".to_string(),
            },
            0,
        ),
    ] {
        let handler = ConfigurableEmbeddingHandler::new(Arc::new(Service {
            text: Ok(Some("text".to_string())),
            check: None,
            error: Some(error),
        }));
        let err = handler
            .handle(&embedding_job(Uuid::new_v4()))
            .await
            .expect_err("the provider is down");
        assert!(
            matches!(
                err,
                JobError::ProviderUnavailable { retry_after_secs, .. } if retry_after_secs == want
            ),
            "{err:?}"
        );
        assert!(err.should_retry());
    }
}

/// Whether the handler's error for this service is retryable.
async fn retryable(
    text: Result<Option<&str>, EmbeddingJobError>,
    error: Option<EmbeddingJobError>,
) -> bool {
    let handler = ConfigurableEmbeddingHandler::new(Arc::new(Service {
        text: text.map(|t| t.map(str::to_string)),
        check: None,
        error,
    }));
    handler
        .handle(&embedding_job(Uuid::new_v4()))
        .await
        .expect_err("the handler was expected to fail")
        .should_retry()
}

#[tokio::test]
async fn an_error_a_later_run_would_hit_again_is_permanent() {
    let claim_id = Uuid::new_v4();
    for (name, error) in [
        // The store refused a claim that, read again, still has text: not a
        // claim that left the population (that is a skip), so a failure.
        ("NotFound", EmbeddingJobError::NotFound { claim_id }),
        (
            "ClaimNotFound",
            EmbeddingJobError::ClaimNotFound { claim_id },
        ),
        ("EmptyText", EmbeddingJobError::EmptyText),
        (
            "DimensionMismatch",
            EmbeddingJobError::DimensionMismatch {
                expected: 1536,
                actual: 4,
            },
        ),
    ] {
        assert!(
            !retryable(Ok(Some("text")), Some(error)).await,
            "{name} was retryable: the job spends its whole budget on an error that recurs"
        );
    }
}

#[tokio::test]
async fn a_provider_or_database_error_stays_transient() {
    for (name, error) in [
        (
            "ApiError",
            EmbeddingJobError::ApiError {
                message: "503".to_string(),
            },
        ),
        (
            "RateLimitExceeded",
            EmbeddingJobError::RateLimitExceeded {
                retry_after_secs: 30,
            },
        ),
    ] {
        assert!(
            retryable(Ok(Some("text")), Some(error)).await,
            "{name} was permanent: one transient provider error fails the restore for good"
        );
    }
    // A text read that could not run says nothing about the claim: it fails
    // the job (never a skip) and is retried.
    assert!(
        retryable(
            Err(EmbeddingJobError::ApiError {
                message: "connection reset".to_string(),
            }),
            None
        )
        .await,
        "a failed text read was permanent"
    );
}

/// A text read that succeeded with no text means the claim is owed no vector
/// (retired, sealed, telemetry, deleted), so the job completes as a skip. The
/// store errors here if it is reached.
#[tokio::test]
async fn a_claim_outside_the_embedded_population_completes_as_a_skip() {
    let claim_id = Uuid::new_v4();
    let handler = ConfigurableEmbeddingHandler::new(Arc::new(Service {
        text: Ok(None),
        check: None,
        error: Some(EmbeddingJobError::EmptyText),
    }));
    let result = handler
        .handle(&embedding_job(claim_id))
        .await
        .expect("a claim that is owed no vector fails the job");
    assert_eq!(
        result.output,
        serde_json::json!({"claim_id": claim_id, "skipped": "not_in_embedded_population"})
    );
}

#[tokio::test]
async fn a_payload_of_another_job_variant_is_permanent() {
    let handler = ConfigurableEmbeddingHandler::new(Arc::new(Service {
        text: Ok(Some("text".to_string())),
        check: None,
        error: None,
    }));
    let job = Job::new(
        "embedding_generation",
        serde_json::to_value(EpiGraphJob::TruthPropagation {
            source_claim_id: Uuid::new_v4(),
        })
        .unwrap(),
    );
    let err = handler.handle(&job).await.expect_err("wrong variant");
    assert!(
        !err.should_retry(),
        "a payload that will never be an embedding job was retryable: {err}"
    );
}

/// The store refuses every claim with `NotFound`; the text read answers a text
/// before that and `reread` after it.
struct RefusingStore {
    reread: Result<Option<String>, EmbeddingJobError>,
    refused: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl EmbeddingJobService for RefusingStore {
    async fn get_claim_text(&self, _claim_id: Uuid) -> Result<Option<String>, EmbeddingJobError> {
        if self.refused.load(std::sync::atomic::Ordering::SeqCst) {
            self.reread.clone()
        } else {
            Ok(Some("text".to_string()))
        }
    }

    async fn already_embedded(&self, _claim_id: Uuid) -> Result<bool, EmbeddingJobError> {
        Ok(false)
    }

    async fn embedding_declined(&self, _claim_id: Uuid) -> Result<bool, EmbeddingJobError> {
        Ok(false)
    }

    async fn generate_and_store(
        &self,
        claim_id: Uuid,
        _text: &str,
    ) -> Result<Vec<f32>, EmbeddingJobError> {
        self.refused
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Err(EmbeddingJobError::NotFound { claim_id })
    }

    fn dimension(&self) -> usize {
        4
    }

    fn token_usage(&self) -> EmbeddingTokenUsage {
        EmbeddingTokenUsage::default()
    }
}

/// A store refusal is settled by a second text read: no text is a skip, a
/// failed read is retried, and text that is still there is a permanent failure
/// (something other than the population refused the claim).
#[tokio::test]
async fn a_refused_store_is_settled_by_reading_the_claim_again() {
    async fn run(
        claim_id: Uuid,
        reread: Result<Option<String>, EmbeddingJobError>,
    ) -> Result<serde_json::Value, JobError> {
        ConfigurableEmbeddingHandler::new(Arc::new(RefusingStore {
            reread,
            refused: false.into(),
        }))
        .handle(&embedding_job(claim_id))
        .await
        .map(|r| r.output)
    }
    let claim_id = Uuid::new_v4();

    let gone = run(claim_id, Ok(None)).await.expect("owed no vector");
    assert_eq!(
        gone,
        serde_json::json!({"claim_id": claim_id, "skipped": "not_in_embedded_population"})
    );

    let unread = run(
        claim_id,
        Err(EmbeddingJobError::ApiError {
            message: "connection reset".to_string(),
        }),
    )
    .await
    .expect_err("the second read could not run");
    assert!(unread.should_retry(), "{unread:?}");

    let still_there = run(claim_id, Ok(Some("text".to_string())))
        .await
        .expect_err("a claim that is still owed a vector has none");
    assert!(
        matches!(still_there, JobError::PermanentFailure { .. }),
        "{still_there:?}"
    );
}

/// `AlreadyEmbedded` from the store means a vector landed during the provider
/// call: the job has what it was for, so it completes as a skip.
#[tokio::test]
async fn a_store_that_finds_a_vector_completes_as_a_skip() {
    let claim_id = Uuid::new_v4();
    let handler = ConfigurableEmbeddingHandler::new(Arc::new(Service {
        text: Ok(Some("text".to_string())),
        check: None,
        error: Some(EmbeddingJobError::AlreadyEmbedded { claim_id }),
    }));
    let result = handler
        .handle(&embedding_job(claim_id))
        .await
        .expect("a vector that landed during the provider call fails the job");
    assert_eq!(result.output["skipped"], "already_embedded");
    assert_eq!(result.output["claim_id"], claim_id.to_string());
}

/// `AlreadyEmbedded` from anywhere but the store (here the pre-check) is not
/// turned into a skip; it reaches the classifier, and a re-run would find the
/// same vector, so it is PERMANENT rather than spending the retry budget.
#[tokio::test]
async fn already_embedded_outside_the_store_is_permanent() {
    let claim_id = Uuid::new_v4();
    let handler = ConfigurableEmbeddingHandler::new(Arc::new(Service {
        text: Ok(Some("text".to_string())),
        check: Some(EmbeddingJobError::AlreadyEmbedded { claim_id }),
        error: None,
    }));
    let err = handler
        .handle(&embedding_job(claim_id))
        .await
        .expect_err("the pre-check failed, so the job must fail");
    assert!(
        !err.should_retry(),
        "AlreadyEmbedded was retryable: the job spends its whole budget on a vector that stays"
    );
}
