//! Waiting out a provider's rate limit, within one time budget per run.
//!
//! [`RateLimitBudget`] decides how long to wait and when to stop asking.
//! [`PatientLlm`] applies it to every call of a provider, for a program that
//! has no work of its own to do between two attempts.
//!
//! This is for programs that run on a schedule or by hand. The HTTP API answers
//! a rate limit at once and does not use it.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::future::BoxFuture;

use super::llm_client::{create_llm_client, LlmError, LlmProvider};

/// How long a run waits for rate limits in all, unless it is told otherwise.
pub const DEFAULT_RATE_LIMIT_WAIT: Duration = Duration::from_secs(20 * 60);

/// The first wait when the provider states none. Each later one in a row is
/// twice as long, up to [`LONGEST_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_secs(30);
const LONGEST_BACKOFF: Duration = Duration::from_secs(8 * 60);

/// After this many limits in a row a stated wait is no longer taken at its
/// word: it is lengthened to the backoff when that is longer.
const LIMITS_BEFORE_DOUBT: u32 = 3;

type Sleep = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

/// The time a run may still spend waiting for rate limits. Clones share it.
///
/// Once a wait does not fit any more the budget is used up for good, so that the
/// rest of the run makes no call that is bound to be refused.
#[derive(Clone)]
pub struct RateLimitBudget {
    total: Duration,
    /// No wait lasts beyond this time.
    until: Option<DateTime<Utc>>,
    sleep: Sleep,
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default, Clone, Copy)]
struct State {
    waited: Duration,
    limits_in_a_row: u32,
    used_up: bool,
}

impl Default for RateLimitBudget {
    fn default() -> Self {
        Self::new(DEFAULT_RATE_LIMIT_WAIT)
    }
}

impl std::fmt::Debug for RateLimitBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitBudget")
            .field("total", &self.total)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl RateLimitBudget {
    /// A budget of `total` in all. With zero the first rate limit uses it up.
    pub fn new(total: Duration) -> Self {
        Self::with_sleep(total, |wait| Box::pin(tokio::time::sleep(wait)))
    }

    /// [`Self::new`] with `sleep` in place of the clock, for tests.
    pub fn with_sleep(
        total: Duration,
        sleep: impl Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            total,
            until: None,
            sleep: Arc::new(sleep),
            state: Arc::default(),
        }
    }

    /// The same budget, with every wait over by `until`, if there is one: see
    /// [`super::api_token::ApiToken::wait_until`].
    #[must_use]
    pub fn ending_by(self, until: Option<DateTime<Utc>>) -> Self {
        Self { until, ..self }
    }

    /// The waiting time left.
    fn left(&self, waited: Duration) -> Duration {
        let left = self.total.saturating_sub(waited);
        self.until.map_or(left, |until| {
            left.min((until - Utc::now()).to_std().unwrap_or_default())
        })
    }

    fn state(&self) -> State {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a rate limit outlasted the budget: no further call is to be made.
    pub fn is_used_up(&self) -> bool {
        self.state().used_up
    }

    pub fn total(&self) -> Duration {
        self.total
    }

    /// The time spent waiting so far.
    pub fn waited(&self) -> Duration {
        self.state().waited
    }

    /// The provider answered, with whatever but a rate limit: the next one is
    /// the first of its row again. The time spent stays spent.
    pub fn answered(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .limits_in_a_row = 0;
    }

    /// Wait after a rate limit whose provider stated `retry_after_secs` (0: it
    /// stated no time). False when the wait does not fit the budget: then there
    /// was none, and the budget is used up.
    pub async fn wait(&self, retry_after_secs: u64) -> bool {
        let stated = match retry_after_secs {
            0 => "no wait stated".to_string(),
            secs => format!("the provider states {secs}s"),
        };
        let next = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let left = self.left(state.waited);
            let next = (!state.used_up)
                .then(|| {
                    next_wait(
                        retry_after_secs,
                        state.limits_in_a_row,
                        left,
                        rand::random(),
                    )
                })
                .flatten();
            match next {
                Some(wait) => {
                    state.waited += wait;
                    state.limits_in_a_row += 1;
                }
                None => state.used_up = true,
            }
            next
        };
        let (waited, total) = (self.waited().as_secs(), self.total.as_secs());
        let Some(wait) = next else {
            eprintln!(
                "  Rate limited ({stated}): the next wait does not fit the budget ({waited}s of \
                 {total}s used{}). No further model call in this run.",
                match self.until {
                    Some(_) => ", and the wait must end while the API token is good",
                    None => "",
                }
            );
            return false;
        };
        eprintln!(
            "  Rate limited ({stated}), waiting {}s before retry ({waited}s of {total}s used)...",
            wait.as_secs()
        );
        (self.sleep)(wait).await;
        true
    }

    /// Make the call `send`, again after each wait while it is rate limited.
    /// Returns its last result and the number of calls made, which is 0 when the
    /// budget was used up before.
    pub async fn call<T, F>(&self, mut send: impl FnMut() -> F) -> (Result<T, LlmError>, usize)
    where
        F: Future<Output = Result<T, LlmError>>,
    {
        let mut calls = 0;
        let mut stated = 0;
        while !self.is_used_up() {
            calls += 1;
            match send().await {
                Err(LlmError::RateLimited { retry_after_secs }) => {
                    stated = retry_after_secs;
                    self.wait(retry_after_secs).await;
                }
                answer => {
                    self.answered();
                    return (answer, calls);
                }
            }
        }
        let limited = LlmError::RateLimited {
            retry_after_secs: stated,
        };
        (Err(limited), calls)
    }
}

/// The next wait after `before` limits in a row, or `None` when `left` does not
/// hold it. `chance` in `[0, 1)` spreads the retries of programs that were
/// limited together.
///
/// A stated wait is never cut short: a call before it is over would be refused.
fn next_wait(stated_secs: u64, before: u32, left: Duration, chance: f64) -> Option<Duration> {
    let backoff = FIRST_BACKOFF
        .saturating_mul(2u32.saturating_pow(before))
        .min(LONGEST_BACKOFF)
        .mul_f64(0.75 + chance / 2.0);
    if stated_secs == 0 {
        return (left >= FIRST_BACKOFF).then(|| backoff.min(left));
    }
    let stated = Duration::from_secs(stated_secs);
    if stated > left {
        return None;
    }
    let mut wait = stated + (stated / 10).min(FIRST_BACKOFF).mul_f64(chance);
    if before >= LIMITS_BEFORE_DOUBT {
        wait = wait.max(backoff);
    }
    Some(wait.min(left))
}

/// [`create_llm_client`], with the default budget for rate limits. For a program
/// that asks batch after batch. No wait lasts beyond `until`: a program that then
/// writes with an API token passes its
/// [`wait_until`](super::api_token::ApiToken::wait_until).
///
/// # Errors
/// Those of [`create_llm_client`].
pub fn create_patient_llm_client(
    provider: &str,
    until: Option<DateTime<Utc>>,
) -> Result<Arc<dyn LlmProvider>, LlmError> {
    let llm = create_llm_client(provider)?;
    let budget = RateLimitBudget::default().ending_by(until);
    Ok(Arc::new(PatientLlm::new(llm, budget)))
}

/// A provider whose calls wait out rate limits within a [`RateLimitBudget`].
/// Once that is used up every call is a rate limit, and none is made.
pub struct PatientLlm {
    llm: Arc<dyn LlmProvider>,
    budget: RateLimitBudget,
}

impl PatientLlm {
    pub fn new(llm: Arc<dyn LlmProvider>, budget: RateLimitBudget) -> Self {
        Self { llm, budget }
    }
}

#[async_trait]
impl LlmProvider for PatientLlm {
    fn name(&self) -> &str {
        self.llm.name()
    }

    fn model_name(&self) -> &str {
        self.llm.model_name()
    }

    fn is_active(&self) -> bool {
        self.llm.is_active()
    }

    async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
        self.budget.call(|| self.llm.complete_json(prompt)).await.0
    }

    async fn complete_json_schema(
        &self,
        prompt: &str,
        schema: &serde_json::Value,
    ) -> Result<serde_json::Value, LlmError> {
        self.budget
            .call(|| self.llm.complete_json_schema(prompt, schema))
            .await
            .0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Waits = Arc<Mutex<Vec<f64>>>;

    /// A budget on a clock that only notes the waits.
    fn budget(total_secs: u64) -> (RateLimitBudget, Waits) {
        let waits = Waits::default();
        let noted = waits.clone();
        let budget = RateLimitBudget::with_sleep(Duration::from_secs(total_secs), move |wait| {
            noted.lock().unwrap().push(wait.as_secs_f64());
            Box::pin(std::future::ready(()))
        });
        (budget, waits)
    }

    fn secs(stated: u64, before: u32, left: u64, chance: f64) -> Option<f64> {
        next_wait(stated, before, Duration::from_secs(left), chance).map(|w| w.as_secs_f64())
    }

    #[test]
    fn waits_without_a_stated_time_grow_to_a_ceiling_and_are_spread() {
        let middle = |before| secs(0, before, 10_000, 0.5);
        assert_eq!(
            [0, 1, 2, 3, 4, 5, 40].map(middle),
            [30., 60., 120., 240., 480., 480., 480.].map(Some)
        );
        assert_eq!(secs(0, 1, 10_000, 0.0), Some(45.0));
        assert_eq!(secs(0, 1, 10_000, 1.0), Some(75.0));
        // The last one takes what is left, unless that is hardly a wait.
        assert_eq!(secs(0, 4, 100, 0.5), Some(100.0));
        assert_eq!(secs(0, 4, 29, 0.5), None);
    }

    #[test]
    fn a_stated_wait_is_kept_and_never_cut_short() {
        assert_eq!(secs(200, 0, 1_000, 0.0), Some(200.0));
        assert_eq!(secs(200, 0, 1_000, 0.5), Some(210.0));
        assert_eq!(secs(200, 0, 200, 0.5), Some(200.0));
        assert_eq!(secs(201, 0, 200, 0.5), None);
        assert_eq!(secs(u64::MAX, 0, 1_000, 0.5), None);
        // A short one that did not help three times gives way to the backoff.
        assert_eq!(secs(1, 2, 1_000, 0.0), Some(1.0));
        assert_eq!(secs(1, 3, 1_000, 0.5), Some(240.0));
        assert_eq!(secs(600, 3, 1_000, 0.0), Some(600.0));
    }

    #[tokio::test]
    async fn an_answer_ends_the_row_and_gives_no_time_back() {
        let (budget, waits) = budget(100);
        assert!(budget.wait(0).await && budget.wait(0).await);
        budget.answered();
        let before = budget.waited();
        assert!(!budget.wait(100).await, "{before:?} are spent");
        assert!(budget.is_used_up());
        assert_eq!(budget.waited(), before);
        assert!(!budget.wait(1).await, "used up for good");
        let waits = waits.lock().unwrap().clone();
        assert_eq!(waits.len(), 2);
        assert!(waits[0] < waits[1], "{waits:?}");
        let (fresh, _) = self::budget(1_000);
        for _ in 0..3 {
            assert!(fresh.wait(1).await);
        }
        fresh.answered();
        assert!(fresh.wait(1).await);
        assert!(fresh.waited() < Duration::from_secs(5), "{fresh:?}");
    }

    /// On the paused clock of the runtime, which only a real sleep moves.
    #[tokio::test(start_paused = true)]
    async fn a_wait_takes_the_time_it_says() {
        let start = tokio::time::Instant::now();
        let budget = RateLimitBudget::new(Duration::from_secs(1_000));
        assert!(budget.wait(300).await);
        let slept = start.elapsed();
        assert!(slept >= Duration::from_secs(300), "{slept:?}");
        assert!(slept.abs_diff(budget.waited()) < Duration::from_millis(10));
        assert!(!budget.wait(900).await);
        assert_eq!(start.elapsed(), slept);
    }

    /// The client of the batch programs waits, and no longer than it may.
    #[tokio::test(start_paused = true)]
    async fn the_created_client_is_a_patient_one() {
        for (until, answered) in [(None, true), (Some(Utc::now()), false)] {
            let llm = Arc::new(Limited {
                limited: 1,
                login_refused: false,
                calls: AtomicUsize::new(0),
            });
            epigraph_interfaces::register_llm_provider(llm);
            let client = create_patient_llm_client("limited", until).unwrap();
            assert_eq!(client.complete_json("p").await.is_ok(), answered);
        }
    }

    /// Whichever ends first counts, the budget or the time it is given.
    #[tokio::test]
    async fn no_wait_lasts_beyond_the_time_given() {
        for (stated, minutes, waits) in [(400, Some(10), true), (700, Some(10), false)] {
            let until = minutes.map(|m| Utc::now() + chrono::Duration::minutes(m));
            let budget = budget(1_200).0.ending_by(until);
            assert_eq!(budget.wait(stated).await, waits, "{stated}");
        }
        let past = Some(Utc::now() - chrono::Duration::minutes(1));
        assert!(!budget(1_200).0.ending_by(past).wait(0).await);
        let far = Some(Utc::now() + chrono::Duration::hours(9));
        assert!(!budget(1_200).0.ending_by(far).wait(1_201).await);
        assert!(budget(1_200).0.ending_by(None).wait(1_200).await);
    }

    #[tokio::test]
    async fn without_a_budget_nothing_is_waited_for() {
        for stated in [0, 1] {
            let (budget, waits) = budget(0);
            assert!(!budget.wait(stated).await);
            assert!(waits.lock().unwrap().is_empty());
        }
    }

    /// Answers the first `limited` calls with a rate limit, and the later ones
    /// with the name of the method, or with a refused login.
    struct Limited {
        limited: usize,
        login_refused: bool,
        calls: AtomicUsize,
    }

    impl Limited {
        fn answer(&self, method: &str) -> Result<serde_json::Value, LlmError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) < self.limited {
                return Err(LlmError::RateLimited {
                    retry_after_secs: 0,
                });
            }
            if self.login_refused {
                return Err(LlmError::RequestFailed {
                    message: "HTTP 401 Unauthorized: revoked".into(),
                });
            }
            Ok(method.into())
        }
    }

    #[async_trait]
    impl LlmProvider for Limited {
        fn name(&self) -> &str {
            "limited"
        }
        fn model_name(&self) -> &str {
            "limited-model"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, _: &str) -> Result<serde_json::Value, LlmError> {
            self.answer("plain")
        }
        async fn complete_json_schema(
            &self,
            _: &str,
            _: &serde_json::Value,
        ) -> Result<serde_json::Value, LlmError> {
            self.answer("schema")
        }
    }

    fn patient(
        limited: usize,
        login_refused: bool,
        total: u64,
    ) -> (PatientLlm, Arc<Limited>, Waits) {
        let llm = Arc::new(Limited {
            limited,
            login_refused,
            calls: AtomicUsize::new(0),
        });
        let (budget, waits) = budget(total);
        (PatientLlm::new(llm.clone(), budget), llm, waits)
    }

    #[tokio::test]
    async fn a_patient_provider_waits_and_passes_the_answer_on() {
        let (llm, _, waits) = patient(3, false, 1_000);
        assert_eq!((llm.name(), llm.model_name()), ("limited", "limited-model"));
        assert_eq!(llm.complete_json("p").await.unwrap(), "plain");
        assert_eq!(waits.lock().unwrap().len(), 3);
        let schema = serde_json::json!({});
        assert_eq!(
            llm.complete_json_schema("p", &schema).await.unwrap(),
            "schema"
        );
    }

    /// The next batch of a program with a used up budget is not sent.
    #[tokio::test]
    async fn a_patient_provider_stops_calling_when_its_budget_is_used_up() {
        let (llm, inner, waits) = patient(usize::MAX, false, 50);
        for _ in 0..3 {
            let err = llm.complete_json("p").await.unwrap_err();
            assert!(matches!(err, LlmError::RateLimited { .. }), "{err:?}");
        }
        let (calls, waits) = (inner.calls.load(Ordering::SeqCst), waits.lock().unwrap());
        assert_eq!((calls, waits.len()), (2, 1), "{waits:?}");
    }

    #[tokio::test]
    async fn a_refused_login_is_not_waited_for() {
        for limited in [0, 1] {
            let (llm, inner, waits) = patient(limited, true, 1_000);
            let err = llm.complete_json("p").await.unwrap_err();
            assert!(err.to_string().contains("401 Unauthorized"), "{err}");
            assert_eq!(inner.calls.load(Ordering::SeqCst), limited + 1);
            assert_eq!(waits.lock().unwrap().len(), limited);
        }
    }
}
