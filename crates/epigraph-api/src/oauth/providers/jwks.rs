//! Cached JWKS fetcher shared by all providers.
//!
//! - TTL: 1h.
//! - Stale-grace: 5m beyond TTL if upstream is unreachable on refresh.
//! - Kid-not-found: a single forced refetch; if still missing, validation fails.
//! - Concurrent fetches for the same URL are coalesced (single-flight).
//! - At most one fetch per URL per `MIN_FETCH_INTERVAL`, whether the last one
//!   succeeded or failed: inside it a refetch is answered from the cache, or
//!   with the last failure when nothing usable is cached.
//! - Every provider request has a connect and a total timeout.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::Mutex;
// Tokio's clock, so a test can move it.
use tokio::time::Instant;

use super::traits::ProviderError;

const TTL: Duration = Duration::from_secs(60 * 60);
const STALE_GRACE: Duration = Duration::from_secs(5 * 60);
/// The shortest time between two fetches of one URL. A key the provider
/// starts signing with inside it is refused until it has passed.
const MIN_FETCH_INTERVAL: Duration = Duration::from_secs(30);
/// Limits on one request to an identity provider (its keys or its token
/// endpoint): a stalled provider fails the sign-in after at most the total.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct Entry {
    keys: Value, // the "keys" array as a Value
    fetched_at: Instant,
}

/// The end of the last fetch of a URL, and its error if it failed.
#[derive(Clone)]
struct Attempt {
    ended_at: Instant,
    error: Option<String>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Entry>,
    attempts: HashMap<String, Attempt>,
    /// Per-URL coalescing locks. Holding the mutex serializes refresh for that URL.
    locks: HashMap<String, Arc<Mutex<()>>>,
}

#[derive(Clone)]
pub struct JwksCache {
    inner: Arc<Mutex<Inner>>,
    fetcher: Arc<dyn JwksFetcher>,
    http: reqwest::Client,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

/// The client every identity-provider request goes through.
fn provider_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .build()
        // As `reqwest::Client::new`: it fails only when TLS cannot initialize.
        .expect("build the identity-provider HTTP client")
}

#[allow(clippy::double_must_use)] // async_trait's generated #[must_use] on an already-must-use boxed future
#[async_trait::async_trait]
pub trait JwksFetcher: Send + Sync {
    async fn fetch(&self, url: &str) -> Result<Value, String>;
}

struct ReqwestFetcher(reqwest::Client);

#[async_trait::async_trait]
impl JwksFetcher for ReqwestFetcher {
    async fn fetch(&self, url: &str) -> Result<Value, String> {
        let resp = self.0.get(url).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("status {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }
}

impl JwksCache {
    pub fn new() -> Self {
        let http = provider_http_client();
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
            fetcher: Arc::new(ReqwestFetcher(http.clone())),
            http,
        }
    }

    /// Test-only constructor that injects a custom fetcher.
    #[cfg(test)]
    pub fn with_fetcher(fetcher: Arc<dyn JwksFetcher>) -> Self {
        Self {
            fetcher,
            ..Self::new()
        }
    }

    /// The time-limited client shared by every provider built on this cache.
    pub(super) fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    /// Fetch (or return cached) JWKS keys array for the given URL.
    pub async fn get(&self, url: &str) -> Result<Value, ProviderError> {
        if let Some(keys) = self.fresh(url).await {
            return Ok(keys);
        }
        self.refresh(url).await
    }

    /// Refetch (used when a kid lookup misses on cached JWKS). Bypasses the
    /// TTL check, but not `MIN_FETCH_INTERVAL`: the kid is read from an
    /// unverified token, so a miss must not buy a fetch each time.
    pub async fn refetch(&self, url: &str) -> Result<Value, ProviderError> {
        self.refresh_internal(url, true).await
    }

    async fn fresh(&self, url: &str) -> Option<Value> {
        let inner = self.inner.lock().await;
        let entry = inner.entries.get(url)?;
        if entry.fetched_at.elapsed() < TTL {
            Some(entry.keys.clone())
        } else {
            None
        }
    }

    async fn refresh(&self, url: &str) -> Result<Value, ProviderError> {
        self.refresh_internal(url, false).await
    }

    async fn refresh_internal(&self, url: &str, force_fetch: bool) -> Result<Value, ProviderError> {
        // Acquire per-URL lock for single-flight coalescing.
        let lock = {
            let mut inner = self.inner.lock().await;
            inner
                .locks
                .entry(url.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let guard = lock.lock_owned().await;

        // Re-check freshness after acquiring the lock — another caller may have refreshed.
        // Skip this check if force_fetch is true (used by refetch).
        if !force_fetch {
            if let Some(keys) = self.fresh(url).await {
                return Ok(keys);
            }
        }

        // The last fetch, by whoever held the lock before or earlier, answers
        // this caller too while it is recent.
        let recent = {
            let inner = self.inner.lock().await;
            inner
                .attempts
                .get(url)
                .filter(|a| a.ended_at.elapsed() < MIN_FETCH_INTERVAL)
                .cloned()
        };
        if let Some(attempt) = recent {
            return self
                .usable(url)
                .await
                .ok_or_else(|| ProviderError::JwksFetch(attempt.error.unwrap_or_default()));
        }

        // On its own task, which holds the lock: a caller that goes away
        // neither cancels the fetch nor leaves it unrecorded.
        let cache = self.clone();
        let task_url = url.to_string();
        let fetched = tokio::spawn(async move {
            let _guard = guard;
            cache.fetch_and_record(&task_url).await
        })
        .await
        .unwrap_or_else(|e| Err(format!("the JWKS fetch task failed: {e}")));
        match fetched {
            Ok(keys) => Ok(keys),
            // Stale-grace: serve cached value if still within TTL+STALE_GRACE.
            Err(e) => match self.usable(url).await {
                Some(keys) => {
                    tracing::warn!(url, error = %e, "JWKS refresh failed, serving stale cache");
                    Ok(keys)
                }
                None => Err(ProviderError::JwksFetch(e)),
            },
        }
    }

    /// The cached keys while they are within TTL+STALE_GRACE.
    async fn usable(&self, url: &str) -> Option<Value> {
        let inner = self.inner.lock().await;
        inner
            .entries
            .get(url)
            .filter(|entry| entry.fetched_at.elapsed() < TTL + STALE_GRACE)
            .map(|entry| entry.keys.clone())
    }

    /// One upstream fetch, its keys cached and its end recorded.
    async fn fetch_and_record(&self, url: &str) -> Result<Value, String> {
        let result = self.fetcher.fetch(url).await.and_then(|body| {
            body.get("keys")
                .cloned()
                .ok_or_else(|| "missing 'keys' array".to_string())
        });
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
        if let Ok(keys) = &result {
            inner.entries.insert(
                url.to_string(),
                Entry {
                    keys: keys.clone(),
                    fetched_at: now,
                },
            );
        }
        inner.attempts.insert(
            url.to_string(),
            Attempt {
                ended_at: now,
                error: result.as_ref().err().cloned(),
            },
        );
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingFetcher {
        count: AtomicUsize,
        body: Value,
    }

    #[async_trait::async_trait]
    impl JwksFetcher for CountingFetcher {
        async fn fetch(&self, _url: &str) -> Result<Value, String> {
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(self.body.clone())
        }
    }

    fn body() -> Value {
        serde_json::json!({"keys":[{"kid":"a","kty":"RSA"}]})
    }

    #[tokio::test]
    async fn caches_within_ttl() {
        let f = Arc::new(CountingFetcher {
            count: AtomicUsize::new(0),
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f.clone());
        cache.get("https://example/jwks").await.unwrap();
        cache.get("https://example/jwks").await.unwrap();
        assert_eq!(f.count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn coalesces_concurrent_misses() {
        let f = Arc::new(CountingFetcher {
            count: AtomicUsize::new(0),
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f.clone());
        let mut handles = vec![];
        for _ in 0..10 {
            let c = cache.clone();
            handles.push(tokio::spawn(async move {
                c.get("https://example/jwks").await.unwrap()
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            f.count.load(Ordering::SeqCst),
            1,
            "10 concurrent gets must hit upstream exactly once"
        );
    }

    struct FailingFetcher {
        count: AtomicUsize,
        succeed_first: bool,
        body: Value,
    }

    #[async_trait::async_trait]
    impl JwksFetcher for FailingFetcher {
        async fn fetch(&self, _url: &str) -> Result<Value, String> {
            let n = self.count.fetch_add(1, Ordering::SeqCst);
            if n == 0 && self.succeed_first {
                Ok(self.body.clone())
            } else {
                Err("upstream 503".into())
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stale_grace_serves_old_value() {
        let f = Arc::new(FailingFetcher {
            count: AtomicUsize::new(0),
            succeed_first: true,
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f.clone());

        // Seed cache.
        cache.get("https://example/jwks").await.unwrap();

        // Force a refetch — upstream is now failing, but stale cache should serve.
        tokio::time::advance(MIN_FETCH_INTERVAL).await;
        let result = cache.refetch("https://example/jwks").await.unwrap();
        assert_eq!(result, body().get("keys").cloned().unwrap());
        assert_eq!(
            f.count.load(Ordering::SeqCst),
            2,
            "the refetch reached upstream"
        );
    }

    #[tokio::test]
    async fn cold_failure_returns_error() {
        let f = Arc::new(FailingFetcher {
            count: AtomicUsize::new(0),
            succeed_first: false,
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f);
        let err = cache.get("https://example/jwks").await.unwrap_err();
        assert!(matches!(err, ProviderError::JwksFetch(_)));
    }

    /// A refetch bypasses the TTL, once per interval: the kid that asks for it
    /// comes from an unverified token.
    #[tokio::test(start_paused = true)]
    async fn refetch_bypasses_the_ttl_at_most_once_per_interval() {
        const URL: &str = "https://example/jwks";
        let f = Arc::new(CountingFetcher {
            count: AtomicUsize::new(0),
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f.clone());
        cache.get(URL).await.unwrap();
        for _ in 0..20 {
            cache.refetch(URL).await.unwrap();
        }
        assert_eq!(
            f.count.load(Ordering::SeqCst),
            1,
            "refetches inside the interval are answered from the cache"
        );

        tokio::time::advance(MIN_FETCH_INTERVAL).await;
        let mut handles = vec![];
        for _ in 0..20 {
            let c = cache.clone();
            handles.push(tokio::spawn(async move { c.refetch(URL).await.unwrap() }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            f.count.load(Ordering::SeqCst),
            2,
            "past the interval one refetch goes upstream, though the TTL has not passed"
        );
    }

    /// With nothing cached, a failing provider is asked once per interval too,
    /// and is asked again after it.
    #[tokio::test(start_paused = true)]
    async fn a_failed_cold_fetch_is_not_repeated_inside_the_interval() {
        const URL: &str = "https://example/jwks";
        let f = Arc::new(FailingFetcher {
            count: AtomicUsize::new(0),
            succeed_first: false,
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f.clone());
        for _ in 0..5 {
            let err = cache.get(URL).await.unwrap_err();
            assert!(
                matches!(&err, ProviderError::JwksFetch(m) if m == "upstream 503"),
                "{err:?}"
            );
        }
        assert_eq!(f.count.load(Ordering::SeqCst), 1);
        tokio::time::advance(MIN_FETCH_INTERVAL).await;
        cache.get(URL).await.unwrap_err();
        assert_eq!(f.count.load(Ordering::SeqCst), 2);
    }

    struct SlowFetcher {
        count: AtomicUsize,
        body: Value,
    }

    #[async_trait::async_trait]
    impl JwksFetcher for SlowFetcher {
        async fn fetch(&self, _url: &str) -> Result<Value, String> {
            self.count.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(self.body.clone())
        }
    }

    /// A caller that disconnects mid-fetch does not cancel it: the next caller
    /// is served by the same fetch.
    #[tokio::test(start_paused = true)]
    async fn a_caller_that_goes_away_leaves_the_fetch_running() {
        const URL: &str = "https://example/jwks";
        let f = Arc::new(SlowFetcher {
            count: AtomicUsize::new(0),
            body: body(),
        });
        let cache = JwksCache::with_fetcher(f.clone());
        tokio::time::timeout(Duration::from_secs(1), cache.get(URL))
            .await
            .expect_err("PREMISE: the first caller gives up mid-fetch");
        cache.get(URL).await.unwrap();
        assert_eq!(f.count.load(Ordering::SeqCst), 1);
    }

    /// The production client against a provider that accepts and never answers.
    /// Several callers wait on it at once: all of them, not only the one that
    /// fetches, are answered within one total timeout.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_provider_fails_every_waiter_within_the_total_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let cache = JwksCache::new();
        let started = Instant::now();
        let mut handles = vec![];
        for _ in 0..5 {
            let (c, u) = (cache.clone(), url.clone());
            handles.push(tokio::spawn(async move {
                // Far past the limit, so a fetch with none fails here instead
                // of hanging the test.
                tokio::time::timeout(TOTAL_TIMEOUT * 20, c.get(&u)).await
            }));
        }
        for h in handles {
            let err = h
                .await
                .unwrap()
                .expect("answered by the client's own timeout")
                .unwrap_err();
            assert!(matches!(err, ProviderError::JwksFetch(_)), "{err:?}");
        }
        assert!(
            started.elapsed() <= TOTAL_TIMEOUT + Duration::from_secs(1),
            "waited {:?}",
            started.elapsed()
        );
        drop(listener);
    }
}
