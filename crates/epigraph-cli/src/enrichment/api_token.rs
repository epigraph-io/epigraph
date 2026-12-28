//! The API token of a program that asks a model and then writes to the API.
//!
//! An agent's token lasts 15 minutes, which a wait for a rate limit can outlast:
//! the answer is then paid for, and its write refused. A program that can get
//! another token renews it ([`ApiToken::renewed`]). One that was handed its token
//! must not wait beyond it ([`ApiToken::wait_until`]).

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use futures::future::BoxFuture;
use tokio::sync::Mutex;

/// The life assumed of a token that does not say when it ends: that of the
/// shortest one the API gives out.
const SHORTEST_LIFE: Duration = Duration::minutes(15);

/// The part of a token's life that is not waited away: the model still has to
/// answer, and the answer to be written.
const KEPT_FOR_WRITING: Duration = Duration::minutes(5);

/// A token that ends this soon is replaced before it is used.
const RENEWED_BEFORE: Duration = Duration::minutes(1);

type Renew = Arc<dyn Fn() -> BoxFuture<'static, Result<String, String>> + Send + Sync>;

/// A bearer token. Clones share it, and its renewal.
#[derive(Clone)]
pub struct ApiToken {
    held: Arc<Mutex<Held>>,
    /// When the token the program started with ends.
    first_ends: DateTime<Utc>,
    renew: Option<Renew>,
}

struct Held {
    token: String,
    ends: DateTime<Utc>,
}

impl Held {
    fn new(token: String) -> Self {
        let ends = ends(&token).unwrap_or_else(|| Utc::now() + SHORTEST_LIFE);
        Self { token, ends }
    }
}

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiToken")
            .field("first_ends", &self.first_ends)
            .field("renewable", &self.renew.is_some())
            .finish_non_exhaustive()
    }
}

impl ApiToken {
    /// A token the program was handed and cannot replace.
    pub fn fixed(token: String) -> Self {
        let held = Held::new(token);
        Self {
            first_ends: held.ends,
            held: Arc::new(Mutex::new(held)),
            renew: None,
        }
    }

    /// A token that `renew` replaces when it is about to end.
    pub fn renewed(
        token: String,
        renew: impl Fn() -> BoxFuture<'static, Result<String, String>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            renew: Some(Arc::new(renew)),
            ..Self::fixed(token)
        }
    }

    /// The token for a request that is sent now.
    ///
    /// # Errors
    /// The token has ended and could not be renewed.
    pub async fn bearer(&self) -> Result<String, String> {
        let mut held = self.held.lock().await;
        if let Some(renew) = &self.renew {
            if held.ends - Utc::now() < RENEWED_BEFORE {
                match renew().await {
                    Ok(token) => *held = Held::new(token),
                    Err(e) if held.ends <= Utc::now() => {
                        return Err(format!("the API token has ended and was not renewed: {e}"));
                    }
                    Err(e) => eprintln!("token: not renewed ({e}); using it while it lasts"),
                }
            }
        }
        Ok(held.token.clone())
    }

    /// The time by which a wait for a rate limit has to be over, `None` when the
    /// token is renewed after it.
    pub fn wait_until(&self) -> Option<DateTime<Utc>> {
        self.renew
            .is_none()
            .then(|| self.first_ends - KEPT_FOR_WRITING)
    }
}

/// When `token` ends by its own `exp`, which is read and not verified: the API
/// does that. `None` when it has none that can be read.
fn ends(token: &str) -> Option<DateTime<Utc>> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    DateTime::from_timestamp(claims.get("exp")?.as_i64()?, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A token that ends in `mins`, in the shape of the API's.
    fn token(mins: i64) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let exp = (Utc::now() + Duration::minutes(mins)).timestamp();
        let payload = serde_json::json!({ "exp": exp }).to_string();
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(payload))
    }

    fn minutes_to_wait(token: &ApiToken) -> Option<i64> {
        let left = token.wait_until()? - Utc::now();
        Some((left.num_seconds() + 30).div_euclid(60))
    }

    #[test]
    fn a_wait_ends_before_a_token_that_cannot_be_renewed() {
        assert_eq!(minutes_to_wait(&ApiToken::fixed(token(60))), Some(55));
        assert_eq!(minutes_to_wait(&ApiToken::fixed(token(15))), Some(10));
        for unreadable in ["", "opaque", "a.b.c", "e30.e30.e30"] {
            let token = ApiToken::fixed(unreadable.into());
            assert_eq!(minutes_to_wait(&token), Some(10), "{unreadable:?}");
        }
        let renewed = ApiToken::renewed(token(15), || Box::pin(async { Err("unused".into()) }));
        assert_eq!(renewed.wait_until(), None);
    }

    #[tokio::test]
    async fn a_token_is_renewed_when_it_is_about_to_end() {
        let renewals = Arc::new(AtomicUsize::new(0));
        let counted = renewals.clone();
        let (long, next) = (token(15), token(16));
        let renewed = |first: String| {
            let (counted, next) = (counted.clone(), next.clone());
            ApiToken::renewed(first, move || {
                counted.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::ready(Ok(next.clone())))
            })
        };
        assert_eq!(renewed(long.clone()).bearer().await.unwrap(), long);
        assert_eq!(renewals.load(Ordering::SeqCst), 0);
        let ended = renewed(token(-1));
        for holder in [ended.clone(), ended] {
            assert_eq!(holder.bearer().await.unwrap(), next);
        }
        assert_eq!(renewals.load(Ordering::SeqCst), 1, "clones share it");
    }

    #[tokio::test]
    async fn a_token_that_was_not_renewed_is_used_while_it_lasts() {
        let refused = |first| ApiToken::renewed(first, || Box::pin(async { Err("down".into()) }));
        let ending = format!("{}.", token(0));
        // Still valid for some seconds.
        let soon = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
            let exp = Utc::now().timestamp() + 30;
            format!(
                "e30.{}.c2ln",
                URL_SAFE_NO_PAD.encode(format!("{{\"exp\":{exp}}}"))
            )
        };
        assert_eq!(refused(soon.clone()).bearer().await.unwrap(), soon);
        let err = refused(ending).bearer().await.unwrap_err();
        assert!(err.contains("not renewed: down"), "{err}");
    }
}
