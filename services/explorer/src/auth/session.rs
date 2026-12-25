//! In-memory sessions and the `epx_session` cookie (plan §3.3).
//!
//! A session id is 256 random bits, base64url (43 chars). The store maps it to
//! the user's upstream tokens. A restart empties the store and every user
//! signs in again (documented in the README).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use axum::http::{header, HeaderMap, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use cookie::{Cookie, SameSite};
use rand::RngCore;

use crate::config::Config;

pub const SESSION_COOKIE: &str = "epx_session";
/// The session cookie's `__Host-`-prefixed name, used when the deployment
/// permits it (see [`Config::host_prefixed_cookies`]). A browser accepts a
/// `__Host-` cookie only from a `Secure` `Set-Cookie` with `Path=/` and no
/// `Domain`, which is exactly what stops a sibling subdomain of a non-PSL
/// parent domain from overwriting it.
pub const SESSION_COOKIE_HOST_PREFIXED: &str = "__Host-epx_session";
/// Cookie lifetime; matches the upstream refresh token's 30 days.
pub const SESSION_COOKIE_MAX_AGE_SECS: i64 = 30 * 24 * 60 * 60;

/// `nbytes` of OS-seeded CSPRNG output, base64url without padding. Use for
/// session ids, OAuth `state`, PKCE verifiers (32 bytes → 43 chars) and
/// handoff codes.
pub fn random_token(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Opaque session identifier. `Debug`/`Display` never print the value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

impl SessionId {
    const LEN: usize = 43;

    pub fn generate() -> Self {
        SessionId(random_token(32))
    }

    /// Accepts only the exact shape [`SessionId::generate`] produces, so a
    /// junk cookie never reaches the store.
    pub fn parse(raw: &str) -> Option<Self> {
        let ok = raw.len() == Self::LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        ok.then(|| SessionId(raw.to_string()))
    }

    /// The raw value — only for the cookie and for store keys.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(<redacted>)")
    }
}

/// One signed-in browser. `Debug` hides the tokens.
///
/// `access_token` / `refresh_token` are the READ pair (`claims:read
/// groups:read`, [`super::oauth::SCOPE`]) that every page and BFF call
/// carries. `write` is the optional step-up grant (`claims:write`, backlog
/// f717ae8c ruling form; backlog d1b2a385 claim actions): held beside the
/// read pair, never in its place, and used by those writes alone.
#[derive(Clone)]
pub struct Session {
    pub access_token: String,
    /// Rotated on every refresh; always store the new one.
    pub refresh_token: String,
    /// Access-token expiry (from `expires_in` at mint/refresh time).
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    /// The step-up write grant, if the viewer has granted one.
    pub write: Option<WriteGrant>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .field("write", &self.write)
            .finish()
    }
}

impl Session {
    /// The write grant if there is one and its token has not expired.
    /// Every write page's gate asks this, never `write.is_some()`.
    pub fn live_write_grant(&self) -> Option<&WriteGrant> {
        self.write.as_ref().filter(|g| g.is_live(Utc::now()))
    }
}

/// A step-up grant: a `claims:write` access token obtained by a second,
/// explicit authorization (`GET /auth/step-up`), and the CSRF token minted
/// with it.
///
/// - No refresh token is kept: the step-up's refresh token is revoked as soon
///   as the code is redeemed, so write authority ends when this access token
///   does (1 h upstream) and the viewer steps up again.
/// - The token is private. [`WriteGrant::write_bearer`] is crate-only and called
///   from exactly three places, pinned by `tests/rulings_write.rs`: the ruling
///   POST (`upstream::ruling_write::record_ruling`), the three claim actions
///   (`upstream::claim_write::send`) and its revocation
///   (`auth::oauth::revoke_access_token`).
#[derive(Clone)]
pub struct WriteGrant {
    access_token: String,
    expires_at: DateTime<Utc>,
    csrf_token: String,
}

impl fmt::Debug for WriteGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteGrant")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("csrf_token", &"<redacted>")
            .finish()
    }
}

impl WriteGrant {
    /// A grant for `access_token` with a freshly minted CSRF token.
    pub fn new(access_token: String, expires_at: DateTime<Utc>) -> Self {
        Self {
            access_token,
            expires_at,
            csrf_token: random_token(32),
        }
    }

    /// Still usable at `now`. A token within a few seconds of expiry is
    /// treated as expired, so a form is never posted with a token that dies
    /// on the way.
    pub fn is_live(&self, now: DateTime<Utc>) -> bool {
        self.expires_at - now > chrono::Duration::seconds(5)
    }

    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// The CSRF token every write form carries.
    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    /// Constant-time check of a submitted CSRF token. An absent or empty
    /// value never matches.
    pub fn csrf_matches(&self, presented: Option<&str>) -> bool {
        use subtle::ConstantTimeEq;
        match presented {
            Some(p) if !p.is_empty() => bool::from(p.as_bytes().ct_eq(self.csrf_token.as_bytes())),
            _ => false,
        }
    }

    /// The `claims:write` bearer. See the type's doc for the only callers.
    pub(crate) fn write_bearer(&self) -> &str {
        &self.access_token
    }
}

/// What is known about the refresh token a session holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RefreshToken {
    /// Upstream issued it and it has not been presented since.
    Usable,
    /// It was presented and no usable answer came, so upstream may have spent
    /// it. Housekeeping presents it again (`super::end::settle_sessions`).
    Unconfirmed,
    /// Upstream refused it. It is not presented again, and the session ends
    /// with the access token it holds.
    Refused,
}

struct Entry {
    session: Session,
    /// Serialises refreshes for this session (single-flight, plan §3.3), and
    /// the revocation of its tokens once it has ended.
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    refresh_token: RefreshToken,
    /// Set by [`SessionStore::end`]. An ended session is invisible to every
    /// request; the entry stays only until its tokens are revoked.
    ended_at: Option<Instant>,
    /// Set on a popup sign-in's session until a request presents its cookie:
    /// until then no browser is known to hold it
    /// ([`SessionStore::end_awaiting_cookie`]). A monotonic time, like the
    /// handoff code's own expiry.
    awaiting_cookie_since: Option<Instant>,
}

impl Entry {
    fn is_live(&self) -> bool {
        self.ended_at.is_none()
    }
}

/// Clonable handle to the process-wide session map.
#[derive(Clone, Default)]
pub struct SessionStore {
    inner: Arc<RwLock<HashMap<String, Entry>>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Entry>> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Entry>> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Store a new session under a fresh random id.
    pub fn create(
        &self,
        access_token: String,
        refresh_token: String,
        expires_at: DateTime<Utc>,
    ) -> SessionId {
        let id = SessionId::generate();
        let entry = Entry {
            session: Session {
                access_token,
                refresh_token,
                expires_at,
                created_at: Utc::now(),
                write: None,
            },
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            refresh_token: RefreshToken::Usable,
            ended_at: None,
            awaiting_cookie_since: None,
        };
        self.write().insert(id.0.clone(), entry);
        id
    }

    pub fn get(&self, id: &SessionId) -> Option<Session> {
        self.read()
            .get(&id.0)
            .filter(|e| e.is_live())
            .map(|e| e.session.clone())
    }

    /// The live session whose cookie a request presented. That settles
    /// [`SessionStore::await_cookie`]: the browser kept the cookie.
    pub fn present(&self, id: &SessionId) -> Option<Session> {
        let awaiting = |e: &Entry| e.awaiting_cookie_since.is_some();
        if self.read().get(&id.0).is_some_and(awaiting) {
            if let Some(e) = self.write().get_mut(&id.0) {
                e.awaiting_cookie_since = None;
            }
        }
        self.get(id)
    }

    /// From now on wait for a request that presents this session's cookie; the
    /// session ends without one. Called for a popup sign-in, and again when its
    /// handoff code is redeemed. Returns false if the session is not live.
    pub fn await_cookie(&self, id: &SessionId) -> bool {
        match self.write().get_mut(&id.0).filter(|e| e.is_live()) {
            Some(e) => {
                e.awaiting_cookie_since = Some(Instant::now());
                true
            }
            None => false,
        }
    }

    /// Replace the tokens after a refresh. Returns false if the session is
    /// gone (logged out or expired meanwhile). A session that ended while the
    /// refresh was in flight still takes the pair, so that what is revoked is
    /// the pair upstream issued last, but it hands no token out again.
    pub fn update_tokens(
        &self,
        id: &SessionId,
        access_token: String,
        refresh_token: String,
        expires_at: DateTime<Utc>,
    ) -> bool {
        match self.write().get_mut(&id.0) {
            Some(e) => {
                e.session.access_token = access_token;
                e.session.refresh_token = refresh_token;
                e.session.expires_at = expires_at;
                e.refresh_token = RefreshToken::Usable;
                e.is_live()
            }
            None => false,
        }
    }

    /// Attach a step-up write grant to a live session, returning the one it
    /// replaces. `Err(grant)` hands the grant back when the session is gone.
    pub fn set_write_grant(
        &self,
        id: &SessionId,
        grant: WriteGrant,
    ) -> Result<Option<WriteGrant>, WriteGrant> {
        match self.write().get_mut(&id.0).filter(|e| e.is_live()) {
            Some(e) => Ok(e.session.write.replace(grant)),
            None => Err(grant),
        }
    }

    /// Drop a session's write grant (expired, refused upstream), returning it.
    pub fn take_write_grant(&self, id: &SessionId) -> Option<WriteGrant> {
        self.write()
            .get_mut(&id.0)
            .filter(|e| e.is_live())
            .and_then(|e| e.session.write.take())
    }

    /// End a session: from here on no request can use it. Its tokens are kept
    /// until they are revoked; [`super::end_session`] does both. Returns false
    /// if there was no live session.
    pub fn end(&self, id: &SessionId) -> bool {
        match self.write().get_mut(&id.0).filter(|e| e.is_live()) {
            Some(e) => {
                e.ended_at = Some(Instant::now());
                true
            }
            None => false,
        }
    }

    /// An ended session whose tokens are still held, and when it ended.
    pub(super) fn ended(&self, id: &SessionId) -> Option<(Session, Instant)> {
        self.read()
            .get(&id.0)
            .and_then(|e| e.ended_at.map(|at| (e.session.clone(), at)))
    }

    /// Move an ended session's end `by` into the past.
    #[cfg(test)]
    pub(super) fn backdate_end(&self, id: &SessionId, by: std::time::Duration) {
        let mut map = self.write();
        let ended_at = map.get_mut(&id.0).unwrap().ended_at.as_mut().unwrap();
        *ended_at = ended_at.checked_sub(by).unwrap();
    }

    /// Move the start of the wait for a session's cookie `by` into the past.
    #[cfg(test)]
    pub(crate) fn backdate_await_cookie(&self, id: &SessionId, by: std::time::Duration) {
        let mut map = self.write();
        let since = &mut map.get_mut(&id.0).unwrap().awaiting_cookie_since;
        *since = Some(since.unwrap().checked_sub(by).unwrap());
    }

    /// Forget an ended session. Hold its refresh lock: a rotated pair stored
    /// after the last look at the tokens would be lost otherwise.
    pub(super) fn forget_ended(&self, id: &SessionId) {
        let mut map = self.write();
        if map.get(&id.0).is_some_and(|e| !e.is_live()) {
            map.remove(&id.0);
        }
    }

    /// Record what became of the refresh token: `Unconfirmed` before it is
    /// presented upstream, `Refused` when upstream said no.
    /// [`SessionStore::update_tokens`] stores a usable one.
    pub(super) fn set_refresh_token_state(&self, id: &SessionId, state: RefreshToken) {
        if let Some(e) = self.write().get_mut(&id.0) {
            e.refresh_token = state;
        }
    }

    pub(super) fn refresh_token_state(&self, id: &SessionId) -> Option<RefreshToken> {
        self.read().get(&id.0).map(|e| e.refresh_token)
    }

    fn ids_where(&self, wanted: impl Fn(&Entry) -> bool) -> Vec<SessionId> {
        self.read()
            .iter()
            .filter(|(_, e)| wanted(e))
            .map(|(id, _)| SessionId(id.clone()))
            .collect()
    }

    /// Live sessions housekeeping has to settle: the last refresh got no
    /// usable answer, or it was refused and the access token has now expired.
    pub(super) fn refresh_unsettled(&self) -> Vec<SessionId> {
        let now = Utc::now();
        self.ids_where(|e| {
            e.is_live()
                && match e.refresh_token {
                    RefreshToken::Usable => false,
                    RefreshToken::Unconfirmed => true,
                    RefreshToken::Refused => e.session.expires_at <= now,
                }
        })
    }

    /// Ended sessions whose tokens are still held.
    pub(super) fn awaiting_revocation(&self) -> Vec<SessionId> {
        self.ids_where(|e| !e.is_live())
    }

    /// The per-session refresh mutex. Hold it across "re-read session →
    /// refresh upstream → store rotated tokens".
    pub fn refresh_lock(&self, id: &SessionId) -> Option<Arc<tokio::sync::Mutex<()>>> {
        self.read().get(&id.0).map(|e| Arc::clone(&e.refresh_lock))
    }

    /// End the live sessions created more than `max_age` ago and return how
    /// many there were. Their tokens may still be live upstream (each refresh
    /// issues a new one), so they are kept for revocation like any other
    /// ended session's.
    pub fn end_older_than(&self, max_age: chrono::Duration) -> usize {
        let cutoff = Utc::now() - max_age;
        self.end_where(|e| e.session.created_at <= cutoff)
    }

    /// End the live sessions whose cookie no request has presented for
    /// `max_wait`, as [`SessionStore::end_older_than`] does.
    pub fn end_awaiting_cookie(&self, max_wait: std::time::Duration) -> usize {
        self.end_where(|e| {
            e.awaiting_cookie_since
                .is_some_and(|since| since.elapsed() >= max_wait)
        })
    }

    /// One critical section, so that a session redeemed meanwhile is not ended.
    fn end_where(&self, wanted: impl Fn(&Entry) -> bool) -> usize {
        let mut ended = 0;
        for e in self.write().values_mut() {
            if e.is_live() && wanted(e) {
                e.ended_at = Some(Instant::now());
                ended += 1;
            }
        }
        ended
    }

    /// Live sessions.
    pub fn len(&self) -> usize {
        self.read().values().filter(|e| e.is_live()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---- cookies ----------------------------------------------------------------

fn to_header(c: &Cookie<'_>) -> HeaderValue {
    HeaderValue::from_str(&c.to_string()).expect("cookie built from validated parts")
}

fn base_cookie<'c>(config: &Config, value: String) -> Cookie<'c> {
    let mut c = Cookie::new(config.session_cookie_name(), value);
    c.set_path(config.cookie_path().to_string());
    c.set_http_only(true);
    c
}

/// `Set-Cookie` for a first-party sign-in: `HttpOnly; SameSite=Lax;
/// Path={base_path}; Secure` (unless `INSECURE_COOKIES`), 30-day max-age.
pub fn session_cookie(config: &Config, id: &SessionId) -> HeaderValue {
    let mut c = base_cookie(config, id.as_str().to_string());
    c.set_same_site(SameSite::Lax);
    c.set_secure(config.cookie_secure());
    c.set_max_age(cookie::time::Duration::seconds(SESSION_COOKIE_MAX_AGE_SECS));
    to_header(&c)
}

/// `Set-Cookie` for the embed redeem (`POST /auth/redeem`, plan §3.3):
/// `SameSite=None; Secure; Partitioned` so the third-party Notion iframe can
/// hold it. Always `Secure` — browsers drop `SameSite=None` without it.
pub fn embed_session_cookie(config: &Config, id: &SessionId) -> HeaderValue {
    let mut c = base_cookie(config, id.as_str().to_string());
    c.set_same_site(SameSite::None);
    c.set_secure(true);
    c.set_partitioned(true);
    c.set_max_age(cookie::time::Duration::seconds(SESSION_COOKIE_MAX_AGE_SECS));
    to_header(&c)
}

/// Expire the first-party cookie.
pub fn clear_session_cookie(config: &Config) -> HeaderValue {
    let mut c = base_cookie(config, String::new());
    c.set_same_site(SameSite::Lax);
    c.set_secure(config.cookie_secure());
    c.set_max_age(cookie::time::Duration::ZERO);
    to_header(&c)
}

/// Expire the partitioned embed cookie (a separate jar entry, so it needs
/// its own `Partitioned` removal).
pub fn clear_embed_session_cookie(config: &Config) -> HeaderValue {
    let mut c = base_cookie(config, String::new());
    c.set_same_site(SameSite::None);
    c.set_secure(true);
    c.set_partitioned(true);
    c.set_max_age(cookie::time::Duration::ZERO);
    to_header(&c)
}

/// Read one cookie's value from every `Cookie` header on the request.
pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().to_string())
}

/// The session id from this deployment's session cookie, if well-formed.
/// Does not check the store.
///
/// Only the configured name is read: on a deployment that can use
/// `__Host-epx_session`, a plain `epx_session` a sibling subdomain managed
/// to set is simply not a session cookie here.
pub fn read_session_cookie(config: &Config, headers: &HeaderMap) -> Option<SessionId> {
    read_cookie(headers, config.session_cookie_name()).and_then(|v| SessionId::parse(&v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ENV_INSECURE_COOKIES, ENV_PUBLIC_BASE_URL};
    use std::collections::HashMap;

    fn config(pairs: &[(&str, &str)]) -> Config {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| map.get(k).cloned()).unwrap()
    }

    #[test]
    fn ids_are_256_bit_and_unique() {
        let a = SessionId::generate();
        let b = SessionId::generate();
        assert_eq!(a.as_str().len(), 43);
        assert_ne!(a, b);
        assert_eq!(SessionId::parse(a.as_str()), Some(a.clone()));
        assert!(SessionId::parse("short").is_none());
        assert!(SessionId::parse(&"=".repeat(43)).is_none());
        assert_eq!(format!("{a:?}"), "SessionId(<redacted>)");
    }

    #[test]
    fn store_round_trip() {
        let s = SessionStore::new();
        let exp = Utc::now() + chrono::Duration::hours(1);
        let id = s.create("a1".into(), "r1".into(), exp);
        assert_eq!(s.get(&id).unwrap().access_token, "a1");
        assert!(s.update_tokens(&id, "a2".into(), "r2".into(), exp));
        let got = s.get(&id).unwrap();
        assert_eq!(
            (got.access_token.as_str(), got.refresh_token.as_str()),
            ("a2", "r2")
        );
        assert!(s.refresh_lock(&id).is_some());
        assert!(!format!("{got:?}").contains("a2"));
    }

    #[test]
    fn an_ended_session_serves_nothing_and_keeps_its_latest_tokens() {
        let s = SessionStore::new();
        let exp = Utc::now() + chrono::Duration::hours(1);
        let id = s.create("a1".into(), "r1".into(), exp);
        assert!(s.ended(&id).is_none(), "a live session is not up to revoke");
        s.forget_ended(&id);
        assert!(s.get(&id).is_some(), "a live session is never forgotten");

        assert!(s.end(&id));
        assert!(!s.end(&id), "it ends once");
        assert!(s.get(&id).is_none());
        assert!(s.is_empty());
        // A refresh that was in flight when the session ended.
        assert!(
            !s.update_tokens(&id, "a2".into(), "r2".into(), exp),
            "the refreshed token is not handed out"
        );
        assert!(s.get(&id).is_none());
        assert_eq!(s.ended(&id).unwrap().0.refresh_token, "r2");
        assert_eq!(s.awaiting_revocation(), vec![id.clone()]);

        s.forget_ended(&id);
        assert!(s.ended(&id).is_none());
        assert!(!s.update_tokens(&id, "x".into(), "y".into(), exp));
        assert!(s.refresh_lock(&id).is_none());
    }

    #[test]
    fn a_write_grant_sits_beside_the_read_pair_and_expires() {
        let s = SessionStore::new();
        let exp = Utc::now() + chrono::Duration::hours(1);
        let id = s.create("read".into(), "r".into(), exp);
        assert!(s.get(&id).unwrap().live_write_grant().is_none());

        let g = WriteGrant::new("write".into(), exp);
        let csrf = g.csrf_token().to_string();
        assert_eq!(csrf.len(), 43);
        assert!(s.set_write_grant(&id, g).unwrap().is_none());
        let got = s.get(&id).unwrap();
        assert_eq!(got.access_token, "read", "the read token is untouched");
        let live = got.live_write_grant().expect("live grant");
        assert_eq!(live.write_bearer(), "write");
        assert!(live.csrf_matches(Some(&csrf)));
        assert!(!live.csrf_matches(None));
        assert!(!live.csrf_matches(Some("")));
        assert!(!live.csrf_matches(Some(&csrf[..42])));
        assert!(!format!("{got:?}").contains("write\""));
        assert!(!format!("{got:?}").contains(&csrf));

        // A token about to die is not live.
        let dying = WriteGrant::new("w".into(), Utc::now() + chrono::Duration::seconds(2));
        s.set_write_grant(&id, dying).unwrap();
        assert!(s.get(&id).unwrap().write.is_some());
        assert!(s.get(&id).unwrap().live_write_grant().is_none());

        assert!(s.take_write_grant(&id).is_some());
        assert!(s.get(&id).unwrap().write.is_none());
        s.end(&id);
        assert!(s
            .set_write_grant(&id, WriteGrant::new("w".into(), exp))
            .is_err());
    }

    #[test]
    fn old_sessions_end_by_age_and_keep_their_tokens_for_revocation() {
        let s = SessionStore::new();
        let id = s.create("a".into(), "r".into(), Utc::now());
        assert_eq!(s.end_older_than(chrono::Duration::days(30)), 0);
        assert_eq!(s.end_older_than(chrono::Duration::seconds(-1)), 1);
        assert_eq!(s.end_older_than(chrono::Duration::seconds(-1)), 0);
        assert!(s.is_empty());
        assert_eq!(s.ended(&id).unwrap().0.refresh_token, "r");
    }

    #[test]
    fn session_cookie_attributes() {
        let c = config(&[(ENV_PUBLIC_BASE_URL, "https://explorer.example.com/explorer")]);
        let id = SessionId::generate();
        let v = session_cookie(&c, &id).to_str().unwrap().to_string();
        assert!(
            v.starts_with(&format!("epx_session={}", id.as_str())),
            "{v}"
        );
        for attr in [
            "HttpOnly",
            "SameSite=Lax",
            "Secure",
            "Path=/explorer",
            "Max-Age=2592000",
        ] {
            assert!(v.contains(attr), "{attr} missing from {v}");
        }
        assert!(!v.contains("Partitioned"));

        let insecure = config(&[
            (ENV_PUBLIC_BASE_URL, "http://localhost:8096"),
            (ENV_INSECURE_COOKIES, "true"),
        ]);
        let v = session_cookie(&insecure, &id).to_str().unwrap().to_string();
        assert!(!v.contains("Secure"), "{v}");
        assert!(v.contains("Path=/"), "{v}");
    }

    #[test]
    fn embed_cookie_is_partitioned_and_always_secure() {
        let c = config(&[
            (ENV_PUBLIC_BASE_URL, "https://explorer.example.com/explorer"),
            (ENV_INSECURE_COOKIES, "true"),
        ]);
        let v = embed_session_cookie(&c, &SessionId::generate())
            .to_str()
            .unwrap()
            .to_string();
        for attr in [
            "HttpOnly",
            "SameSite=None",
            "Secure",
            "Partitioned",
            "Path=/explorer",
        ] {
            assert!(v.contains(attr), "{attr} missing from {v}");
        }
    }

    #[test]
    fn clearing_expires_the_cookie() {
        let c = config(&[(ENV_PUBLIC_BASE_URL, "https://explorer.example.com/explorer")]);
        let v = clear_session_cookie(&c).to_str().unwrap().to_string();
        assert!(v.starts_with("epx_session=;"), "{v}");
        assert!(
            v.contains("Max-Age=0") && v.contains("Path=/explorer"),
            "{v}"
        );
        let v = clear_embed_session_cookie(&c).to_str().unwrap().to_string();
        assert!(v.contains("Max-Age=0") && v.contains("Partitioned"), "{v}");
    }

    #[test]
    fn reads_cookie_from_any_header() {
        let c = config(&[(ENV_PUBLIC_BASE_URL, "https://explorer.example.com/explorer")]);
        let id = SessionId::generate();
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("a=1; b=2"));
        h.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("x=y; epx_session={}", id.as_str())).unwrap(),
        );
        assert_eq!(read_cookie(&h, "b").as_deref(), Some("2"));
        assert_eq!(read_session_cookie(&c, &h), Some(id));

        let mut junk = HeaderMap::new();
        junk.insert(
            header::COOKIE,
            HeaderValue::from_static("epx_session=../../etc"),
        );
        assert_eq!(read_session_cookie(&c, &junk), None);
    }

    /// On a deployment that can use `__Host-`, both the cookie it sets and
    /// the cookie it reads back carry the prefix — a plain `epx_session`
    /// (the one a sibling subdomain could set) is not a session cookie
    /// there. Everywhere else the unprefixed name is used.
    #[test]
    fn host_prefixed_session_cookie_on_a_secure_root_deployment() {
        let dedicated = config(&[(ENV_PUBLIC_BASE_URL, "https://explorer.example.com")]);
        assert!(dedicated.host_prefixed_cookies());
        assert_eq!(
            dedicated.session_cookie_name(),
            SESSION_COOKIE_HOST_PREFIXED
        );

        let id = SessionId::generate();
        let v = session_cookie(&dedicated, &id)
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            v.starts_with(&format!("__Host-epx_session={}", id.as_str())),
            "{v}"
        );
        // `__Host-` is honoured only with Secure, Path=/ and no Domain.
        for attr in ["HttpOnly", "Secure", "Path=/"] {
            assert!(v.contains(attr), "{attr} missing from {v}");
        }
        assert!(!v.contains("Domain"), "{v}");
        for v in [
            clear_session_cookie(&dedicated),
            embed_session_cookie(&dedicated, &id),
            clear_embed_session_cookie(&dedicated),
        ] {
            assert!(
                v.to_str().unwrap().starts_with("__Host-epx_session="),
                "{v:?}"
            );
        }

        let mut prefixed = HeaderMap::new();
        prefixed.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("__Host-epx_session={}", id.as_str())).unwrap(),
        );
        assert_eq!(read_session_cookie(&dedicated, &prefixed), Some(id.clone()));
        let mut plain = HeaderMap::new();
        plain.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("epx_session={}", id.as_str())).unwrap(),
        );
        assert_eq!(read_session_cookie(&dedicated, &plain), None);

        // A base path, or cookies without `Secure`, rule the prefix out.
        for shared in [
            config(&[(ENV_PUBLIC_BASE_URL, "https://explorer.example.com/explorer")]),
            config(&[
                (ENV_PUBLIC_BASE_URL, "http://localhost:8096"),
                (ENV_INSECURE_COOKIES, "true"),
            ]),
        ] {
            assert!(!shared.host_prefixed_cookies());
            assert_eq!(shared.session_cookie_name(), SESSION_COOKIE);
            assert!(session_cookie(&shared, &id)
                .to_str()
                .unwrap()
                .starts_with("epx_session="));
            assert_eq!(read_session_cookie(&shared, &plain), Some(id.clone()));
        }
    }
}
