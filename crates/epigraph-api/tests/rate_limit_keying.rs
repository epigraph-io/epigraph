//! Rate-limit bucket keying through the real `create_router` (backlog
//! bd5c0f40, with 966164c8).
//!
//! The limiter must charge each request to a bucket the client cannot choose:
//!
//! - an authenticated request to its principal (the token's agent, else its
//!   client), which needs the limiter INSIDE the bearer layers;
//! - an anonymous request to its TCP peer, or, when the peer is a configured
//!   trusted proxy, to the right-most `X-Forwarded-For` hop that is not itself
//!   a trusted proxy.
//!
//! Before this fix the key was the FIRST `X-Forwarded-For` hop (written by the
//! client, so rotating it bought a fresh bucket per request), and a request
//! without forwarding headers fell into one shared nil bucket, so the first
//! client to spend it locked out every other un-proxied client.
//!
//! The anonymous tests need no database: the pool is lazy and the routes they
//! drive (`/.well-known/oauth-authorization-server`) never touch it. The
//! principal tests need `DATABASE_URL`, because both bearer layers consult the
//! revocation table before the limiter sees the request.
//!
//! Addresses are documentation ranges only (RFC 5737, RFC 3849).

#![cfg(feature = "db")]

use std::net::SocketAddr;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use epigraph_api::{create_router, AgentRateLimiter, ApiConfig, AppState, RateLimitConfig};
use epigraph_api::{SecurityAuditLog, TrustedProxies};
use tower::ServiceExt;
use uuid::Uuid;

/// Requests per key before a 429. Small, and the refill (LIMIT per minute)
/// is far slower than a test, so no request in a burst is refunded.
const LIMIT: u32 = 3;

fn limiter() -> AgentRateLimiter {
    AgentRateLimiter::new(RateLimitConfig {
        default_rpm: LIMIT,
        global_rpm: 1_000_000,
        replenish_interval_secs: 60,
        enable_global_limit: false,
    })
}

/// A router over a lazy pool that is never connected.
fn anonymous_router(limiter: AgentRateLimiter) -> Router {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://ratelimit:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    create_router(
        AppState::with_db(pool, ApiConfig::default())
            .with_dev_jwt_fallback()
            .with_rate_limiter(limiter),
    )
}

/// One anonymous discovery request, as `axum::serve` with
/// `into_make_service_with_connect_info` would deliver it from `peer`.
async fn discovery(router: &Router, peer: &str, xff: Option<&str>) -> StatusCode {
    let peer: SocketAddr = peer.parse().expect("peer address");
    let mut req = Request::builder()
        .method("GET")
        .uri("/.well-known/oauth-authorization-server");
    if let Some(xff) = xff {
        req = req.header("X-Forwarded-For", xff);
    }
    let mut req = req.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    router.clone().oneshot(req).await.unwrap().status()
}

/// A client that writes a fresh first `X-Forwarded-For` hop on every request
/// still exhausts ITS bucket: the header is not believed from an untrusted
/// peer. Before the fix every request was charged to the spoofed hop, so this
/// never saw a 429.
#[tokio::test]
async fn rotating_a_spoofed_forwarded_for_does_not_buy_fresh_buckets() {
    let router = anonymous_router(limiter());
    for i in 0..LIMIT {
        let spoof = format!("198.51.100.{}", i + 1);
        assert_eq!(
            discovery(&router, "203.0.113.7:40000", Some(&spoof)).await,
            StatusCode::OK,
            "request {i} is within the limit"
        );
    }
    assert_eq!(
        discovery(&router, "203.0.113.7:40001", Some("198.51.100.250")).await,
        StatusCode::TOO_MANY_REQUESTS,
        "request {LIMIT} from the same peer must be refused whatever X-Forwarded-For says"
    );
}

/// Two un-proxied clients get two buckets. Before the fix both fell into the
/// nil bucket, so the second client's FIRST request was refused.
#[tokio::test]
async fn unproxied_clients_do_not_share_one_bucket() {
    let router = anonymous_router(limiter());
    for _ in 0..LIMIT {
        assert_eq!(
            discovery(&router, "203.0.113.10:5000", None).await,
            StatusCode::OK
        );
    }
    assert_eq!(
        discovery(&router, "203.0.113.10:5001", None).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the first client has spent its bucket"
    );
    assert_eq!(
        discovery(&router, "203.0.113.11:5000", None).await,
        StatusCode::OK,
        "a different client must not be charged for the first one's requests"
    );
}

/// Behind a trusted proxy the key is the right-most hop that the proxy did
/// not write itself; everything to its left is client-written and ignored.
#[tokio::test]
async fn behind_a_trusted_proxy_the_rightmost_untrusted_hop_is_the_key() {
    let trusted = TrustedProxies::parse("192.0.2.1, 192.0.2.2").unwrap();
    let router = anonymous_router(limiter().with_trusted_proxies(trusted));
    for i in 0..LIMIT {
        // client-written junk, then the real client, then a second trusted hop
        let xff = format!("198.51.100.{}, 203.0.113.20, 192.0.2.2", i + 1);
        assert_eq!(
            discovery(&router, "192.0.2.1:443", Some(&xff)).await,
            StatusCode::OK,
            "request {i} is within the limit"
        );
    }
    assert_eq!(
        discovery(
            &router,
            "192.0.2.1:443",
            Some("198.51.100.99, 203.0.113.20")
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS,
        "203.0.113.20 has spent its bucket whatever it prepends"
    );
    assert_eq!(
        discovery(&router, "192.0.2.1:443", Some("203.0.113.21")).await,
        StatusCode::OK,
        "another client behind the same proxy has its own bucket"
    );
}

/// An IPv6 client holds a whole /64; keying the full address would hand it
/// 2^64 buckets.
#[tokio::test]
async fn ipv6_clients_are_keyed_by_their_slash_64() {
    let router = anonymous_router(limiter());
    for i in 0..LIMIT {
        let peer = format!("[2001:db8:1:2::{}]:5000", i + 1);
        assert_eq!(discovery(&router, &peer, None).await, StatusCode::OK);
    }
    assert_eq!(
        discovery(&router, "[2001:db8:1:2:ffff::9]:5000", None).await,
        StatusCode::TOO_MANY_REQUESTS,
        "a new address in the same /64 is the same client"
    );
    assert_eq!(
        discovery(&router, "[2001:db8:1:3::1]:5000", None).await,
        StatusCode::OK,
        "a different /64 is a different client"
    );
}

/// A flood of refused requests is not a flood of audit writes. Every 429 used
/// to log a `rate_limit_exceeded` event in memory AND spawn a database insert,
/// so one client could turn its own refusals into unbounded write load and
/// evict every other event from the bounded in-memory log. One event per
/// client per refusal window is recorded; the rest are counted by the 429s.
#[tokio::test]
async fn a_refused_flood_records_one_event_per_client_per_window() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://ratelimit:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let state = AppState::with_db(pool, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_rate_limiter(limiter());
    let router = create_router(state.clone());
    let mut refused = 0;
    for _ in 0..(LIMIT + 20) {
        if discovery(&router, "203.0.113.40:7000", None).await == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
        }
    }
    // A second client's first refusal is its own event.
    for _ in 0..(LIMIT + 2) {
        discovery(&router, "203.0.113.41:7000", None).await;
    }
    assert_eq!(refused, 20, "control: the flood was refused");
    let events = state
        .audit_log
        .query(epigraph_api::SecurityEventFilter::new().with_event_type("rate_limit_exceeded"));
    assert_eq!(
        events.len(),
        2,
        "one recorded refusal per client per window, not one per 429"
    );
}

// ---------------------------------------------------------------------------
// Principal keying (needs DATABASE_URL: bearer auth reads the revocation table)
// ---------------------------------------------------------------------------

fn db_router(limiter: AgentRateLimiter) -> (Router, AppState) {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_lazy(&url)
        .expect("lazy pool");
    let state = AppState::with_db(pool, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_rate_limiter(limiter);
    (create_router(state.clone()), state)
}

fn token_for(state: &AppState, agent: Uuid) -> String {
    state
        .jwt_config
        .issue_access_token(
            Uuid::new_v4(),
            vec!["claims:read".into()],
            "agent",
            None,
            Some(agent),
            chrono::Duration::minutes(10),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("token")
        .0
}

async fn authed(router: &Router, method: &str, uri: &str, token: &str) -> StatusCode {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    // Every request comes from the SAME peer: only the principal tells them apart.
    req.extensions_mut().insert(ConnectInfo(
        "203.0.113.30:6000".parse::<SocketAddr>().unwrap(),
    ));
    router.clone().oneshot(req).await.unwrap().status()
}

/// Two principals behind one address (one NAT, one proxy, one agent host)
/// have separate buckets, on the anonymous allowlist router and on the
/// protected router alike. With the limiter outside the bearer layers it could
/// only key on the address, so the second principal's first request was
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn authenticated_requests_are_charged_to_their_principal() {
    for (method, uri) in [
        ("GET", "/api/v1/openapi.json"),
        // Protected: the empty body fails the handler's extractor, which is
        // fine; only whether the LIMITER refused (429) is asserted.
        ("POST", "/api/v1/claims"),
    ] {
        let (router, state) = db_router(limiter());
        let a = token_for(&state, Uuid::new_v4());
        let b = token_for(&state, Uuid::new_v4());
        for i in 0..LIMIT {
            let status = authed(&router, method, uri, &a).await;
            assert_ne!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "{method} {uri}: request {i} of principal A is within the limit"
            );
            assert!(
                status != StatusCode::UNAUTHORIZED && status != StatusCode::SERVICE_UNAVAILABLE,
                "{method} {uri}: the token must authenticate (got {status}; 503 means the \
                 revocation lookup could not reach DATABASE_URL)"
            );
        }
        assert_eq!(
            authed(&router, method, uri, &a).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{method} {uri}: principal A has spent its bucket"
        );
        assert_ne!(
            authed(&router, method, uri, &b).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{method} {uri}: principal B from the same address has its own bucket"
        );
    }
}

// ---------------------------------------------------------------------------
// The per-address limiter (backlog 20210eaa)
// ---------------------------------------------------------------------------

/// One request through `router` from `peer`, optionally with a bearer token;
/// the status and the `X-RateLimit-Limit` header.
async fn from_peer(
    router: &Router,
    method: &str,
    uri: &str,
    peer: &str,
    bearer: Option<&str>,
) -> (StatusCode, Option<String>) {
    let peer: SocketAddr = peer.parse().expect("peer address");
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        req = req.header("Authorization", format!("Bearer {token}"));
    }
    let mut req = req.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    let response = router.clone().oneshot(req).await.unwrap();
    let limit = response
        .headers()
        .get("X-RateLimit-Limit")
        .map(|v| v.to_str().unwrap().to_string());
    (response.status(), limit)
}

/// The per-address limiter counts what the principal limiter cannot see: a
/// request the bearer layer refuses 401 and a request no route matches
/// (404). Each address gets `LIMIT` of them, then 429, before the bearer
/// layer runs (a junk token is answered 429, not 401). The liveness probe is
/// exempt by exact path, so `/healthXYZ` is counted. And the principal
/// limiter's `X-RateLimit-Limit` survives the outer layer.
///
/// Fails on the parent commit (no per-address limiter: every 401 and 404 is
/// answered as such), and with the layer moved inside the protected router's
/// bearer layer (the 401s never become 429).
#[tokio::test]
async fn the_address_limiter_counts_401s_and_unknown_paths_before_authentication() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://ratelimit:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let router = create_router(
        AppState::with_db(pool, ApiConfig::default())
            .with_dev_jwt_fallback()
            .with_address_rate_limiter(limiter()),
    );

    // A junk bearer on a protected route: refused 401 by the bearer layer.
    let a = "203.0.113.60:1000";
    for i in 0..LIMIT {
        assert_eq!(
            from_peer(&router, "POST", "/api/v1/claims", a, Some("junk"))
                .await
                .0,
            StatusCode::UNAUTHORIZED,
            "CALIBRATION: junk bearer {i} is refused by the bearer layer"
        );
    }
    assert_eq!(
        from_peer(&router, "POST", "/api/v1/claims", a, Some("junk"))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS,
        "the address has spent its bucket on 401s: refused before the bearer layer"
    );
    assert_eq!(
        from_peer(&router, "GET", "/health", a, None).await.0,
        StatusCode::OK,
        "the liveness probe is exempt"
    );

    // Unknown paths, including one that merely starts with `/health`.
    let b = "203.0.113.61:1000";
    for (i, path) in ["/no/such/route", "/healthXYZ", "/api/v1/nothing-here"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            from_peer(&router, "GET", path, b, None).await.0,
            StatusCode::NOT_FOUND,
            "CALIBRATION: unknown path {i} ({path}) is a 404"
        );
    }
    assert_eq!(
        from_peer(&router, "GET", "/no/such/route", b, None).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "the address has spent its bucket on 404s"
    );

    // A third address is untouched by the first two.
    assert_eq!(
        from_peer(&router, "GET", "/no/such/route", "203.0.113.62:1000", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

/// With both limiters on, the outer per-address limiter leaves the principal
/// limiter's `X-RateLimit-Limit` alone, and refuses first when its own
/// bucket is the smaller.
#[tokio::test]
async fn the_address_limiter_keeps_the_principal_limiters_headers() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://ratelimit:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let principal = AgentRateLimiter::new(RateLimitConfig {
        default_rpm: 50,
        global_rpm: 1_000_000,
        replenish_interval_secs: 60,
        enable_global_limit: false,
    });
    let router = create_router(
        AppState::with_db(pool, ApiConfig::default())
            .with_dev_jwt_fallback()
            .with_rate_limiter(principal)
            .with_address_rate_limiter(limiter()),
    );
    let peer = "203.0.113.70:1000";
    for _ in 0..LIMIT {
        assert_eq!(
            from_peer(
                &router,
                "GET",
                "/.well-known/oauth-authorization-server",
                peer,
                None
            )
            .await,
            (StatusCode::OK, Some("50".to_string())),
            "the header is the principal limiter's (50), not the address limiter's"
        );
    }
    assert_eq!(
        from_peer(
            &router,
            "GET",
            "/.well-known/oauth-authorization-server",
            peer,
            None
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS,
        "the address bucket ({LIMIT}) is spent before the principal one (50)"
    );
}

/// A router with only the per-address limiter, over a lazy pool that is never
/// connected; the state is returned so a test can read its audit log.
fn address_only_router(limiter: AgentRateLimiter) -> (Router, AppState) {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://ratelimit:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let state = AppState::with_db(pool, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_address_rate_limiter(limiter);
    (create_router(state.clone()), state)
}

/// Only the real liveness route, `/health`, is exempt from the per-address
/// limiter. `/health/<anything>`, `/readiness` and `/liveness` are not routes
/// (each is a 404), so exempting them let one address send unknown-path
/// requests without limit.
///
/// Fails when the exemption covers `/health/...`, `/readiness` or
/// `/liveness` (the fourth request is answered 404, not 429).
#[tokio::test]
async fn the_address_limiter_exempts_only_the_real_probe_route() {
    let (router, _) = address_only_router(limiter());
    let peer = "203.0.113.80:1000";
    for path in ["/health/x1", "/readiness", "/liveness"] {
        assert_eq!(
            from_peer(&router, "GET", path, peer, None).await.0,
            StatusCode::NOT_FOUND,
            "CALIBRATION: {path} is not a route"
        );
    }
    assert_eq!(
        from_peer(&router, "GET", "/health/x2", peer, None).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "the address has spent its bucket on probe-looking 404s"
    );
    assert_eq!(
        from_peer(&router, "GET", "/health", peer, None).await.0,
        StatusCode::OK,
        "the real liveness route is still exempt"
    );
}

/// Behind a trusted proxy the per-address limiter keys on the right-most
/// untrusted `X-Forwarded-For` hop, not on the proxy: two clients behind one
/// trusted reverse proxy have two buckets, and a client cannot buy a fresh
/// one by prepending hops.
///
/// Fails when the middleware ignores the limiter's trusted proxies (every
/// client is then keyed to the proxy and shares its bucket, so client B's
/// first request is refused).
#[tokio::test]
async fn the_address_limiter_keys_on_the_client_behind_a_trusted_proxy() {
    let trusted = TrustedProxies::parse("192.0.2.1").unwrap();
    let (router, _) = address_only_router(limiter().with_trusted_proxies(trusted));
    let proxy = "192.0.2.1:443";
    let via = |xff: &'static str| {
        let router = router.clone();
        async move {
            let peer: SocketAddr = proxy.parse().unwrap();
            let mut req = Request::builder()
                .method("GET")
                .uri("/no/such/route")
                .header("X-Forwarded-For", xff)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            router.oneshot(req).await.unwrap().status()
        }
    };
    for _ in 0..LIMIT {
        assert_eq!(via("203.0.113.90").await, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        via("203.0.113.90").await,
        StatusCode::TOO_MANY_REQUESTS,
        "client A has spent its bucket"
    );
    assert_eq!(
        via("198.51.100.1, 203.0.113.90").await,
        StatusCode::TOO_MANY_REQUESTS,
        "client A cannot buy a fresh bucket by prepending a hop"
    );
    assert_eq!(
        via("203.0.113.91").await,
        StatusCode::NOT_FOUND,
        "client B behind the same proxy has its own bucket"
    );
}

/// A refused `/elevate/...` request carries a live single-use credential in
/// its path. The recorded refusal must name the route, not the credential
/// (`serving::loggable_path`), as the request log already does.
///
/// Fails when `refuse_if_limited` records the raw path.
#[tokio::test]
async fn a_refused_ceremony_path_is_recorded_without_its_credential() {
    let (router, state) = address_only_router(limiter());
    let peer = "203.0.113.95:1000";
    // Spend the bucket on unknown paths, so no ceremony handler ever runs
    // against the unconnected pool.
    for _ in 0..LIMIT {
        assert_eq!(
            from_peer(&router, "GET", "/no/such/route", peer, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }
    // The first refusal is the one recorded.
    assert_eq!(
        from_peer(&router, "GET", "/elevate/SECRETTICKET123", peer, None)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let events = state
        .audit_log
        .query(epigraph_api::SecurityEventFilter::new().with_event_type("rate_limit_exceeded"));
    assert_eq!(events.len(), 1, "CALIBRATION: the refusal was recorded");
    match &events[0] {
        epigraph_api::SecurityEvent::RateLimitExceeded { endpoint, .. } => {
            assert_eq!(endpoint, "/elevate/:ticket");
        }
        other => panic!("unexpected event {other:?}"),
    }
    assert!(
        !format!("{:?}", events[0]).contains("SECRETTICKET123"),
        "the credential must not be recorded"
    );
}
