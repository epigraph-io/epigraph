//! Rate limiting for agent requests
//!
//! This module provides:
//! - Per-agent rate limiting based on configured quotas
//! - Global rate limiting to prevent system overload
//! - Token bucket algorithm with configurable replenishment
//!
//! # Design Principles
//!
//! 1. **Fairness**: Each agent gets their own quota
//! 2. **Protection**: Global limits prevent DoS attacks
//! 3. **Transparency**: Clients receive retry-after headers
//! 4. **Configurability**: Limits can be adjusted per-agent

use chrono::{DateTime, Utc};
use epigraph_core::domain::AgentId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use thiserror::Error;

/// The reverse proxies whose `X-Forwarded-For` this process believes.
///
/// A rate-limit key taken from `X-Forwarded-For` is only as honest as the hop
/// that wrote it. Every hop to the LEFT of the last one a trusted proxy
/// appended was written by the client, so it can be anything. The middleware
/// therefore reads the header only when the TCP peer is in this set, and then
/// takes the right-most hop that is not itself a trusted proxy
/// (`middleware::rate_limit`). With an empty set the header is ignored and the
/// TCP peer is the key.
///
/// Entries are single addresses or CIDR prefixes. IPv4-mapped IPv6 addresses
/// (`::ffff:a.b.c.d`) are matched as IPv4.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<(IpAddr, u8)>,
}

impl TrustedProxies {
    /// Trust no proxy: the TCP peer is always the client.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Trust the loopback interface only (`127.0.0.0/8`, `::1`): a reverse
    /// proxy on the same host. No remote client can be a loopback peer.
    #[must_use]
    pub fn loopback() -> Self {
        Self {
            nets: vec![
                (IpAddr::from([127, 0, 0, 0]), 8),
                (IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]), 128),
            ],
        }
    }

    /// Parse a comma-separated list of addresses and CIDR prefixes, or the
    /// literal `none`. Whitespace around entries is ignored; an empty entry,
    /// an unparseable address and an out-of-range prefix are errors, so a
    /// typo refuses rather than silently trusting less (or more) than meant.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.eq_ignore_ascii_case("none") {
            return Ok(Self::none());
        }
        let mut nets = Vec::new();
        for entry in raw.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                return Err(format!("empty entry in trusted-proxy list {raw:?}"));
            }
            let (addr, prefix) = match entry.split_once('/') {
                Some((a, p)) => (a, Some(p)),
                None => (entry, None),
            };
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| format!("{entry:?} is not an IP address or CIDR prefix"))?;
            let ip = ip.to_canonical();
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match prefix {
                None => max,
                Some(p) => p
                    .parse::<u8>()
                    .ok()
                    .filter(|l| *l <= max)
                    .ok_or_else(|| format!("{entry:?} has an invalid prefix length"))?,
            };
            nets.push((ip, len));
        }
        Ok(Self { nets })
    }

    /// Whether `ip` is one of the trusted proxies.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.nets
            .iter()
            .any(|(net, len)| prefix_matches(*net, *len, ip))
    }

    /// Whether the set is empty (`X-Forwarded-For` is never read).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

impl std::fmt::Display for TrustedProxies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.nets.is_empty() {
            return f.write_str("none");
        }
        let list: Vec<String> = self
            .nets
            .iter()
            .map(|(ip, len)| format!("{ip}/{len}"))
            .collect();
        f.write_str(&list.join(","))
    }
}

fn prefix_matches(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// Error returned when rate limit is exceeded
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum RateLimitError {
    #[error("Rate limit exceeded for agent {agent_id}. Retry after {retry_after_secs} seconds")]
    AgentLimitExceeded {
        agent_id: AgentId,
        retry_after_secs: u64,
        /// Current request rate (approximate)
        current_rate: u32,
        /// Configured limit for this agent
        limit: u32,
    },

    #[error("Global rate limit exceeded. Retry after {retry_after_secs} seconds")]
    GlobalLimitExceeded { retry_after_secs: u64 },
}

impl RateLimitError {
    /// Get the number of seconds to wait before retrying
    #[must_use]
    pub fn retry_after(&self) -> u64 {
        match self {
            Self::AgentLimitExceeded {
                retry_after_secs, ..
            } => *retry_after_secs,
            Self::GlobalLimitExceeded { retry_after_secs } => *retry_after_secs,
        }
    }
}

/// Configuration for rate limiting
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Default requests per minute for agents without custom limits
    pub default_rpm: u32,
    /// Global requests per minute across all agents
    pub global_rpm: u32,
    /// How often tokens are replenished (in seconds)
    pub replenish_interval_secs: u64,
    /// Whether to enable global rate limiting
    pub enable_global_limit: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            default_rpm: 60,  // 1 request per second
            global_rpm: 1000, // 1000 requests per minute total
            replenish_interval_secs: 1,
            enable_global_limit: true,
        }
    }
}

/// Token bucket for rate limiting
#[derive(Debug, Clone)]
struct TokenBucket {
    /// Current number of available tokens
    tokens: f64,
    /// Maximum tokens (bucket capacity)
    max_tokens: f64,
    /// Tokens added per replenish interval
    refill_rate: f64,
    /// Last time tokens were refilled
    last_refill: DateTime<Utc>,
    /// Last time a refusal from this bucket was recorded
    /// ([`AgentRateLimiter::should_record_rejection`])
    last_recorded: Option<DateTime<Utc>>,
}

impl TokenBucket {
    /// Create a new token bucket
    fn new(max_tokens: u32, refill_rate_per_second: f64) -> Self {
        Self {
            tokens: max_tokens as f64,
            max_tokens: max_tokens as f64,
            refill_rate: refill_rate_per_second,
            last_refill: Utc::now(),
            last_recorded: None,
        }
    }

    /// Try to consume a token, refilling first if needed
    ///
    /// Returns `Ok(())` if a token was consumed, or `Err(seconds_until_available)`
    fn try_consume(&mut self) -> Result<(), u64> {
        self.refill();

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            // Calculate how long until we have a token
            let tokens_needed = 1.0 - self.tokens;
            let seconds_until_token = (tokens_needed / self.refill_rate).ceil() as u64;
            Err(seconds_until_token.max(1))
        }
    }

    /// Refill tokens based on elapsed time
    fn refill(&mut self) {
        let now = Utc::now();
        let elapsed = now.signed_duration_since(self.last_refill);
        let elapsed_secs = elapsed.num_milliseconds() as f64 / 1000.0;

        if elapsed_secs > 0.0 {
            self.tokens = (self.tokens + elapsed_secs * self.refill_rate).min(self.max_tokens);
            self.last_refill = now;
        }
    }

    /// Whether a refusal from this bucket is due to be recorded, marking it
    /// recorded if so.
    fn take_record_slot(&mut self, now: DateTime<Utc>) -> bool {
        match self.last_recorded {
            Some(t)
                if now.signed_duration_since(t).num_seconds() < REJECTION_RECORD_INTERVAL_SECS =>
            {
                false
            }
            _ => {
                self.last_recorded = Some(now);
                true
            }
        }
    }

    /// Get current available tokens (for testing/monitoring)
    #[allow(dead_code)]
    fn available_tokens(&mut self) -> f64 {
        self.refill();
        self.tokens
    }
}

/// `on` or `off`: whether the server installs a rate limiter. Unset, the
/// limiter is installed only when a limit variable is set (OFF by default).
pub const RATE_LIMIT_ENV: &str = "EPIGRAPH_RATE_LIMIT";
/// Requests per minute per bucket (principal or client address). Setting it
/// turns rate limiting on.
pub const RATE_LIMIT_RPM_ENV: &str = "EPIGRAPH_RATE_LIMIT_RPM";
/// Requests per minute across all buckets; unset or `off` disables the
/// global limit. A number turns rate limiting on.
pub const RATE_LIMIT_GLOBAL_RPM_ENV: &str = "EPIGRAPH_RATE_LIMIT_GLOBAL_RPM";
/// The reverse proxies whose `X-Forwarded-For` is believed ([`TrustedProxies`]).
/// Read only to key an installed limiter; it never turns one on.
pub const TRUSTED_PROXIES_ENV: &str = "EPIGRAPH_TRUSTED_PROXIES";
/// Requests per minute per client address, counted OUTSIDE authentication
/// and routing (backlog 20210eaa): every request from one address, a 401, an
/// unknown-path 404 and an authenticated request alike, is charged to the
/// address before the bearer layer reads anything. Unset: no per-address
/// limiter. It is independent of [`RATE_LIMIT_RPM_ENV`] (setting one does not
/// turn the other on), and [`RATE_LIMIT_ENV`]`=off` turns it off too.
pub const RATE_LIMIT_ADDRESS_RPM_ENV: &str = "EPIGRAPH_RATE_LIMIT_ADDRESS_RPM";
/// [`RATE_LIMIT_RPM_ENV`]'s value when rate limiting is on but no per-bucket
/// limit was given (`EPIGRAPH_RATE_LIMIT=on`, or only a global limit): 10
/// requests a second sustained, with a burst of a full minute's worth.
pub const DEFAULT_RATE_LIMIT_RPM: u32 = 600;

/// A blank value is treated as unset.
fn blank_is_unset(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

/// The server's rate-limit configuration, read once at boot from the
/// `EPIGRAPH_RATE_LIMIT*` and `EPIGRAPH_TRUSTED_PROXIES` variables.
///
/// [`Self::parse`] takes the raw values so it is testable without touching
/// process environment; [`Self::from_env`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitSettings {
    /// Whether a limiter is installed at all. False unless the operator
    /// configured one: none of [`RATE_LIMIT_ENV`], [`RATE_LIMIT_RPM_ENV`] and
    /// [`RATE_LIMIT_GLOBAL_RPM_ENV`] set means OFF.
    pub enabled: bool,
    /// True when [`RATE_LIMIT_ENV`] was explicitly `off` (as opposed to off
    /// because nothing was configured), so the boot log can say which.
    pub switched_off: bool,
    /// True when [`RATE_LIMIT_ENV`] held a value that is neither `on` nor
    /// `off` (the limiter is ON; the caller should warn).
    pub unrecognised_switch: bool,
    /// Requests per minute per bucket.
    pub per_key_rpm: u32,
    /// Requests per minute across all buckets, if limited.
    pub global_rpm: Option<u32>,
    /// Whose `X-Forwarded-For` is believed. Unset means loopback only (a
    /// reverse proxy on this host); `none` trusts no proxy.
    pub trusted_proxies: TrustedProxies,
    /// Requests per minute per client address for the per-address limiter
    /// ([`RATE_LIMIT_ADDRESS_RPM_ENV`]), if configured. [`Self::parse`]
    /// leaves it `None`; [`Self::with_address_rpm`] sets it.
    pub per_address_rpm: Option<u32>,
}

impl RateLimitSettings {
    /// Parse the raw variable values (`None` = unset; blank = unset).
    ///
    /// Rate limiting is OFF unless configured (the operator's ruling on #841,
    /// matching the opt-in installer #829 shipped): with the switch unset it
    /// is on only when [`RATE_LIMIT_RPM_ENV`] or a numeric
    /// [`RATE_LIMIT_GLOBAL_RPM_ENV`] is set. `on` turns it on at the default
    /// limit; `off` keeps it off whatever else is set; any other switch value
    /// turns it on and is warned about. [`TRUSTED_PROXIES_ENV`] only keys a
    /// limiter that is on.
    ///
    /// A number or proxy list that does not parse is an error rather than a
    /// default: a typo in a limit or a proxy list should refuse to boot, not
    /// silently serve a different limit or collapse every client behind the
    /// proxy into one bucket.
    pub fn parse(
        switch: Option<&str>,
        per_key_rpm: Option<&str>,
        global_rpm: Option<&str>,
        trusted_proxies: Option<&str>,
    ) -> Result<Self, String> {
        let rpm = |name: &str, raw: &str| {
            raw.parse::<u32>()
                .ok()
                .filter(|n| *n >= 1)
                .ok_or_else(|| format!("{name}={raw:?} is not a positive whole number"))
        };
        let given_per_key_rpm = match blank_is_unset(per_key_rpm) {
            None => None,
            Some(v) => Some(rpm(RATE_LIMIT_RPM_ENV, v)?),
        };
        let global_rpm = match blank_is_unset(global_rpm) {
            None => None,
            Some(v) if v.eq_ignore_ascii_case("off") => None,
            Some(v) => Some(rpm(RATE_LIMIT_GLOBAL_RPM_ENV, v)?),
        };
        let per_key_rpm = given_per_key_rpm.unwrap_or(DEFAULT_RATE_LIMIT_RPM);
        let limit_given = given_per_key_rpm.is_some() || global_rpm.is_some();

        let (enabled, switched_off, unrecognised_switch) = match blank_is_unset(switch) {
            None => (limit_given, false, false),
            Some(v) if v.eq_ignore_ascii_case("on") => (true, false, false),
            Some(v) if v.eq_ignore_ascii_case("off") => (false, true, false),
            Some(_) => (true, false, true),
        };
        let trusted_proxies = match blank_is_unset(trusted_proxies) {
            None => TrustedProxies::loopback(),
            Some(v) => {
                TrustedProxies::parse(v).map_err(|e| format!("{TRUSTED_PROXIES_ENV}: {e}"))?
            }
        };

        Ok(Self {
            enabled,
            switched_off,
            unrecognised_switch,
            per_key_rpm,
            global_rpm,
            trusted_proxies,
            per_address_rpm: None,
        })
    }

    /// Add the per-address limit, [`RATE_LIMIT_ADDRESS_RPM_ENV`]'s raw value
    /// (`None` or blank = unset). A value that is not a positive whole number
    /// is an error, for the same reason as [`Self::parse`]'s.
    pub fn with_address_rpm(mut self, raw: Option<&str>) -> Result<Self, String> {
        self.per_address_rpm = match blank_is_unset(raw) {
            None => None,
            Some(v) => Some(v.parse::<u32>().ok().filter(|n| *n >= 1).ok_or_else(|| {
                format!("{RATE_LIMIT_ADDRESS_RPM_ENV}={v:?} is not a positive whole number")
            })?),
        };
        Ok(self)
    }

    /// Read and parse the variables from the process environment.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read and parse the variables through `get` (a variable's value, `None`
    /// when unset): [`Self::from_env`] without the process environment.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        Self::parse(
            get(RATE_LIMIT_ENV).as_deref(),
            get(RATE_LIMIT_RPM_ENV).as_deref(),
            get(RATE_LIMIT_GLOBAL_RPM_ENV).as_deref(),
            get(TRUSTED_PROXIES_ENV).as_deref(),
        )?
        .with_address_rpm(get(RATE_LIMIT_ADDRESS_RPM_ENV).as_deref())
    }

    /// The per-address limiter (backlog 20210eaa), or `None` when
    /// [`Self::per_address_rpm`] is unset or [`RATE_LIMIT_ENV`] is `off`.
    ///
    /// One bucket per client address ([`TrustedProxies`] decides which
    /// `X-Forwarded-For` hop that is, as for the principal limiter), no
    /// global bucket. It is a backstop under the principal limiter, not a
    /// replacement: every principal behind one address shares this bucket,
    /// so size it for the busiest address, not for one client.
    #[must_use]
    pub fn build_address(&self) -> Option<AgentRateLimiter> {
        let rpm = self.per_address_rpm.filter(|_| !self.switched_off)?;
        Some(
            AgentRateLimiter::new(RateLimitConfig {
                default_rpm: rpm,
                global_rpm: u32::MAX,
                replenish_interval_secs: 1,
                enable_global_limit: false,
            })
            .with_trusted_proxies(self.trusted_proxies.clone()),
        )
    }

    /// The limiter these settings describe, or `None` when disabled.
    #[must_use]
    pub fn build(&self) -> Option<AgentRateLimiter> {
        if !self.enabled {
            return None;
        }
        Some(
            AgentRateLimiter::new(RateLimitConfig {
                default_rpm: self.per_key_rpm,
                global_rpm: self.global_rpm.unwrap_or(u32::MAX),
                replenish_interval_secs: 1,
                enable_global_limit: self.global_rpm.is_some(),
            })
            .with_trusted_proxies(self.trusted_proxies.clone()),
        )
    }

    /// The settings of the limiter the anonymous guest reads
    /// (`routes/guest.rs`) get when the operator configured none: the
    /// operator's ruling of 2026-11-16, which `bin/server.rs` applies only
    /// while `EPIGRAPH_GUEST_READS` is on. Guest reads are opt-in, so no
    /// deployment that has not switched them on changes.
    ///
    /// `Some` only when no limiter is configured AND [`RATE_LIMIT_ENV`] was
    /// not explicitly `off`: a configured limiter already covers the guest
    /// routes, and an explicit `off` is the operator's choice, which is
    /// respected (and warned about at boot). The default is
    /// [`DEFAULT_RATE_LIMIT_RPM`] per client address with no global limit,
    /// keyed through the same [`TrustedProxies`] a configured limiter would
    /// use. Build it with [`Self::build`], the one installer.
    #[must_use]
    pub fn guest_default(&self) -> Option<Self> {
        (!self.enabled && !self.switched_off).then(|| Self {
            enabled: true,
            switched_off: false,
            unrecognised_switch: false,
            per_key_rpm: DEFAULT_RATE_LIMIT_RPM,
            global_rpm: None,
            trusted_proxies: self.trusted_proxies.clone(),
            per_address_rpm: None,
        })
    }
}

/// Seconds between two recorded refusals of one bucket
/// ([`AgentRateLimiter::should_record_rejection`]).
pub const REJECTION_RECORD_INTERVAL_SECS: i64 = 60;

/// How many per-key buckets a limiter tracks before it prunes ([`BucketMap`]).
pub const DEFAULT_MAX_TRACKED_KEYS: usize = 100_000;

/// The least time between two prune passes over a full map: a pass is
/// O(tracked keys), and a flood of new keys at the cap would otherwise pay it
/// on every request.
const PRUNE_INTERVAL_MS: i64 = 1_000;

/// The per-key buckets, bounded.
///
/// A key is any client the middleware can tell apart, so an anonymous client
/// that rotates its address mints keys at will. At `max` keys the map first
/// drops every bucket that has refilled to capacity (lossless: a full bucket
/// behaves exactly like a fresh one). If that frees nothing, a NEW key is
/// charged to one shared overflow bucket until a later prune frees a slot;
/// tracked keys, including throttled ones, keep their own buckets and debts.
#[derive(Debug, Default)]
struct BucketMap {
    map: HashMap<AgentId, TokenBucket>,
    overflow: Option<TokenBucket>,
    last_prune: Option<DateTime<Utc>>,
}

impl BucketMap {
    /// Drop refilled buckets, at most once per [`PRUNE_INTERVAL_MS`].
    fn prune(&mut self) {
        let now = Utc::now();
        if let Some(last) = self.last_prune {
            if now.signed_duration_since(last).num_milliseconds() < PRUNE_INTERVAL_MS {
                return;
            }
        }
        self.last_prune = Some(now);
        self.map.retain(|_, bucket| {
            bucket.refill();
            bucket.tokens < bucket.max_tokens
        });
    }
}

/// The limit and balance of one rate-limit bucket ([`AgentRateLimiter::quota`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// Requests a minute the bucket allows (its capacity).
    pub limit: u32,
    /// Requests the bucket allows now.
    pub remaining: u32,
}

/// Per-agent rate limiter with global limits
///
/// # Thread Safety
///
/// This struct uses internal locking and is safe to share across threads.
/// Clone creates a shallow copy that shares the same internal state.
#[derive(Clone)]
pub struct AgentRateLimiter {
    /// Configuration
    config: RateLimitConfig,
    /// Per-agent token buckets, bounded by `max_tracked_keys`
    agent_buckets: Arc<RwLock<BucketMap>>,
    /// The most per-key buckets tracked at once ([`BucketMap`])
    max_tracked_keys: usize,
    /// Global token bucket
    global_bucket: Arc<RwLock<TokenBucket>>,
    /// Custom limits per agent (requests per minute)
    agent_limits: Arc<RwLock<HashMap<AgentId, u32>>>,
    /// Proxies whose `X-Forwarded-For` the HTTP middleware believes when it
    /// keys an anonymous request. Empty by default: the TCP peer is the key.
    trusted_proxies: TrustedProxies,
}

impl AgentRateLimiter {
    /// Create a new rate limiter with the given configuration
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        let global_bucket = TokenBucket::new(
            config.global_rpm,
            config.global_rpm as f64 / 60.0, // Convert RPM to per-second rate
        );

        Self {
            config,
            agent_buckets: Arc::new(RwLock::new(BucketMap::default())),
            max_tracked_keys: DEFAULT_MAX_TRACKED_KEYS,
            global_bucket: Arc::new(RwLock::new(global_bucket)),
            agent_limits: Arc::new(RwLock::new(HashMap::new())),
            trusted_proxies: TrustedProxies::none(),
        }
    }

    /// Cap the number of per-key buckets tracked at once (builder pattern;
    /// at least 1). See [`BucketMap`] for what happens at the cap.
    #[must_use]
    pub fn with_max_tracked_keys(mut self, max: usize) -> Self {
        self.max_tracked_keys = max.max(1);
        self
    }

    /// How many per-key buckets are tracked now (never above the cap).
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.agent_buckets
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .map
            .len()
    }

    /// Set the proxies whose `X-Forwarded-For` is believed (builder pattern).
    #[must_use]
    pub fn with_trusted_proxies(mut self, trusted_proxies: TrustedProxies) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    /// The proxies whose `X-Forwarded-For` is believed.
    #[must_use]
    pub fn trusted_proxies(&self) -> &TrustedProxies {
        &self.trusted_proxies
    }

    /// Create a rate limiter with default configuration
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(RateLimitConfig::default())
    }

    /// Get the rate limiter configuration
    #[must_use]
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Check if a request from the given agent should be allowed
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the request is allowed
    /// * `Err(RateLimitError)` if the rate limit is exceeded
    pub fn check(&self, agent_id: &AgentId) -> Result<(), RateLimitError> {
        // Per-key limit FIRST. A request it refuses must not spend a global
        // token, or one throttled client that keeps retrying drains the global
        // bucket and every other client is refused with it. (A request the
        // global limit then refuses has spent its key's token; that only
        // under-serves a client while the whole service is over its limit.)
        self.check_agent(agent_id)?;

        if self.config.enable_global_limit {
            self.check_global()?;
        }
        Ok(())
    }

    /// Check global rate limit
    fn check_global(&self) -> Result<(), RateLimitError> {
        let mut bucket = self
            .global_bucket
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        bucket
            .try_consume()
            .map_err(|retry_after| RateLimitError::GlobalLimitExceeded {
                retry_after_secs: retry_after,
            })
    }

    /// Check per-agent rate limit
    fn check_agent(&self, agent_id: &AgentId) -> Result<(), RateLimitError> {
        // Read the limit BEFORE taking the bucket lock: `set_agent_limit`
        // takes the limits lock and then the bucket lock, so holding the
        // bucket lock while reading limits could deadlock against it.
        let limit = self.get_agent_limit(agent_id);
        let mut guard = self
            .agent_buckets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let buckets = &mut *guard;

        if !buckets.map.contains_key(agent_id) && buckets.map.len() >= self.max_tracked_keys {
            buckets.prune();
        }
        let bucket =
            if buckets.map.contains_key(agent_id) || buckets.map.len() < self.max_tracked_keys {
                buckets
                    .map
                    .entry(*agent_id)
                    .or_insert_with(|| TokenBucket::new(limit, limit as f64 / 60.0))
            } else {
                let rpm = self.config.default_rpm;
                buckets
                    .overflow
                    .get_or_insert_with(|| TokenBucket::new(rpm, rpm as f64 / 60.0))
            };
        let bucket_limit = bucket.max_tokens as u32;

        bucket.try_consume().map_err(|retry_after| {
            // Calculate approximate current rate (tokens used)
            let used_tokens = (bucket.max_tokens - bucket.tokens).max(0.0) as u32;
            RateLimitError::AgentLimitExceeded {
                agent_id: *agent_id,
                retry_after_secs: retry_after,
                current_rate: used_tokens.min(bucket_limit) + 1, // +1 for the current request
                limit: bucket_limit,
            }
        })
    }

    /// Whether the caller should RECORD this refusal (audit event, database
    /// row, info log): true for the first refusal of a bucket in each
    /// [`REJECTION_RECORD_INTERVAL_SECS`] window, false for the rest.
    ///
    /// Every refusal is still answered 429. Recording each one would let a
    /// single client turn its own refusals into unbounded write load and flush
    /// every other event out of a bounded in-memory audit log. A key charged
    /// to the shared overflow bucket shares its window.
    pub fn should_record_rejection(&self, err: &RateLimitError) -> bool {
        let now = Utc::now();
        match err {
            RateLimitError::AgentLimitExceeded { agent_id, .. } => {
                let mut guard = self
                    .agent_buckets
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let buckets = &mut *guard;
                match buckets.map.get_mut(agent_id) {
                    Some(bucket) => bucket.take_record_slot(now),
                    None => buckets
                        .overflow
                        .as_mut()
                        .is_none_or(|bucket| bucket.take_record_slot(now)),
                }
            }
            RateLimitError::GlobalLimitExceeded { .. } => self
                .global_bucket
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take_record_slot(now),
        }
    }

    /// Get the rate limit for a specific agent
    fn get_agent_limit(&self, agent_id: &AgentId) -> u32 {
        let limits = self
            .agent_limits
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        limits
            .get(agent_id)
            .copied()
            .unwrap_or(self.config.default_rpm)
    }

    /// Set a custom rate limit for an agent
    ///
    /// # Arguments
    ///
    /// * `agent_id` - The agent to set the limit for
    /// * `rpm` - Requests per minute allowed
    pub fn set_agent_limit(&self, agent_id: AgentId, rpm: u32) {
        let mut limits = self
            .agent_limits
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        limits.insert(agent_id, rpm);

        // Also update the bucket if it exists
        let mut buckets = self
            .agent_buckets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(bucket) = buckets.map.get_mut(&agent_id) {
            bucket.max_tokens = rpm as f64;
            bucket.refill_rate = rpm as f64 / 60.0;
        }
    }

    /// Remove custom limit for an agent, reverting to default
    pub fn remove_agent_limit(&self, agent_id: &AgentId) {
        let mut limits = self
            .agent_limits
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        limits.remove(agent_id);
    }

    /// Get the remaining quota for an agent
    ///
    /// Returns the approximate number of requests the agent can make
    /// before hitting their limit. [`Self::quota`]'s `remaining`.
    #[must_use]
    pub fn remaining_quota(&self, agent_id: &AgentId) -> u32 {
        self.quota(agent_id).remaining
    }

    /// The limit and the balance of the bucket `agent_id` is charged to, read
    /// together under one lock, so the two always describe the same bucket.
    ///
    /// The bucket is the key's own when it is tracked (its capacity is the
    /// custom limit [`Self::set_agent_limit`] gave it, else `default_rpm`);
    /// the shared overflow bucket when it is untracked at the cap (capacity
    /// `default_rpm`, whatever custom limit the key has, because that is the
    /// bucket [`Self::check`] charged); and, for a key not tracked yet with
    /// room to be, the full bucket its first request would get.
    ///
    /// The middleware reports this as `X-RateLimit-Limit` and
    /// `X-RateLimit-Remaining`. Before backlog a65cc870 the limit header was
    /// always `default_rpm`, so a key with a custom limit was told a limit
    /// that was not the one throttling it.
    #[must_use]
    pub fn quota(&self, agent_id: &AgentId) -> Quota {
        // Limit first, bucket lock second: the order `check_agent` uses. Taking
        // the limits lock while holding the bucket lock inverts
        // `set_agent_limit`'s order and can deadlock against it.
        let limit = self.get_agent_limit(agent_id);
        let mut guard = self
            .agent_buckets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let buckets = &mut *guard;

        let of = |bucket: &mut TokenBucket| {
            bucket.refill();
            Quota {
                limit: bucket.max_tokens as u32,
                remaining: bucket.tokens as u32,
            }
        };
        if let Some(bucket) = buckets.map.get_mut(agent_id) {
            of(bucket)
        } else if buckets.map.len() >= self.max_tracked_keys {
            // An untracked key at the cap is charged to the shared overflow
            // bucket (`check_agent`), so that bucket is its quota.
            match buckets.overflow.as_mut() {
                Some(bucket) => of(bucket),
                None => Quota {
                    limit: self.config.default_rpm,
                    remaining: self.config.default_rpm,
                },
            }
        } else {
            // Not tracked and room to be: its first request gets a full bucket.
            Quota {
                limit,
                remaining: limit,
            }
        }
    }

    /// Reset rate limits for an agent (for testing or admin use)
    pub fn reset_agent(&self, agent_id: &AgentId) {
        let mut buckets = self
            .agent_buckets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        buckets.map.remove(agent_id);
    }

    /// Reset global rate limit (for testing or admin use)
    pub fn reset_global(&self) {
        let mut bucket = self
            .global_bucket
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *bucket = TokenBucket::new(self.config.global_rpm, self.config.global_rpm as f64 / 60.0);
    }

    /// Simulate time passing for testing purposes
    ///
    /// # Arguments
    ///
    /// * `duration` - The duration to advance time by
    ///
    /// # Note
    ///
    /// This is a testing helper that manually triggers token replenishment
    /// as if time had passed. In production, tokens replenish naturally
    /// based on wall clock time.
    ///
    /// # Warning
    ///
    /// This method is intended for testing only. Do not use in production code.
    pub fn advance_time(&self, duration: chrono::Duration) {
        // For testing, we manually adjust the last_refill time backwards
        // to simulate time passing
        {
            let mut bucket = self
                .global_bucket
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            bucket.last_refill -= duration;
            if let Some(t) = bucket.last_recorded.as_mut() {
                *t -= duration;
            }
        }

        {
            let mut guard = self
                .agent_buckets
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let buckets = &mut *guard;
            for bucket in buckets.map.values_mut().chain(buckets.overflow.as_mut()) {
                bucket.last_refill -= duration;
                if let Some(t) = bucket.last_recorded.as_mut() {
                    *t -= duration;
                }
            }
        }
    }
}

impl std::fmt::Debug for AgentRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRateLimiter")
            .field("config", &self.config)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("agent_buckets_count", &self.tracked_keys())
            .field("max_tracked_keys", &self.max_tracked_keys)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_allows_requests_under_limit() {
        let mut bucket = TokenBucket::new(10, 1.0);
        for _ in 0..10 {
            assert!(bucket.try_consume().is_ok());
        }
    }

    #[test]
    fn token_bucket_rejects_when_empty() {
        let mut bucket = TokenBucket::new(1, 0.1);
        assert!(bucket.try_consume().is_ok());
        assert!(bucket.try_consume().is_err());
    }

    #[test]
    fn trusted_proxies_parse_addresses_and_prefixes() {
        let t = TrustedProxies::parse(" 192.0.2.1, 198.51.100.0/24 ,2001:db8::/32").unwrap();
        assert!(t.contains("192.0.2.1".parse().unwrap()));
        assert!(!t.contains("192.0.2.2".parse().unwrap()));
        assert!(t.contains("198.51.100.77".parse().unwrap()));
        assert!(!t.contains("198.51.101.1".parse().unwrap()));
        assert!(t.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!t.contains("2001:db9::1".parse().unwrap()));
        // IPv4-mapped IPv6 peers match their IPv4 entry.
        assert!(t.contains("::ffff:192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn trusted_proxies_refuse_malformed_lists() {
        assert!(TrustedProxies::parse("192.0.2.1,").is_err());
        assert!(TrustedProxies::parse("not-an-ip").is_err());
        assert!(TrustedProxies::parse("192.0.2.0/33").is_err());
        assert!(TrustedProxies::parse("2001:db8::/129").is_err());
        assert!(TrustedProxies::parse("none").unwrap().is_empty());
        assert!(TrustedProxies::parse("0.0.0.0/0")
            .unwrap()
            .contains("203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn loopback_trusts_only_loopback() {
        let t = TrustedProxies::loopback();
        assert!(t.contains("127.0.0.1".parse().unwrap()));
        assert!(t.contains("127.8.9.10".parse().unwrap()));
        assert!(t.contains("::1".parse().unwrap()));
        assert!(!t.contains("203.0.113.1".parse().unwrap()));
        assert!(!t.contains("::2".parse().unwrap()));
    }

    fn key(n: u128) -> AgentId {
        AgentId::from_uuid(uuid::Uuid::from_u128(n))
    }

    fn per_key(rpm: u32) -> AgentRateLimiter {
        AgentRateLimiter::new(RateLimitConfig {
            default_rpm: rpm,
            global_rpm: 1_000_000,
            replenish_interval_secs: 60,
            enable_global_limit: false,
        })
    }

    /// bd5c0f40: one bucket per distinct key, forever, is a memory leak an
    /// anonymous client drives by rotating its address. Buckets that have
    /// refilled are indistinguishable from fresh ones, so dropping them at
    /// the cap loses nothing.
    #[test]
    fn the_bucket_map_is_capped_and_refilled_buckets_are_pruned() {
        let limiter = per_key(2).with_max_tracked_keys(4);
        for n in 0..4 {
            limiter.check(&key(n)).unwrap();
        }
        assert_eq!(limiter.tracked_keys(), 4);
        // Every bucket refills fully.
        limiter.advance_time(chrono::Duration::minutes(2));
        for n in 4..8 {
            // Each newcomer gets a bucket of its OWN (2 requests, then 429):
            // the refilled buckets made room, so nobody lands in the shared
            // overflow bucket.
            limiter.check(&key(n)).unwrap();
            limiter.check(&key(n)).unwrap();
            assert!(limiter.check(&key(n)).is_err());
            assert!(limiter.tracked_keys() <= 4, "map grew past its cap");
        }
    }

    /// When every tracked bucket is still draining, nothing can be dropped
    /// without forgiving a client its debt. New keys then share ONE overflow
    /// bucket, so the map stays bounded and a client already being throttled
    /// stays throttled.
    #[test]
    fn at_the_cap_new_keys_share_an_overflow_bucket() {
        let limiter = per_key(2).with_max_tracked_keys(2);
        for n in 0..2 {
            limiter.check(&key(n)).unwrap();
            limiter.check(&key(n)).unwrap();
            assert!(limiter.check(&key(n)).is_err());
        }
        // The overflow bucket holds default_rpm (2) between all newcomers.
        limiter.check(&key(100)).unwrap();
        limiter.check(&key(101)).unwrap();
        assert!(
            limiter.check(&key(102)).is_err(),
            "the third newcomer at the cap is charged to the spent overflow bucket"
        );
        assert!(limiter.tracked_keys() <= 2, "map grew past its cap");
        assert!(
            limiter.check(&key(0)).is_err(),
            "a tracked, throttled key keeps its debt"
        );
    }

    /// The middleware reports `remaining_quota` on every served response. For
    /// a key charged to the overflow bucket that is the overflow bucket's
    /// balance, not a fresh key's full quota.
    #[test]
    fn an_overflow_charged_key_reports_the_overflow_balance() {
        let limiter = per_key(2).with_max_tracked_keys(1);
        limiter.check(&key(0)).unwrap();
        // Two newcomers at the cap spend the shared overflow bucket (2).
        limiter.check(&key(100)).unwrap();
        limiter.check(&key(101)).unwrap();
        assert_eq!(
            limiter.remaining_quota(&key(101)),
            0,
            "an overflow-charged key whose shared bucket is spent has no quota left"
        );
    }

    /// a65cc870: the quota reports the limit of the bucket the key was
    /// charged to, not `default_rpm`. A tracked key with a custom limit has
    /// that limit; the same custom-limit key, untracked at the cap, is charged
    /// to the overflow bucket and has ITS limit (`default_rpm`), not the
    /// custom one.
    #[test]
    fn the_quota_is_the_charged_buckets_limit_and_balance() {
        let limiter = per_key(5);
        limiter.set_agent_limit(key(1), 2);
        assert_eq!(
            limiter.quota(&key(1)),
            Quota {
                limit: 2,
                remaining: 2
            },
            "untracked with room: the full bucket its custom limit gives"
        );
        limiter.check(&key(1)).unwrap();
        assert_eq!(
            limiter.quota(&key(1)),
            Quota {
                limit: 2,
                remaining: 1
            }
        );
        limiter.check(&key(2)).unwrap();
        assert_eq!(
            limiter.quota(&key(2)),
            Quota {
                limit: 5,
                remaining: 4
            },
            "a key with no custom limit has default_rpm"
        );

        // At the cap: a custom-limit key that is not tracked is charged to
        // the overflow bucket, whose capacity is default_rpm.
        let capped = per_key(5).with_max_tracked_keys(1);
        capped.check(&key(0)).unwrap();
        capped.set_agent_limit(key(9), 2);
        capped.check(&key(9)).unwrap();
        assert_eq!(capped.tracked_keys(), 1, "CALIBRATION: key 9 overflowed");
        assert_eq!(
            capped.quota(&key(9)),
            Quota {
                limit: 5,
                remaining: 4
            },
            "an overflow-charged key reports the overflow bucket, not its custom limit"
        );
        assert_eq!(capped.remaining_quota(&key(9)), 4);
    }

    /// `set_agent_limit` takes the limits lock, then the bucket lock.
    /// `remaining_quota` for an untracked key must not take them the other
    /// way round, or the two deadlock and every later request blocks on the
    /// limiter. Two threads race the pair; a deadlock shows as a timeout.
    #[test]
    fn remaining_quota_does_not_deadlock_against_set_agent_limit() {
        let limiter = per_key(2).with_max_tracked_keys(1);
        limiter.check(&key(0)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let quota = limiter.clone();
        let setter = limiter.clone();
        let tx2 = tx.clone();
        std::thread::spawn(move || {
            for _ in 0..200_000 {
                // Untracked key: the branch that reads the limit.
                let _ = quota.remaining_quota(&key(7));
            }
            let _ = tx.send(());
        });
        std::thread::spawn(move || {
            for n in 0..200_000u32 {
                setter.set_agent_limit(key(7), 2 + n % 3);
            }
            let _ = tx2.send(());
        });
        for _ in 0..2 {
            rx.recv_timeout(std::time::Duration::from_secs(60))
                .expect("remaining_quota and set_agent_limit deadlocked");
        }
    }

    /// A request the per-key limit refuses must not spend a global token.
    /// Otherwise one throttled client, retrying, drains the global bucket and
    /// every other client gets 429 too: the limiter becomes the DoS.
    #[test]
    fn a_throttled_key_cannot_drain_the_global_bucket() {
        let limiter = AgentRateLimiter::new(RateLimitConfig {
            default_rpm: 1,
            global_rpm: 3,
            replenish_interval_secs: 60,
            enable_global_limit: true,
        });
        limiter.check(&key(1)).unwrap();
        for _ in 0..10 {
            assert!(matches!(
                limiter.check(&key(1)),
                Err(RateLimitError::AgentLimitExceeded { .. })
            ));
        }
        limiter
            .check(&key(2))
            .expect("another client is within both limits");
        limiter
            .check(&key(3))
            .expect("the global bucket still has its third token");
        assert!(matches!(
            limiter.check(&key(4)),
            Err(RateLimitError::GlobalLimitExceeded { .. })
        ));
    }

    #[test]
    fn a_refusal_is_recorded_once_per_key_per_window() {
        let limiter = per_key(1);
        limiter.check(&key(1)).unwrap();
        let err = limiter.check(&key(1)).unwrap_err();
        assert!(limiter.should_record_rejection(&err), "first refusal");
        let err = limiter.check(&key(1)).unwrap_err();
        assert!(!limiter.should_record_rejection(&err), "same window");
        // Another key's refusal is its own.
        limiter.check(&key(2)).unwrap();
        let other = limiter.check(&key(2)).unwrap_err();
        assert!(limiter.should_record_rejection(&other));
        // A window later the same key is recorded again.
        limiter.advance_time(chrono::Duration::seconds(
            REJECTION_RECORD_INTERVAL_SECS + 1,
        ));
        limiter.check(&key(1)).unwrap();
        let err = limiter.check(&key(1)).unwrap_err();
        assert!(limiter.should_record_rejection(&err), "next window");
        // The global bucket has its own window.
        let g = RateLimitError::GlobalLimitExceeded {
            retry_after_secs: 1,
        };
        assert!(limiter.should_record_rejection(&g));
        assert!(!limiter.should_record_rejection(&g));
    }

    /// The operator's ruling: no deployment that sets none of the variables
    /// rate limits. Unset (or blank) everywhere installs no limiter.
    #[test]
    fn settings_default_to_off_when_nothing_is_configured() {
        let s = RateLimitSettings::parse(None, None, None, None).unwrap();
        assert!(!s.enabled && !s.switched_off && !s.unrecognised_switch);
        assert!(s.build().is_none(), "off unless configured");
        // Blank is unset.
        assert_eq!(
            RateLimitSettings::parse(Some(" "), Some(""), Some(""), Some("")).unwrap(),
            s
        );
        // A trusted-proxy list alone keys a limiter; it does not install one,
        // and neither does a global limit of `off`.
        assert!(
            RateLimitSettings::parse(None, None, None, Some("192.0.2.0/24"))
                .unwrap()
                .build()
                .is_none()
        );
        assert!(RateLimitSettings::parse(None, None, Some("off"), None)
            .unwrap()
            .build()
            .is_none());
    }

    /// Once a limit is set the limiter is on, with loopback proxies trusted
    /// and no global limit unless one is given.
    #[test]
    fn settings_turn_on_when_a_limit_is_set() {
        let s = RateLimitSettings::parse(None, Some("120"), None, None).unwrap();
        assert!(s.enabled && !s.switched_off && !s.unrecognised_switch);
        assert_eq!(s.global_rpm, None);
        assert_eq!(s.trusted_proxies, TrustedProxies::loopback());
        let limiter = s.build().expect("a per-key limit turns it on");
        assert_eq!(limiter.config().default_rpm, 120);
        assert!(!limiter.config().enable_global_limit);

        // A global limit alone turns it on at the default per-key limit.
        let g = RateLimitSettings::parse(None, None, Some("5000"), None).unwrap();
        let limiter = g.build().expect("a global limit turns it on");
        assert_eq!(limiter.config().default_rpm, DEFAULT_RATE_LIMIT_RPM);
        assert_eq!(limiter.config().global_rpm, 5000);

        // `on` alone turns it on at the default per-key limit.
        let on = RateLimitSettings::parse(Some("on"), None, None, None).unwrap();
        assert_eq!(
            on.build().expect("on").config().default_rpm,
            DEFAULT_RATE_LIMIT_RPM
        );
    }

    #[test]
    fn settings_parse_every_variable() {
        let s =
            RateLimitSettings::parse(Some("ON"), Some("30"), Some("5000"), Some("192.0.2.0/24"))
                .unwrap();
        let limiter = s.build().unwrap();
        assert_eq!(limiter.config().default_rpm, 30);
        assert_eq!(limiter.config().global_rpm, 5000);
        assert!(limiter.config().enable_global_limit);
        assert!(limiter
            .trusted_proxies()
            .contains("192.0.2.9".parse().unwrap()));
        assert!(!limiter
            .trusted_proxies()
            .contains("127.0.0.1".parse().unwrap()));

        // `off` wins over a configured limit, and is told apart from unset.
        let off = RateLimitSettings::parse(Some("off"), Some("30"), None, None).unwrap();
        assert!(!off.enabled && off.switched_off);
        assert!(off.build().is_none());

        // An unrecognised switch turns it ON (fail safe) and says so.
        let odd = RateLimitSettings::parse(Some("disabled"), None, None, None).unwrap();
        assert!(odd.enabled && odd.unrecognised_switch);

        let none = RateLimitSettings::parse(None, None, Some("off"), Some("none")).unwrap();
        assert_eq!(none.global_rpm, None);
        assert!(none.trusted_proxies.is_empty());
    }

    /// The operator's ruling of 2026-11-16: the guest reads get a default
    /// limiter only when none is configured and rate limiting was not
    /// switched off explicitly; it is #841's default limit, keyed through the
    /// configured trusted proxies, with no global limit.
    #[test]
    fn the_guest_default_applies_only_when_nothing_is_configured() {
        let unset = RateLimitSettings::parse(None, None, None, None).unwrap();
        let guest = unset.guest_default().expect("unconfigured: guest default");
        assert!(guest.enabled && !guest.switched_off && !guest.unrecognised_switch);
        assert_eq!(guest.trusted_proxies, TrustedProxies::loopback());
        let limiter = guest.build().expect("the guest default builds a limiter");
        assert_eq!(limiter.config().default_rpm, DEFAULT_RATE_LIMIT_RPM);
        assert!(!limiter.config().enable_global_limit);

        // A proxy list alone does not configure a limiter, so the guest
        // default applies, keyed through that list.
        let proxied = RateLimitSettings::parse(None, None, None, Some("192.0.2.0/24")).unwrap();
        assert!(!proxied.enabled);
        let limiter = proxied.guest_default().and_then(|g| g.build()).unwrap();
        assert!(limiter
            .trusted_proxies()
            .contains("192.0.2.9".parse().unwrap()));
        assert!(!limiter
            .trusted_proxies()
            .contains("127.0.0.1".parse().unwrap()));

        // A configured limiter (`on`, a per-key limit, a numeric global
        // limit, an unrecognised switch) already covers the guest routes.
        for (switch, rpm, global) in [
            (Some("on"), None, None),
            (None, Some("42"), None),
            (None, None, Some("5000")),
            (Some("disabled"), None, None),
        ] {
            let s = RateLimitSettings::parse(switch, rpm, global, None).unwrap();
            assert!(
                s.enabled,
                "{switch:?} {rpm:?} {global:?} configures a limiter"
            );
            assert!(
                s.guest_default().is_none(),
                "{switch:?} {rpm:?} {global:?}: no separate guest default"
            );
        }

        // An explicit `off` is the operator's choice: no guest default.
        let off = RateLimitSettings::parse(Some("off"), None, None, None).unwrap();
        assert!(off.guest_default().is_none());
    }

    #[test]
    fn settings_refuse_malformed_values() {
        for (rpm, global, proxies) in [
            (Some("0"), None, None),
            (Some("fast"), None, None),
            (None, Some("-1"), None),
            (None, None, Some("192.0.2.1,")),
            (None, None, Some("proxy.internal")),
        ] {
            assert!(
                RateLimitSettings::parse(None, rpm, global, proxies).is_err(),
                "{rpm:?} {global:?} {proxies:?} must refuse"
            );
        }
    }

    /// 20210eaa: the per-address limiter is opt-in through its own variable,
    /// does not turn the principal limiter on (nor the reverse), is turned off
    /// by an explicit `EPIGRAPH_RATE_LIMIT=off`, and keys through the same
    /// trusted proxies.
    #[test]
    fn the_address_limit_is_its_own_opt_in() {
        let unset = RateLimitSettings::parse(None, None, None, None)
            .unwrap()
            .with_address_rpm(None)
            .unwrap();
        assert!(unset.build_address().is_none(), "unset: no address limiter");
        let blank = unset.clone().with_address_rpm(Some(" ")).unwrap();
        assert!(blank.build_address().is_none(), "blank is unset");

        let only = RateLimitSettings::parse(None, None, None, Some("192.0.2.0/24"))
            .unwrap()
            .with_address_rpm(Some("900"))
            .unwrap();
        assert!(
            only.build().is_none(),
            "the address limit does not turn the principal limiter on"
        );
        let limiter = only.build_address().expect("address limiter");
        assert_eq!(limiter.config().default_rpm, 900);
        assert!(!limiter.config().enable_global_limit);
        assert!(limiter
            .trusted_proxies()
            .contains("192.0.2.9".parse().unwrap()));
        assert!(
            only.guest_default().is_some(),
            "the address limit does not count as a configured limiter for the guest default"
        );

        let principal = RateLimitSettings::parse(None, Some("30"), None, None)
            .unwrap()
            .with_address_rpm(None)
            .unwrap();
        assert!(principal.build().is_some());
        assert!(
            principal.build_address().is_none(),
            "the principal limit does not turn the address limiter on"
        );

        let off = RateLimitSettings::parse(Some("off"), None, None, None)
            .unwrap()
            .with_address_rpm(Some("900"))
            .unwrap();
        assert!(
            off.build_address().is_none(),
            "EPIGRAPH_RATE_LIMIT=off wins"
        );

        for bad in ["0", "-1", "ten", "1.5"] {
            let err = RateLimitSettings::parse(None, None, None, None)
                .unwrap()
                .with_address_rpm(Some(bad))
                .expect_err("a malformed address limit refuses");
            assert!(err.contains(RATE_LIMIT_ADDRESS_RPM_ENV), "{err}");
        }
    }

    #[test]
    fn rate_limiter_uses_default_config() {
        let limiter = AgentRateLimiter::with_defaults();
        assert_eq!(limiter.config.default_rpm, 60);
        assert_eq!(limiter.config.global_rpm, 1000);
    }
}
