// UNSCOPED-POOL-EXEMPT: Boot and observability, including the session-GUC probe itself. `probe_session_gucs`,
// the entity-type cache load, the tenancy-trigger and RLS-posture assertions and the
// maintenance-viewer path all run at startup or on the maintenance connection. Scoping the probe
// to a Viewer would make it prove a property of that viewer instead of the pool.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use uuid::Uuid;

#[cfg(feature = "db")]
use epigraph_db::PgPool;

use crate::oauth::providers::ProviderRegistry;
use crate::security::audit::InMemorySecurityAuditLog;
use crate::security::AgentRateLimiter;
use chrono::{DateTime, Utc};
use epigraph_core::challenge::ChallengeService;
use epigraph_core::Claim;
use epigraph_embeddings::EmbeddingService;
use epigraph_engine::{DatabasePropagator, PropagationConfig, PropagationOrchestrator};
use epigraph_events::EventBus;
use serde::{Deserialize, Serialize};

/// Thread-safe propagation orchestrator type alias
pub type SharedOrchestrator = Arc<RwLock<PropagationOrchestrator>>;

/// Thread-safe security audit log type alias
///
/// This log captures security-relevant events for forensic analysis.
/// Using `Arc` allows sharing across handlers without mutex contention
/// since `InMemorySecurityAuditLog` uses internal RwLock.
pub type SharedAuditLog = Arc<InMemorySecurityAuditLog>;

/// Thread-safe challenge service type alias
///
/// The challenge service manages claim disputes and counter-evidence.
/// Uses `Arc` because `ChallengeService` uses internal `RwLock` for thread-safe
/// in-memory storage of challenges.
pub type SharedChallengeService = Arc<ChallengeService>;

/// Thread-safe in-memory claim store type alias
///
/// Provides a shared, concurrent map of claims keyed by UUID.
/// Used by the versioning endpoints to track claim supersession chains
/// without requiring a database.
pub type ClaimStore = Arc<RwLock<HashMap<Uuid, Claim>>>;

/// Thread-safe event bus type alias
///
/// The event bus provides pub/sub messaging for webhook notifications
/// and internal event-driven communication between components.
pub type SharedEventBus = Arc<EventBus>;

/// A webhook signing secret as it is held at rest AND in [`WebhookStore`]:
/// sealed with AES-256-GCM under the server's `EPIGRAPH_WEBHOOK_SECRET_KEY`
/// (migration 408, backlog ec302794).
///
/// The plaintext exists only twice: in the registration request, which seals
/// it before anything is stored, and for the duration of one delivery's
/// signature, opened by `routes/webhooks.rs::WebhookSecretKey::open`. Neither
/// the table nor the per-process cache ever holds it, so a memory or database
/// dump without the key does not let anyone forge `X-EpiGraph-Signature`.
///
/// `Debug` is written by hand and prints lengths and the key id only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SealedWebhookSecret {
    /// AES-256-GCM ciphertext with the 16-byte tag appended.
    pub ciphertext: Vec<u8>,
    /// The 12-byte nonce it was sealed with.
    pub nonce: Vec<u8>,
    /// `EPIGRAPH_WEBHOOK_SECRET_KEY_ID` of the key that sealed it.
    pub key_id: String,
}

impl std::fmt::Debug for SealedWebhookSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedWebhookSecret")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("nonce_len", &self.nonce.len())
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// A registered webhook subscription
///
/// Held in [`WebhookStore`], a per-process cache of `webhook_subscriptions`
/// (migration 085). The signing secret is held SEALED
/// ([`SealedWebhookSecret`], migration 408) and is excluded from JSON in both
/// directions, so it can never appear in an API response.
#[derive(Clone, Serialize, Deserialize)]
pub struct WebhookSubscription {
    /// Unique identifier for this subscription
    pub id: Uuid,
    /// Target URL for webhook delivery
    pub url: String,
    /// Filter: which event types to send (empty = all)
    pub event_types: Vec<String>,
    /// When this subscription was created
    pub created_at: DateTime<Utc>,
    /// Whether this subscription is currently active
    pub active: bool,
    /// HMAC-SHA256 secret for payload signing, sealed (never the plaintext;
    /// never serialised).
    #[serde(skip)]
    pub sealed_secret: SealedWebhookSecret,
    /// The `agents.id` that registered this subscription.
    ///
    /// **PR-10 re-pointed this field.** It was `owner_id`, set to
    /// `auth.owner_id.unwrap_or(auth.client_id)` — an `oauth_clients.id`. That
    /// value is a fine equality token for an ownership check and a useless one
    /// for anything else: `epigraph_db::Viewer::resolve` takes an `agents.id`,
    /// so an `oauth_clients.id` cannot be turned into reading authority, and
    /// the fan-out had no way to ask "may this subscriber see this event?".
    /// `AuthContext.agent_id` has been non-null on every authenticated request
    /// since PR-02, so the correct principal was available at registration time
    /// all along.
    ///
    /// `Option` only because `Deserialize` must have an answer for a row that
    /// carries no principal. Every path that acts on it — ownership checks in
    /// `routes/webhooks.rs`, viewer resolution in `deliver_event` — treats
    /// `None` as REFUSE, never as "skip the check". The `agent_id` column in
    /// migration 085 is `NOT NULL`, so no persisted row can produce one.
    #[serde(skip_serializing, default)]
    pub agent_id: Option<Uuid>,
}

/// The URL without its path and query: a receiver may keep a credential there.
impl std::fmt::Debug for WebhookSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            id,
            url,
            event_types,
            created_at,
            active,
            sealed_secret,
            agent_id,
        } = self;
        f.debug_struct("WebhookSubscription")
            .field("id", id)
            .field("url", &epigraph_jobs::egress::url_for_log(url))
            .field("event_types", event_types)
            .field("created_at", created_at)
            .field("active", active)
            .field("sealed_secret", sealed_secret)
            .field("agent_id", agent_id)
            .finish()
    }
}

/// Thread-safe in-memory webhook subscription store.
///
/// A per-process cache of `public.webhook_subscriptions` (migration 085), not
/// the system of record. `hydrate_webhook_store` (below) holds the row-to-cache
/// mapping and `bin/server.rs::main` calls it once at boot — named here rather
/// than naming the repository function directly, because the mapping is where
/// the fields the fan-out reads are decided and that is what a reader following
/// this sentence wants. `register_webhook` and `delete_webhook` write through to
/// the table before touching it, so a process restart no longer silently
/// unsubscribes everyone.
pub type WebhookStore = Arc<RwLock<HashMap<Uuid, WebhookSubscription>>>;

/// Fill a process's [`WebhookStore`] from the durable table, at boot.
///
/// # Why this is a function and not eight lines inside `bin/server.rs::main`
///
/// It was those eight lines until now, and that is exactly why
/// `D-PR-webhook-dispatcher-behavioural-test`'s sibling obligation
/// (`D-PR-bin-server-boot-hydration-test`) could be raised: the whole durability
/// half of migration 085 rests on this mapping, and a block inside `main` can be
/// read and reviewed but never executed by a test. Extracting it changes no
/// behaviour — `main` calls it under the `#[cfg(feature = "db")]` the block
/// already carried — and makes the mapping reachable from
/// `tests/webhook_boot_hydration.rs`.
///
/// # Boot only, and that is now enforced rather than asserted
///
/// The extraction has a cost that a doc heading alone does not pay for. Inside
/// `main` this mapping was structurally unreachable from request-serving code;
/// as a `pub fn` on `epigraph_api::state` it is reachable from any handler, and
/// it is an authority-free corpus-wide read — every principal's subscriptions,
/// no `&Viewer`, by construction (see below). No `.db_pool` counter sees it,
/// because the pool arrives as a parameter. So
/// `epigraph-api/tests/no_bypass_in_handlers.rs` carries a needle for it: a call
/// from `epigraph-api/src/routes` or `epigraph-mcp/src/tools` fails that lint.
/// Nothing in either root calls it today; the needle exists so that the boot-only
/// constraint survives the next author who needs "just this one map".
///
/// # The mapping is the load-bearing part
///
/// `agent_id: Some(row.agent_id)` in particular. `list_webhooks`, `get_webhook`
/// and `deliver_event` all compare `agent_id == Some(principal)`, so a hydrated
/// subscription that lost its principal on the way into the cache is not a
/// cosmetic defect: it is invisible to its owner and undeliverable, while the
/// row on disk looks healthy. The column is `NOT NULL` in migration 085, so the
/// `Option` is a wire-format concession and never an absent principal here.
///
/// # It MERGES. It is not a reconciler, and calling it twice does not make it one
///
/// The loop below takes the write guard and inserts; it never clears and never
/// removes. So the contract is *fill a store*, not *make the store equal the
/// table*: a second call yields the UNION of what the store already held and
/// what `list_active` returned this time, not the table's current set. That is
/// the right shape for the one call site there is — an empty store at boot —
/// and it is the reason the returned `usize` is the number of rows `list_active`
/// returned rather than the size of the store afterwards.
///
/// This is stated because the obvious next use is not boot. Anything that wants
/// the store to track the table over time needs a mechanism that can also drop
/// an entry, which this function deliberately does not have; the conditions on
/// that are recorded under `D-PR-webhook-store-invalidation` in
/// `docs/tenancy/progress.json` and are not restated here.
/// `tests/webhook_boot_hydration.rs::hydration_merges_into_the_store_and_never_evicts`
/// pins the merge behaviour, so turning this into a reconciling function forces
/// that assertion to change in the same commit.
///
/// # No `&Viewer`, deliberately
///
/// See `epigraph_db::repos::webhook`'s module doc. This is a corpus-wide boot
/// enumerator; hydrating "as some viewer" would drop every other principal's
/// subscriptions, and the symptom — webhooks that stop firing after a deploy —
/// is indistinguishable from an idle corpus. Tenancy for webhooks is applied to
/// the EVENT against the subscriber's viewer, one level up, in `deliver_event`.
///
/// # Errors
/// Propagates [`epigraph_db::DbError`] from
/// [`epigraph_db::WebhookSubscriptionRepository::list_active`]. The caller
/// decides what a failure means; `bin/server.rs` logs it and boots anyway,
/// because an empty store delivers nothing and a degraded feature is not an
/// outage.
#[cfg(feature = "db")]
pub async fn hydrate_webhook_store(
    pool: &sqlx::PgPool,
    store: &WebhookStore,
) -> Result<usize, epigraph_db::DbError> {
    let rows = epigraph_db::WebhookSubscriptionRepository::list_active(pool).await?;
    let mut guard = store.write().await;
    for row in &rows {
        guard.insert(
            row.id,
            WebhookSubscription {
                id: row.id,
                url: row.url.clone(),
                event_types: row.event_types.clone(),
                created_at: row.created_at,
                active: row.active,
                // Sealed in, sealed out: hydration copies the ciphertext and
                // never needs (or sees) the key. A row sealed under another
                // key id still hydrates; delivery refuses it.
                sealed_secret: SealedWebhookSecret {
                    ciphertext: row.secret_ciphertext.clone(),
                    nonce: row.secret_nonce.clone(),
                    key_id: row.secret_key_id.clone(),
                },
                agent_id: Some(row.agent_id),
            },
        );
    }
    Ok(rows.len())
}

/// Thread-safe embedding service type alias
///
/// The embedding service is optional to maintain backward compatibility.
/// When present, it provides real vector embeddings for semantic search.
/// When absent, semantic search falls back to mock embeddings.
pub type SharedEmbeddingService = Arc<dyn EmbeddingService>;

/// Application state shared across all request handlers
#[derive(Clone)]
pub struct AppState {
    /// Database connection pool
    #[cfg(feature = "db")]
    pub db_pool: PgPool,
    /// The tenancy-aware pool, when this process built one.
    ///
    /// `Option` on purpose. `ScopedPool::connect` owns pool construction —
    /// `PgPoolOptions::after_release`, the release scrub that stands between a
    /// recycled connection and a cross-tenant read, can only be installed at
    /// BUILD time — so a `ScopedPool` cannot be wrapped around a `PgPool`
    /// someone else made. `AppState`'s three existing constructors are
    /// synchronous and receive a possibly-lazy `PgPool`, so they cannot build
    /// one; only [`Self::with_scoped_pool`] (which `bin/server.rs` calls) can.
    ///
    /// The consequence is deliberate: a process that never built a `ScopedPool`
    /// cannot mint a [`epigraph_db::visibility::MaintenanceLease`], and
    /// therefore cannot construct a bypass `Viewer` at all. Such a process gets
    /// `None` and a clear error rather than a silent bypass.
    ///
    /// # WHICH TEST FIXTURES ARE STILL SUCH A PROCESS — AND WHICH IS NOT
    ///
    /// Until conversion shard 4 that sentence read "fixtures and unit tests",
    /// full stop. It no longer does, and the change is recorded here rather
    /// than left to be discovered. [`crate::build_app_for_tests`] — which
    /// `epigraph-api/tests/common`'s `spawn_app` uses, and through it roughly
    /// sixty integration binaries — now builds through
    /// [`Self::with_scoped_pool`], because a handler converted onto
    /// [`Self::read_as`] REFUSES on a `None` and would otherwise answer 500 for
    /// a reason unrelated to the route.
    ///
    /// So the bypass mint IS reachable from `spawn_app` today, and the three
    /// route-layer consumers of it — `routes/privatization.rs::create_plan`,
    /// `routes/privatization.rs::maintenance` and the embedding-backfill site
    /// in `routes/claims.rs` — can now execute their bypass path there instead
    /// of erroring. MEASURED, because the size of that blast radius is the
    /// whole question: **no** `epigraph-api` integration binary reaches any of
    /// the three over HTTP. `privatization_routes.rs` is the only binary that
    /// names them and it invokes the handlers DIRECTLY, on its own `split_state`
    /// fixture, for a reason its module doc gives. The reachability is
    /// therefore latent rather than exercised, and it is not a production
    /// change at all: `bin/server.rs` has built through `with_scoped_pool`
    /// since PR-17.
    ///
    /// The residual a future author should know: `spawn_app` attaches no
    /// maintenance pool, so `ScopedPool::unscoped_for_maintenance` REFUSES on
    /// it (backlog e27ad9b6) unless the fixture opted in to the test-only
    /// application-pool fallback. A test written against that path would be
    /// measuring the fallback, not the lease.
    ///
    /// Unit tests and every other non-`spawn_app` constructor are unchanged:
    /// [`Self::with_db`] still leaves this `None`, which is what the
    /// direct-invocation proofs in `epigraph-api/tests/` rely on — they set
    /// `state.scoped` by hand precisely so the two arms are DIFFERENT pools.
    /// `tests/common/mod.rs::spawn_app_with_mock_embedding` was moved onto
    /// `with_scoped_pool` in the same change, because its doc claims to mirror
    /// `build_app_for_tests` and a silent divergence there would surface as a
    /// 500 in whichever shard next converts a route reachable through it.
    #[cfg(feature = "db")]
    pub scoped: Option<epigraph_db::ScopedPool>,
    /// Whether this process may run the ADMINISTRATIVE CASCADE (migration 117,
    /// batch W10) that follows a supersede, a dedup or a match-candidate
    /// retirement: re-pointing and invalidating rows other writers own, on the
    /// maintenance connection.
    ///
    /// `bin/server.rs` never sets it (operator decision D9, batch W12a): a
    /// request-serving process holds no maintenance DSN, so the caller's act
    /// commits and the cascade is reported as deferred, with a
    /// `security_events` row, and the replay timer applies it. Only a state
    /// handed a maintenance pool (the test harness) enables it.
    #[cfg(feature = "db")]
    pub admin_cascade: bool,
    /// Whether this process admits a DELEGATED run token (a token carrying
    /// `dlg`), which the bearer middlewares check on every request
    /// (`middleware::bearer::admit_delegated`). OFF in every constructor;
    /// `bin/server.rs` sets it from `EPIGRAPH_RUN_TOKENS` at boot.
    #[cfg(feature = "db")]
    pub run_tokens: epigraph_db::RunTokens,
    /// The LLM models the run-token grant may mint for
    /// (`crate::oauth::run_token`). EMPTY in every constructor, which refuses
    /// every mint; `bin/server.rs` sets it from `EPIGRAPH_RUN_TOKEN_MODELS` at
    /// boot.
    #[cfg(feature = "db")]
    pub run_token_models: crate::oauth::run_token::RunTokenModels,
    /// The legacy redirect-URI fallback of the browser OAuth flow
    /// (`crate::oauth::device`), used when neither the caller nor the
    /// provider's config names a redirect URI. `None` in every constructor,
    /// which leaves the `http://127.0.0.1:1` placeholder; `bin/server.rs`
    /// reads `EPIGRAPH_REDIRECT_URI` once at boot and sets it, so no request
    /// reads the environment.
    #[cfg(feature = "db")]
    pub legacy_redirect_uri: Option<String>,
    /// The federation extensions the RFC 8693 token-exchange grant may mint
    /// for (`crate::oauth::token_exchange`). EMPTY in every constructor, which
    /// refuses every exchange; `bin/server.rs` sets it from
    /// `EPIGRAPH_TOKEN_EXCHANGE_AUDIENCES` at boot.
    #[cfg(feature = "db")]
    pub token_exchange_audiences: crate::oauth::token_exchange::TokenExchangeAudiences,
    /// Whether `POST /api/v1/bp/propagate` may WRITE its results
    /// (`apply_updates: true`). OFF in every constructor; `bin/server.rs` sets
    /// it from [`BP_APPLY_ENV`] at boot. Read-only BP runs are unaffected.
    #[cfg(feature = "db")]
    pub bp_apply: BpApply,
    /// The permits that bound concurrent `POST /api/v1/bp/propagate` runs
    /// (backlog b02347c6). A run is CPU-bound on tokio's blocking pool, whose
    /// ceiling (512 threads by default) every other blocking user in the
    /// process shares; a run that finds no permit is refused (503) rather
    /// than queued. [`BP_MAX_CONCURRENT_DEFAULT`] in every constructor;
    /// `bin/server.rs` sets it from [`BP_MAX_CONCURRENT_ENV`] at boot.
    #[cfg(feature = "db")]
    pub bp_runs: Arc<tokio::sync::Semaphore>,
    /// The document walks the write twins have in flight
    /// (`routes::mcp_write_twins`, backlog fff61b9e), waited for and queued
    /// alike: at most [`ingest_walk_limit`] of the pool in all, and one per
    /// author. A walk holds one request-pool connection from its first write to
    /// its commit; past either limit a walk is refused (503 with `Retry-After`)
    /// rather than queued.
    #[cfg(feature = "db")]
    pub ingest_walks: crate::ingest_walks::IngestWalks,
    /// What a textless BBA write aimed at a compound does
    /// (`EPIGRAPH_COMPOUND_WRITE_GUARD`, `epigraph_engine::compound_write_guard`;
    /// read by `POST /api/v1/frames/:id/evidence` and
    /// `POST /api/v1/claims/:id/assess`). Every constructor takes the mode this
    /// process read at startup (`belief_modes::current`), the value `/health`
    /// reports, so no boot step can forget to set it;
    /// [`Self::with_compound_write_guard`] overrides it (tests).
    #[cfg(feature = "db")]
    pub compound_write_guard: epigraph_engine::belief_modes::CompoundWriteGuard,
    /// What a `contradicts` / `refutes` edge onto an undecomposed target whose
    /// text screens compound does (`EPIGRAPH_CONTRADICT_COMPOUND_GUARD`,
    /// `epigraph_engine::contradiction_guard`; read by `POST /api/v1/edges`).
    /// Every constructor takes the mode this process read at startup, the
    /// value `/health` reports; [`Self::with_contradict_compound_guard`]
    /// overrides it (tests).
    #[cfg(feature = "db")]
    pub contradict_compound_guard: epigraph_engine::belief_modes::ContradictCompoundGuard,
    /// Whether the anonymous guest reads under `/api/v1/guest/` answer
    /// (`routes/guest.rs`). OFF in every constructor, where each guest route
    /// answers a bare 404 as if it were not routed; `bin/server.rs` sets it
    /// from [`GUEST_READS_ENV`] at boot.
    #[cfg(feature = "db")]
    pub guest_reads: GuestReads,
    /// The Explorer's public address, for the HTML form of a record address
    /// (`routes/records.rs`). `None` in every constructor, where no address
    /// offers HTML; `bin/server.rs` sets it from
    /// [`crate::routes::records::EXPLORER_BASE_URL_ENV`] at boot.
    #[cfg(feature = "db")]
    pub explorer_base: Option<epigraph_engine::export::prov::RecordIriBase>,
    /// The guest reads' own limiter, used only while [`Self::rate_limiter`] is
    /// `None` (`middleware::rate_limit::guest_rate_limit_middleware`). `None`
    /// in every constructor; `bin/server.rs` sets it when
    /// `EPIGRAPH_GUEST_READS` is on and no limiter is configured (the
    /// operator's ruling of 2026-11-16, `RateLimitSettings::guest_default`).
    #[cfg(feature = "db")]
    pub guest_rate_limiter: Option<AgentRateLimiter>,
    /// API configuration
    pub config: ApiConfig,
    /// Thread-safe propagation orchestrator for truth propagation
    ///
    /// The orchestrator maintains the in-memory representation of the
    /// claim dependency graph and handles Bayesian truth updates.
    pub propagation_orchestrator: SharedOrchestrator,
    /// Database propagator for triggering propagation after claim operations
    ///
    /// Contains configuration for depth limits, convergence thresholds, etc.
    pub propagator: DatabasePropagator,
    /// Rate limiter for protecting against DoS attacks
    ///
    /// Optional: When None, rate limiting is disabled.
    /// Uses per-agent and global rate limits based on token bucket algorithm.
    pub rate_limiter: Option<AgentRateLimiter>,
    /// The per-address limiter (backlog 20210eaa), layered OUTSIDE the bearer
    /// layers and routing (`middleware::rate_limit::address_rate_limit_middleware`),
    /// so a 401 and an unknown-path 404 are counted, and a refused request
    /// costs no token verification or database read. `None` in every
    /// constructor; `bin/server.rs` sets it from
    /// `EPIGRAPH_RATE_LIMIT_ADDRESS_RPM` (`RateLimitSettings::build_address`).
    pub address_rate_limiter: Option<AgentRateLimiter>,
    /// Security audit log for tracking security-relevant events
    ///
    /// This log captures authentication attempts, signature verifications,
    /// key operations, rate limiting events, and other security events.
    /// Events include correlation IDs for request tracing.
    pub audit_log: SharedAuditLog,
    /// Optional embedding service for semantic search
    ///
    /// When present, provides real vector embeddings for claim content.
    /// When absent, semantic search falls back to mock/deterministic embeddings.
    /// This is optional to maintain backward compatibility with existing code.
    pub embedding_service: Option<SharedEmbeddingService>,
    /// Which provider [`Self::embedding_service`] is, when the process that
    /// built this state declared it ([`Self::with_embedding_provider`];
    /// `bin/server.rs` does). `None` for a state built without one (tests and
    /// embedders that wire their own service), which is treated as owning the
    /// stored vector columns, as before the provider was carried at all.
    /// See [`Self::storing_embedding_service`].
    pub embedding_provider: Option<crate::embedding_restore::EmbeddingProviderKind>,
    /// Challenge service for claim dispute management
    ///
    /// Manages the lifecycle of challenges against claims, including
    /// submission, review, and resolution. Uses in-memory storage
    /// with internal RwLock for thread safety.
    pub challenge_service: SharedChallengeService,
    /// In-memory claim store for versioning and supersession tracking
    ///
    /// Maps claim UUIDs to Claim structs for the versioning endpoints.
    /// When the `db` feature is enabled, this supplements (not replaces)
    /// the database - it provides fast in-memory access for version chain
    /// traversal during supersession operations.
    pub claim_store: ClaimStore,
    /// Event bus for pub/sub messaging
    ///
    /// Provides decoupled communication between system components
    /// and supports webhook notification delivery.
    pub event_bus: SharedEventBus,
    /// Timestamp when the application was started
    ///
    /// Used to calculate uptime for the admin stats endpoint.
    pub started_at: Instant,
    /// In-memory webhook subscription store
    ///
    /// Stores registered webhook subscriptions for event notification delivery.
    /// Uses `Arc<RwLock<HashMap>>` for thread-safe concurrent access.
    pub webhook_store: WebhookStore,
    /// Egress guard for webhook REGISTRATION (`POST /api/v1/webhooks`).
    ///
    /// Resolves the target's host once and refuses it if any answer is
    /// internal (`epigraph_jobs::egress`). Every constructor installs the
    /// operating-system resolver; [`Self::with_webhook_egress`] replaces it,
    /// which is how tests supply a `StubResolver` instead of real DNS.
    ///
    /// Delivery does NOT read this field: the dispatcher is started with its
    /// own guard in `bin/server.rs` (`start_webhook_dispatcher`), so a test
    /// fixture's stub here can never become the resolver deliveries dial by.
    pub webhook_egress: epigraph_jobs::egress::EgressGuard,
    /// JWT signing configuration for OAuth2 tokens
    ///
    /// Stored once at startup via `Arc` to avoid recreating per request.
    ///
    /// Every constructor fills it from the environment
    /// (`Self::default_jwt_config`); [`Self::with_jwt_config`] replaces it
    /// with the one the boot gates built. With no key in the environment it
    /// signs nothing and admits no token.
    pub jwt_config: Arc<crate::oauth::JwtConfig>,
    /// The MAC key of `POST /api/v1/search/semantic`'s key cursors. Every
    /// constructor draws one at random, so a cursor walks only on this state
    /// and its clones; [`Self::with_search_cursor_key`] installs the one the
    /// boot gates derived, which processes sharing the JWT secret share.
    #[cfg(feature = "db")]
    pub search_cursor_key: crate::routes::search::SearchCursorKey,
    /// External identity provider registry. Built once at startup from `providers.toml`.
    /// Empty by default — server still works for agent/service auth and existing tokens,
    /// but external `grant_type=*` requests return 400 unsupported_grant_type.
    pub providers: Arc<ProviderRegistry>,

    /// The operator's extra OAuth redirect origins
    /// (`crate::oauth::redirect::REDIRECT_ORIGINS_ENV`), which
    /// `/oauth/register` accepts beside the built-in hosted and loopback
    /// classes. EMPTY in every constructor; `bin/server.rs` sets it at boot.
    pub oauth_redirect_origins: crate::oauth::redirect::RedirectOrigins,

    /// Whether the token endpoint still accepts a VERSION-1 agent assertion
    /// (bound to no issuer; `crate::oauth::assertion`). `Accept` (the default)
    /// in every constructor; `bin/server.rs` sets it from
    /// `EPIGRAPH_ASSERTION_V1` at boot.
    pub assertion_v1: crate::oauth::assertion::AssertionV1Policy,

    /// The LLM provider `POST /api/v1/analyze/unconstrained` asks
    /// (`crate::llm_provider`, backlog e8e14178). `anthropic` (the default)
    /// in every constructor; `bin/server.rs` sets it from
    /// `EPIGRAPH_LLM_PROVIDER` at boot, so the handler reads no environment.
    pub llm_provider: crate::llm_provider::LlmProviderSetting,

    /// entity_types registry cache: `type_name` -> resolved [`EntityTypeEntry`].
    ///
    /// The single source of truth (in-process) for BOTH edge entity-type
    /// validity (`is_valid_entity_type` = `contains_key`) and existence
    /// checking (`entity_exists`). Uses a `std::sync::RwLock` so reads stay
    /// synchronous on the hot path.
    ///
    /// Primed by [`AppState::load_entity_type_cache`] at startup (the sync
    /// `with_db` constructors can't `SELECT`, so it starts empty and is loaded
    /// just after the pool connects — see server.rs). Also self-heals via
    /// read-through-on-miss in `entity_exists` / the admin write-through.
    #[cfg(feature = "db")]
    pub entity_type_cache: Arc<std::sync::RwLock<HashMap<String, epigraph_db::EntityTypeEntry>>>,

    /// The admin-scope switch (migration 128) as this process reads it, behind
    /// a short cache (elevation plan EL-10): every authenticated request's
    /// [`epigraph_auth::AuthContext::admin_scopes`] comes from here
    /// ([`Self::admin_scope_posture`]). One per process (cloned states share
    /// it).
    #[cfg(feature = "db")]
    admin_scope_arming: Arc<epigraph_db::AdminScopeArmingCache>,

    /// The WebAuthn relying party for the passkey ceremonies (elevation plan
    /// EL-3), built once at boot from `EPIGRAPH_WEBAUTHN_*`. `None` when
    /// passkeys are not configured: every enrollment endpoint then answers 503
    /// (fail closed; dev and CI run this way).
    #[cfg(feature = "db")]
    pub passkeys: Option<Arc<epigraph_passkey::Passkeys>>,
    /// The API's OWN entity signing key for the edges HTTP writers insert
    /// (ruling R-50; [`crate::edge_signer`]). `None` = edges are written
    /// unsigned (no key configured).
    #[cfg(feature = "db")]
    pub edge_signer: Option<Arc<crate::edge_signer::ApiEdgeSigner>>,
}

/// Whether `POST /api/v1/bp/propagate` may write its results to `claims`
/// (`apply_updates: true`): `EPIGRAPH_BP_APPLY`, the
/// [`epigraph_engine::belief_modes`] flag, parsed there once per process
/// (backlog 820c15f1), so `/health`'s `bp_apply` and the gate are one value.
///
/// BP apply is RETIRED under atom-level belief (SPEC §6.2, hazard H4): a
/// whole-graph loopy-BP run rewrote claim caches, compounds included, with
/// values that echo an atom's own evidence back to it through the factor
/// graph. Nothing schedules it. It stays reachable only behind an explicit
/// operator switch, read once at boot like every belief-mode flag, and even
/// then it writes atoms only (a compound is a query over its atoms and has no
/// cache of its own to write). Read-only BP runs stay available as a
/// diagnostic whatever this says.
///
/// `Off` (the default everywhere): `apply_updates: true` is refused (409).
/// `On`: it writes BP's values to the non-compound claims the caller can see.
/// ONLY the value `on` (trimmed, any case) switches it on; `true`, `1` or a
/// typo leave it off and are reported at boot.
pub use epigraph_engine::belief_modes::BpApply;

/// The environment variable that switches BP apply on: `EPIGRAPH_BP_APPLY`.
pub const BP_APPLY_ENV: &str = BpApply::ENV;

/// How many `POST /api/v1/bp/propagate` runs may be in flight at once when
/// [`BP_MAX_CONCURRENT_ENV`] is unset ([`AppState::bp_runs`]).
#[cfg(feature = "db")]
pub const BP_MAX_CONCURRENT_DEFAULT: usize = 2;

/// The environment variable `bin/server.rs` reads the BP concurrency limit
/// from: a non-negative integer, read once at boot.
#[cfg(feature = "db")]
pub const BP_MAX_CONCURRENT_ENV: &str = "EPIGRAPH_BP_MAX_CONCURRENT";

/// Parse a [`BP_MAX_CONCURRENT_ENV`] value: `Some(limit)` for a
/// non-negative integer the runtime's semaphore can hold, `None` for
/// anything else. A value above `tokio::sync::Semaphore::MAX_PERMITS`
/// parses as a `usize` but would panic `Semaphore::new` at boot, so it is
/// refused here like any other bad value and the caller uses the default.
#[cfg(feature = "db")]
#[must_use]
pub fn parse_bp_max_concurrent(raw: &str) -> Option<usize> {
    raw.trim()
        .parse::<usize>()
        .ok()
        .filter(|limit| *limit <= tokio::sync::Semaphore::MAX_PERMITS)
}

/// The semaphore behind [`AppState::bp_runs`] for `limit` concurrent runs,
/// clamped to `tokio::sync::Semaphore::MAX_PERMITS` so no limit panics.
#[cfg(feature = "db")]
fn bp_runs_semaphore(limit: usize) -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(
        limit.min(tokio::sync::Semaphore::MAX_PERMITS),
    ))
}

#[cfg(feature = "db")]
pub use epigraph_service::ingest_walks::ingest_walk_limit;

/// [`AppState::ingest_walks`] for `pool`.
#[cfg(feature = "db")]
fn ingest_walks_for(pool: &PgPool) -> crate::ingest_walks::IngestWalks {
    crate::ingest_walks::IngestWalks::new(ingest_walk_limit(pool.options().get_max_connections()))
}

/// The environment variable that switches the guest reads on:
/// `EPIGRAPH_GUEST_READS`.
pub const GUEST_READS_ENV: &str = "EPIGRAPH_GUEST_READS";

/// Whether the anonymous guest reads (`routes/guest.rs`, backlog `1deb9dbf`)
/// answer.
///
/// A guest read serves every `visibility = 'public'` row to a caller with no
/// credential at all. Before these routes, `public` meant "any authenticated
/// agent" (`docs/tenancy.md`, D3), and rows were stored as `public` under that
/// meaning. Switching the routes on widens every such row to the open
/// internet, so it is an explicit operator act, taken once the public corpus
/// has been checked for rows meant only for signed-in readers, and never a
/// side effect of deploying the code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GuestReads {
    /// Every guest route answers a bare 404, as an unrouted path does. The
    /// default everywhere.
    #[default]
    Off,
    /// The guest routes serve the public graph to signed-out callers.
    On,
}

impl GuestReads {
    /// The switch's parse, apart from the environment: ONLY the exact value
    /// `on` (trimmed, case-insensitive) switches it on. Unset, empty, `true`,
    /// `1` or a typo leave it OFF, so a mistyped value fails closed.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        if raw.is_some_and(|v| v.trim().eq_ignore_ascii_case("on")) {
            Self::On
        } else {
            Self::Off
        }
    }

    /// Whether `raw` is SET to a value that is neither `on` nor `off`
    /// (trimmed, case-insensitive), which the server warns about at boot.
    #[must_use]
    pub fn is_unrecognised(raw: Option<&str>) -> bool {
        raw.map(str::trim).is_some_and(|v| {
            !v.is_empty() && !v.eq_ignore_ascii_case("on") && !v.eq_ignore_ascii_case("off")
        })
    }
}

#[cfg(all(test, feature = "db"))]
mod bp_max_concurrent_tests {
    use super::{bp_runs_semaphore, parse_bp_max_concurrent};
    use tokio::sync::Semaphore;

    #[test]
    fn a_limit_the_semaphore_can_hold_parses() {
        assert_eq!(parse_bp_max_concurrent("0"), Some(0));
        assert_eq!(parse_bp_max_concurrent(" 2 "), Some(2));
        let max = Semaphore::MAX_PERMITS.to_string();
        assert_eq!(parse_bp_max_concurrent(&max), Some(Semaphore::MAX_PERMITS));
    }

    /// A value above the semaphore's limit is a valid `usize`, so a bare
    /// `parse::<usize>()` accepted it and `Semaphore::new` panicked at boot
    /// instead of the documented "warn and use the default".
    #[test]
    fn a_limit_above_the_semaphore_maximum_is_refused_not_a_boot_panic() {
        let over = (Semaphore::MAX_PERMITS + 1).to_string();
        assert_eq!(parse_bp_max_concurrent(&over), None, "{over}");
        assert_eq!(parse_bp_max_concurrent(&usize::MAX.to_string()), None);
        for bad in ["", "-1", "two", "2.0"] {
            assert_eq!(parse_bp_max_concurrent(bad), None, "{bad:?}");
        }
    }

    /// `with_bp_max_concurrent` is public: a caller that skips the parser
    /// gets the semaphore's maximum, not a panic.
    #[test]
    fn the_semaphore_clamps_an_oversized_limit() {
        let sem = bp_runs_semaphore(usize::MAX);
        assert_eq!(sem.available_permits(), Semaphore::MAX_PERMITS);
        assert_eq!(bp_runs_semaphore(2).available_permits(), 2);
    }
}

#[cfg(test)]
mod guest_reads_switch_tests {
    use super::GuestReads;

    #[test]
    fn only_on_switches_guest_reads_on() {
        for on in ["on", "ON", " On "] {
            assert_eq!(GuestReads::parse(Some(on)), GuestReads::On, "{on:?}");
            assert!(!GuestReads::is_unrecognised(Some(on)), "{on:?}");
        }
        for typo in ["true", "1", "yes", "enabled", "onn"] {
            assert_eq!(GuestReads::parse(Some(typo)), GuestReads::Off, "{typo:?}");
            assert!(GuestReads::is_unrecognised(Some(typo)), "{typo:?}");
        }
        for off in [None, Some(""), Some("  "), Some("off"), Some("OFF")] {
            assert_eq!(GuestReads::parse(off), GuestReads::Off, "{off:?}");
            assert!(!GuestReads::is_unrecognised(off), "{off:?}");
        }
        assert_eq!(GuestReads::default(), GuestReads::Off);
    }
}

/// API configuration options
#[derive(Clone)]
pub struct ApiConfig {
    /// Whether to require Ed25519 signatures on write operations
    pub require_packet_signatures: bool,
    /// Maximum size of request bodies in bytes
    pub max_request_size: usize,
    /// Public HTTPS base URL this API is reachable at externally (no trailing slash),
    /// used to build OAuth discovery documents and consent/redirect links.
    /// e.g. "https://mcp.example.com"
    pub public_base_url: String,
    /// Re-open the pre-PR-02 identity posture: permit an external IdP to
    /// provision (and to refresh) an identity even when the provider configures
    /// NO `allowed_emails`/`allowed_domains` allowlist.
    ///
    /// Defaults to `false` — an empty allowlist DENIES. Setting it true is an
    /// explicit operator declaration that "any identity this IdP authenticates
    /// may have an account here", which is exactly what the old empty-list
    /// default meant silently. Read from `EPIGRAPH_ALLOW_ALL_IDENTITIES` in
    /// `bin/server.rs`; also consulted by
    /// `oauth::providers::build_registry`, which refuses to boot under
    /// `EPIGRAPH_ENV=production` with an empty allowlist and this false.
    pub allow_all_identities: bool,
}

impl ApiConfig {
    /// The RFC 9728 protected-resource-metadata document URL for this
    /// deployment.
    ///
    /// A **method**, not a field, on purpose. `ApiConfig` is not
    /// `#[non_exhaustive]` and ~70 struct literals in this workspace name every
    /// field explicitly, five of them without a `..Default::default()` spread;
    /// a new field would break all five and add a value that is derivable from
    /// one already present.
    ///
    /// It derives the same document URL that
    /// `oauth::metadata::protected_resource_metadata` already serves from
    /// `public_base_url`, so the URL named in a `WWW-Authenticate` challenge
    /// and the URL that actually answers cannot drift.
    ///
    /// Operators who front the API with a different metadata host override the
    /// derived value with `EPIGRAPH_RESOURCE_METADATA_URL` in `bin/server.rs`.
    #[must_use]
    pub fn resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource",
            self.public_base_url.trim_end_matches('/')
        )
    }
}

/// Every relation the migrations FORCE, transcribed.
///
/// 062's `tier_a` (25) ∪ the ten group/identity/encryption control tables ∪ the
/// four privatization tables. Duplicated here rather than derived from the
/// catalog on purpose: a probe that asked "which tables are FORCEd" and then
/// checked that they are all FORCEd would pass whatever the migration did.
///
/// `rls_canary` is deliberately absent — migration 078 FORCEs it at creation and
/// 079's array omits it for the same reason. So are the five harvester tables
/// (two of 062's tier A, 173's two and 347's one): migration 354 dropped them.
///
/// # `079_rls_force.sql` IS NOT THE ONLY SOURCE, AND IT MUST NOT BE EDITED
///
/// An earlier revision of this comment said PR-18 "adds them to 079's array, to
/// this constant and to `locked_decisions.rs::FORCE_PROTECTED_SET` in one
/// commit". **The first of those three is impossible.** 079 is applied on every
/// database that has run this branch, and `migrations/README.md` states the
/// governing rule: editing an applied file changes its checksum and
/// `sqlx migrate run` then refuses to start, which panics the api binary on
/// restart. 079's own header carries the same wrong instruction and cannot be
/// corrected either, for exactly that reason.
///
/// The instrument is the one 078 established and 079's header names: **a table
/// added from 080 onward FORCEs itself at creation.** Migrations 080–083 each
/// issue `ENABLE` + `FORCE ROW LEVEL SECURITY` on the table they create. So a
/// table added to this constant must be FORCEd by ITS OWN migration, never by
/// 079.
///
/// # Adding a name here without the DDL is a self-inflicted outage
///
/// [`rls_verdict`] refuses to serve when `0 < forced_count < protected_count`,
/// and that refusal is unconditional and identity-independent. Both counts are
/// computed over relations that EXIST, so naming a not-yet-created table here is
/// inert — but naming a table that exists and is NOT FORCEd makes the process
/// refuse to start on every database that has run the migration. The DDL and
/// this constant are one decision.
#[cfg(feature = "db")]
pub const FORCE_PROTECTED_SET: &[&str] = &[
    "claims",
    "evidence",
    "edges",
    "triples",
    "entity_mentions",
    "claim_versions",
    "mass_functions",
    "ds_combined_beliefs",
    "ds_bayesian_divergence",
    "claim_frames",
    "challenges",
    "reasoning_traces",
    "experiment_triples",
    "experiment_entity_mentions",
    "claim_clusters",
    "claim_cluster_membership",
    "claim_neighborhood_membership",
    "claim_signature_revocations",
    "claim_embeddings",
    "frames",
    "contexts",
    "perspectives",
    "communities",
    "recall_events",
    "groups",
    "group_memberships",
    "group_key_epochs",
    "agents",
    "jobs",
    "security_events",
    "claim_encryption",
    "claim_version_encryption",
    "evidence_encryption",
    "edge_encryption",
    // The four privatization tables, FORCEd by their own migrations (080, 082,
    // 083) rather than by 079. See the "079 IS NOT THE ONLY SOURCE" section
    // above.
    "privatization_plans",
    "privatization_plan_items",
    "privatization_audit",
    "instance_admins",
    // The operator-link record, FORCEd by the migration that creates it (107),
    // on the same self-FORCEing precedent as the four above.
    "operator_links",
    // The evidence visibility pins (110), FORCEd by the migration that creates
    // them, on the same precedent.
    "evidence_visibility_pins",
    // The custodian role's catalog and assignments (123), FORCEd by the
    // migration that creates them, on the same precedent.
    "platform_roles",
    "role_assignments",
    // A registered human's passkeys and their enrollment tickets (124),
    // FORCEd by the migration that creates them, on the same precedent.
    "passkey_enrollments",
    "person_authenticators",
    // A human's elevation tickets and elevation sessions (125), FORCEd by the
    // migration that creates them, on the same precedent.
    "elevation_tickets",
    "elevation_sessions",
    // The log of elevated reads (127), FORCEd by the migration that creates
    // it, on the same precedent.
    "elevated_access",
    // The pending admin acts (130), FORCEd by the migration that creates
    // them, on the same precedent.
    "pending_admin_acts",
    // Agent identity lineage (161): prompt blobs, prompt snapshots and the
    // succession record, FORCEd by the migration that creates them, on the
    // same precedent.
    "agent_prompt_blobs",
    "agent_prompt_snapshots",
    // The named parts of a prompt snapshot (459), on the same precedent.
    "agent_prompt_snapshot_parts",
    "agent_succession",
    // The role-to-group bindings (165), FORCEd by the migration that creates
    // them, on the same precedent.
    "group_role_bindings",
    // Role-attached agents (166), FORCEd by the migration that creates it, on
    // the same precedent.
    "role_agents",
    // Workflow rows (183, ruling R-74): given tenancy columns and FORCEd by
    // that migration, on the same precedent.
    "workflows",
    // The readable-set epochs (452, backlog f5b980b5; 210's
    // `atlas_map_epochs` before it), FORCEd by the migration that creates
    // them, on the same precedent.
    "readable_set_epochs",
    // Atlas team maps (210, backlog 77f4bf09): created with tenancy columns
    // and FORCEd by that migration, on the same precedent.
    "atlas_map_runs",
    "atlas_map_levels",
    // Hierarchical outcome reports (221, backlog 9928b61f), FORCEd by the
    // migration that creates them, on the same precedent; since 363 their
    // policies read the row's own tenancy columns (its workflow's pair, or
    // the reporter's own group for a reporter without authority).
    "workflow_outcome_reports",
    // A workflow's recorded runs (240, backlog 88cf603b): given their
    // workflow's tenancy columns and FORCEd by that migration, on the same
    // precedent. Apply 240 before or with a binary carrying this name.
    "behavioral_executions",
    // Team-group invitations (263, backlog triage T75), FORCEd by the
    // migration that creates them, on the same precedent; privileged
    // policies only, read through `epigraph_my_group_invitations`.
    "group_invitations",
    // Paper rows (246, backlog 34864fb5): given tenancy columns and FORCEd by
    // that migration, on the same precedent. Apply 246 before or with a binary
    // carrying this name.
    "papers",
    // The provenance ledger (421, backlog 95c3f4fc): given its record's
    // tenancy columns and FORCEd by that migration, on the same precedent.
    // Apply 421 before or with a binary carrying this name.
    "provenance_log",
    // A hypothesis's experiments and their results (426, backlog 75d6dd3c):
    // given their parent's tenancy columns and FORCEd by that migration, on
    // the same precedent. Apply 426 before or with a binary carrying these
    // names.
    "experiments",
    "experiment_results",
    // An analysis's write-up (472, backlog 75d6dd3c): given the tenancy of the
    // claims it concludes on and FORCEd by that migration, on the same
    // precedent. Apply 472 before a binary carrying this name.
    "analyses",
    // The per-space evidence vector store (449, backlog 770e32e0): created
    // with its evidence row's tenancy columns and FORCEd by that migration, on
    // the same precedent. Apply 449 before a binary carrying this name.
    "evidence_embeddings",
    // What each resolution claim settled (471, backlog 915dc064): created with
    // its claim's tenancy columns and FORCEd by that migration, on the same
    // precedent. Apply 471 before a binary carrying this name.
    "claim_resolutions",
    // Declared agent scopes (356, backlog d7ee64a6), FORCEd by the migration
    // that creates them, on the same precedent; privileged policies only. Inert
    // on a database below 356 (the count is over relations that exist).
    "agent_scopes",
    // Recorded paper ingests (366, backlog b7354adc), FORCEd by the migration
    // that creates them, on the same precedent; privileged policies only, read
    // and written through its two definers. Inert on a database below 366.
    "paper_ingest_records",
    // Agent identity links (371, backlog 44146638), FORCEd by the migration
    // that creates them, on the same precedent; privileged policies only. Inert
    // on a database below 371 (the count is over relations that exist).
    "agent_identity_links",
    // Packet-submit idempotency records (380, backlog 7849aac6), FORCEd by the
    // migration that creates them, on the same precedent; each principal reads
    // and writes only its own rows. Inert on a database below 380.
    "submit_idempotency_records",
    // The external-identity crosswalk (423, backlog 16f30831), FORCEd by the
    // migration that creates it, on the same precedent; a row is readable when
    // its record is, and only the sync trigger and maintenance write. Inert on
    // a database below 423.
    "external_identifiers",
    // Workflow runs (425, backlog e85a6d5f), FORCEd by the migration that
    // creates them, on the same precedent; each principal reads and writes
    // only its own runs. Inert on a database below 425.
    "workflow_runs",
    // Recorded claims:admin borrows (439, backlog 96c04e99), FORCEd by the
    // migration that creates them, on the same precedent; privileged policies
    // only, written by its definer and read by the claims trigger. Inert on a
    // database below 439.
    "admin_borrow_acts",
    // The experiment entity registry (442, backlog 15fc940e): maintenance-only,
    // one bypass-only policy, FORCEd by that migration, on the same precedent.
    // Apply 442 before or with a binary carrying this name.
    "experiment_entities",
    // Tasks (485, backlog f4d3d65f): maintenance-only, 442's posture. Apply 485
    // before or with a binary carrying this name.
    "tasks",
    // Source artifacts (537, backlog 75d6dd3c): maintenance-only, 442's posture.
    // Apply 537 before or with a binary carrying this name.
    "source_artifacts",
    // The event log and the conflict lessons (538): no tenancy columns, a row is
    // read with the records it names. Apply 538 before a binary carrying these
    // names.
    "events",
    "learning_events",
];

/// The role the application is expected to connect as from plan §9.2 step 11d.
///
/// This string is the ARMING MARKER for every posture refusal in
/// [`rls_verdict`]. See its documentation for why.
#[cfg(feature = "db")]
pub const EXPECTED_APP_ROLE: &str = "epigraph_app";

/// What a connection observed about the RLS posture of itself and the database.
///
/// Split from the verdict so the I/O and the decision can be tested separately —
/// the same reason `epigraph_db::MaintenancePrivilege` exists, and for the same
/// underlying constraint: **CI and every developer host connect as a superuser**,
/// for whom the interesting combinations never occur. Without the split, the
/// refusal branches here would be untestable prose.
#[cfg(feature = "db")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RlsPosture {
    /// `current_user` on this connection.
    pub current_user: String,
    /// Is `session_user` a superuser? Superusers hold implicit `BYPASSRLS`.
    pub is_superuser: bool,
    /// Does `session_user` carry the `BYPASSRLS` attribute explicitly? Half of
    /// the plan's first acceptance refusal, and it was probed NOWHERE on this
    /// tree before PR-17 — `rolbypassrls` appears in no file under
    /// `crates/epigraph-api`.
    pub has_bypassrls: bool,
    /// Can this connection take migration 074's `epigraph_seed` escape hatch?
    /// Asked as the triggers ask it at the database's migration level
    /// (`epigraph_db::repos::seed_posture::SESSION_IS_SEED_SQL`): since
    /// migration 216 an explicit grant, which a superuser does NOT hold by
    /// implication.
    /// `D-PR16-seed-membership-refusal-downgraded` assigns arming this to PR-17
    /// and notes it is a SEVENTH refusal, not one of the six the plan lists.
    pub is_seed_member: bool,
    /// How many relations in `public` carry `relforcerowsecurity`, excluding
    /// `rls_canary` (which migration 078 FORCEs at creation and which 079's
    /// array deliberately omits).
    pub forced_count: i64,
    /// How many relations [`FORCE_PROTECTED_SET`] names and that exist.
    ///
    /// Deliberately not "migration 079's array": since PR-18a the constant is
    /// 079's 35 relations PLUS the four privatization tables, which 080–083
    /// FORCE at creation because 079 is applied and immutable. See
    /// [`FORCE_PROTECTED_SET`]'s own doc comment, ninety lines above.
    pub protected_count: i64,
    /// Does `public.rls_canary` exist? False below migration 078.
    pub canary_exists: bool,
    /// How many `rls_canary` rows THIS connection can see. Must be zero on an
    /// app connection: the table is `FORCE`d and its only policy is
    /// bypass-only, so a visible row means the policy is gone.
    pub canary_visible: i64,
}

/// The non-refusing outcomes of [`rls_verdict`].
#[cfg(feature = "db")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RlsVerdict {
    /// Connected as [`EXPECTED_APP_ROLE`] and every armed check passed.
    Armed,
    /// Not connected as [`EXPECTED_APP_ROLE`]. Carries the posture warning to
    /// emit. This is the state of every environment that exists today.
    NotYetTheAppRole(String),
}

/// The PR-17 boot rule, as a pure function.
///
/// # THE STAGING PROBLEM, AND WHY THE PLAN'S OWN TWO SENTENCES CANNOT BOTH HOLD
///
/// PR-17's *Acceptance* line says the process "refuses if
/// `pg_class.relforcerowsecurity` is false on any protected table". Plan §9.2
/// step **11d** says: point `DATABASE_URL` at `epigraph_app`, "confirm the six
/// boot assertions and the session-GUC probe, **then run**" the migrations.
///
/// At the moment the assertions are confirmed the migrations have not run, so
/// `relforcerowsecurity` is false everywhere, the flat assertion refuses, and
/// step 11d can never reach "then run". A flat FORCE assertion **bricks the
/// rollout it exists to protect**. It also bricks the window between 077
/// (ENABLE) and 079 (FORCE), and it bricks the documented `NO FORCE` kill
/// switch, which is step 11d's own stated rollback.
///
/// [`AppState::assert_tenancy_triggers_armed`] already solved this class of
/// problem in this file, and says why in the strongest available words: "a flat
/// assertion would refuse to boot — turning the control that prevents the
/// outage into the outage." This function stages the same way.
///
/// # THE MARKER IS `current_user`, NOT A MIGRATION NUMBER
///
/// Two candidate markers were considered and rejected.
///
/// * **FORCE itself** repeats the bug PR-15 fixed. A policy filters every role
///   except the table owner and `BYPASSRLS` holders; `FORCE` only
///   *additionally* subjects the owner. `epigraph-db/src/pool.rs`'s
///   `MaintenancePrivilege::rls_active` was widened to
///   `(relrowsecurity OR relforcerowsecurity)` for exactly that reason, and
///   anything keyed on FORCE alone is disarmed in the two states it exists
///   for — the 077→079 window and the post-`NO FORCE` rollback.
/// * **`rls_active`** (either flag, the maintenance-side signal) arms the
///   moment 077 lands, which is BEFORE the credential split. It would refuse to
///   boot on every developer host and in CI, both of which connect as the
///   superuser `epigraph`, and it would do so to prevent a failure that cannot
///   occur there — a superuser bypasses every policy.
///
/// The signal that actually distinguishes "this deployment has performed the
/// §9.2 step 11d credential split" from "this is a dev box" is **the connecting
/// role itself**. `epigraph_app` is `NOLOGIN` with no password until an
/// operator issues an out-of-band `ALTER ROLE`, so `current_user` cannot be
/// `epigraph_app` by accident. Keying on it gives exactly the property the
/// three states demand:
///
/// | State | Behaviour |
/// |---|---|
/// | pre-077, any role | inert (plus the partial-FORCE check, which is vacuous) |
/// | 077→079 window as `epigraph_app` | `forced_count` is 0, so the FORCE check is inert; the canary check is live and passes |
/// | post-079 as `epigraph_app` | fully armed |
/// | post-`NO FORCE` rollback as `epigraph_app` | `forced_count` is 0 again; boots, still filtered by 077's policies |
/// | rollback that also reverts `DATABASE_URL` | not the app role, so WARN; **boots** |
///
/// # THE SOLE CALLER IS `bin/server.rs`, AND THE STAGING DESIGN RELIES ON IT
///
/// MEASURED: `assert_rls_posture` is called from exactly one place,
/// `crates/epigraph-api/src/bin/server.rs`'s boot sequence, alongside
/// `assert_tenancy_triggers_armed` and `warn_on_privileged_connection`.
/// `epigraph_api::build_app_for_tests` — which `epigraph-api/tests/common`'s
/// `spawn_app` uses, and through it roughly sixty integration binaries —
/// reaches none of them.
///
/// **THE RE-CHECK THIS PARAGRAPH ASKED FOR HAS BEEN RUN.** It used to say the
/// fixture "builds its pool with `PgPoolOptions::connect` and calls
/// `AppState::with_db` directly", and then instructed a future author to
/// re-check if a refactor ever made it run the boot sequence. Conversion shard
/// 4 made exactly that refactor: the fixture now builds through
/// `epigraph_db::ScopedPool::connect_with_options` and
/// [`AppState::with_scoped_pool`]. The CONCLUSION survives, for a different
/// reason than the one originally written — `with_scoped_pool` delegates to
/// [`AppState::with_db`] and runs no boot assertion, so the fixture still calls
/// none of `assert_rls_posture`, [`assert_tenancy_triggers_armed`] or
/// [`warn_on_privileged_connection`]. The staging argument holds; the mechanism
/// sentence it rested on does not, and is corrected here rather than left to
/// mislead the next reader who consults this doc to answer "does the test
/// fixture arm the RLS posture checks?".
///
/// That is why arming these refusals does not turn the test suite red, and it
/// is also why arming them is MORE dangerous rather than less: no gate in the
/// four-command CI sequence exercises this function's refusal branches. They are
/// covered instead by the pure unit tests over [`rls_verdict`] below, which is
/// the same split `epigraph_db::maintenance_verdict` uses and for the same
/// reason. If a future refactor makes `build_app_for_tests` actually invoke the
/// boot sequence, re-check the staging argument before assuming it still holds.
///
/// # THE ONE ACCEPTANCE ITEM THIS DELIBERATELY DOES NOT ARM
///
/// "Refuses if `current_user <> 'epigraph_app'`" is **kept as a WARN**, and
/// that is a considered deviation rather than an omission. Arming it makes the
/// marker its own trigger: every environment that has not yet done 11d — CI,
/// every developer host, and production today — would refuse to boot the moment
/// this code deploys, which is plan §9.2 step (i)'s failure mode exactly. Worse,
/// it would make §9.2's *documented* rollback ("`NO FORCE` + revert
/// `DATABASE_URL`", sub-minute, no data change) un-bootable, because reverting
/// the DSN is precisely what puts `current_user` back to the owner role. There
/// is no marker that separates "misconfigured" from "deliberately rolled back",
/// so the honest instrument is the one that is: the CANARY. A privileged
/// connection serving traffic is caught by `canary_visible` whenever the
/// deployment claims to be the app role, which is the harm the `current_user`
/// check was reaching for.
///
/// # THE PARTIAL-FORCE CHECK IS IDENTITY-INDEPENDENT
///
/// Zero FORCEd relations is a pre-079 or rolled-back database and is inert; all
/// of them is the armed state; **no strict subset is a state to serve in**. It
/// is a database behind this binary, one table's migration taken back with its
/// own undo file while this binary still lists the table, or a half-applied
/// `079-undo.sql`, and it means some protected tables are enforcing against
/// their owner and others are not. That refusal fires whatever role is
/// connecting, because the state is wrong for all of them. The remedies differ,
/// so the message names each: `epigraph-migrate` skips a version that
/// `_sqlx_migrations` records, and `079-undo.sql` un-FORCEs every table.
/// `docs/runbooks/079-undo.sql` loops the same array as `079_rls_force.sql` so
/// the rollback cannot create this state.
///
/// # Errors
/// `DbError::InvalidData` when a refusal fires. Each message names the fix.
#[cfg(feature = "db")]
pub fn rls_verdict(p: &RlsPosture) -> Result<RlsVerdict, epigraph_db::DbError> {
    let refuse = |reason: String| epigraph_db::DbError::InvalidData { reason };

    // Identity-independent: a half-applied FORCE, in either direction.
    if p.forced_count > 0 && p.forced_count < p.protected_count {
        return Err(refuse(format!(
            "refusing to serve: FORCE ROW LEVEL SECURITY is applied to {} of the {} protected \
             tables. This process does not serve on a strict subset: some protected tables \
             enforce against their owner and others do not. If migrations are missing, run \
             epigraph-migrate. If one table's migration was taken back with its own undo file \
             (docs/runbooks/<version>-undo.sql), epigraph-migrate does not bring it back while \
             _sqlx_migrations records it: serve with a binary older than that migration, or \
             apply the migration's file again by hand, in one transaction. Only to finish a \
             rollback of FORCE on EVERY table, run docs/runbooks/079-undo.sql. Then restart.",
            p.forced_count, p.protected_count
        )));
    }

    if p.current_user != EXPECTED_APP_ROLE {
        return Ok(RlsVerdict::NotYetTheAppRole(format!(
            "connecting as `{}`, not `{EXPECTED_APP_ROLE}`. The PR-17 posture refusals are \
             STAGED on the connecting role and are therefore inert here: a superuser bypasses \
             every policy, so nothing this process does is filtered. FORCE is applied to {} of \
             {} protected tables. Plan §9.2 week 11d is the credential split that arms them.",
            p.current_user, p.forced_count, p.protected_count
        )));
    }

    // ---- armed from here: this deployment has performed the 11d split ----

    if p.is_superuser {
        return Err(refuse(format!(
            "refusing to serve: connected as `{EXPECTED_APP_ROLE}` but `session_user` is a \
             SUPERUSER. A superuser holds implicit BYPASSRLS, so every policy migration 077 \
             installs is inert for this process and tenancy is enforced by nothing below the \
             repo layer. Fix with: ALTER ROLE {EXPECTED_APP_ROLE} NOSUPERUSER."
        )));
    }
    if p.has_bypassrls {
        return Err(refuse(format!(
            "refusing to serve: connected as `{EXPECTED_APP_ROLE}` but `session_user` carries \
             BYPASSRLS. Every row-level security policy is skipped for this process. Fix with: \
             ALTER ROLE {EXPECTED_APP_ROLE} NOBYPASSRLS."
        )));
    }
    if p.is_seed_member {
        return Err(refuse(format!(
            "refusing to serve: connected as `{EXPECTED_APP_ROLE}` but this connection is a \
             member of `epigraph_seed`, so migration 074's arm 4 STAMPS an undeclared write \
             ('public', <seed group>) instead of raising 23502. The escape hatch exists for \
             test fixtures, not for a serving process. Audit with: SELECT count(*) FROM claims \
             WHERE owner_group_id = '00000000-0000-0000-0000-00000000dead'. Fix with: REVOKE \
             epigraph_seed FROM {EXPECTED_APP_ROLE}."
        )));
    }
    if p.canary_exists && p.canary_visible > 0 {
        return Err(refuse(format!(
            "refusing to serve: the `rls_canary` row IS VISIBLE on this `{EXPECTED_APP_ROLE}` \
             connection. That table is FORCE'd with a bypass-only policy (migration 078), so a \
             visible row means the policy has been dropped or row security has been disabled — \
             row-level security is NOT protecting this database and every group-private row is \
             readable. Re-run epigraph-migrate and restart; if that does not clear it, revert \
             DATABASE_URL to the owner role while you investigate."
        )));
    }

    Ok(RlsVerdict::Armed)
}

/// The tenancy triggers **migration 070** installs, as `(relation, trigger)`.
///
/// Transcribed from `migrations/070_tenancy_write_path.sql`: arm (c)'s
/// 17-element `inheritors` array less the provenance table 354 dropped, plus `claims_require_tenancy` (arm a),
/// `edges_tenancy` (arm b) and `claims_propagate_tenancy` (arm d).
///
/// Required unconditionally by [`AppState::assert_tenancy_triggers_armed`],
/// because every database from 070 onward has them — including one sitting at
/// plan §9.2 step (i) with 074 not yet applied.
///
/// # ⚠ This list is 070's, not "every stamping trigger"
///
/// A later migration's trigger never goes in this tier or in
/// [`TENANCY_TRIGGERS_074`]: an entry in either one would refuse a database
/// that is legitimately behind (plan §9.2 step (i)). It gets its own tier,
/// gated on its own migration's marker, as [`TENANCY_TRIGGERS_210`] is.
///
/// The harvester tables' triggers (one of 070's, two of 074's, and the 089
/// and 173 tiers this list used to sit beside) are not listed: migration 354
/// dropped those tables. On a database below 354 they are no longer required.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_070: &[(&str, &str)] = &[
    ("claims", "claims_require_tenancy"),
    ("claims", "claims_propagate_tenancy"),
    ("edges", "edges_tenancy"),
    ("evidence", "evidence_inherit_tenancy"),
    ("triples", "triples_inherit_tenancy"),
    ("entity_mentions", "entity_mentions_inherit_tenancy"),
    ("claim_versions", "claim_versions_inherit_tenancy"),
    ("mass_functions", "mass_functions_inherit_tenancy"),
    ("ds_combined_beliefs", "ds_combined_beliefs_inherit_tenancy"),
    (
        "ds_bayesian_divergence",
        "ds_bayesian_divergence_inherit_tenancy",
    ),
    ("claim_frames", "claim_frames_inherit_tenancy"),
    ("challenges", "challenges_inherit_tenancy"),
    ("reasoning_traces", "reasoning_traces_inherit_tenancy"),
    ("experiment_triples", "experiment_triples_inherit_tenancy"),
    (
        "experiment_entity_mentions",
        "experiment_entity_mentions_inherit_tenancy",
    ),
    ("claim_clusters", "claim_clusters_inherit_tenancy"),
    (
        "claim_cluster_membership",
        "claim_cluster_membership_inherit_tenancy",
    ),
    (
        "claim_neighborhood_membership",
        "claim_neighborhood_membership_inherit_tenancy",
    ),
    (
        "claim_signature_revocations",
        "claim_signature_revocations_inherit_tenancy",
    ),
];

/// The tenancy triggers **migration 074** ADDS, as `(relation, trigger)`.
///
/// Transcribed from `migrations/074_tenancy_required.sql`: section 2's
/// 17 derived-table `*_require_tenancy` triggers (the same 17 relations as
/// 070's `inheritors`, on the BEFORE INSERT side), section 3's 6 roots, and
/// section 4's `claims_block_widening`, less the two on the harvester tables
/// 354 dropped (one derived, one root).
///
/// Required by [`AppState::assert_tenancy_triggers_armed`] **only when
/// `claims_block_widening` is present**, which is the marker that 074 ran.
/// See that function's doc for why a flat required set would refuse to boot at
/// plan §9.2 step (i) and cause the outage it exists to prevent.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_074: &[(&str, &str)] = &[
    ("claims", "claims_block_widening"),
    ("evidence", "evidence_require_tenancy"),
    ("triples", "triples_require_tenancy"),
    ("entity_mentions", "entity_mentions_require_tenancy"),
    ("claim_versions", "claim_versions_require_tenancy"),
    ("mass_functions", "mass_functions_require_tenancy"),
    ("ds_combined_beliefs", "ds_combined_beliefs_require_tenancy"),
    (
        "ds_bayesian_divergence",
        "ds_bayesian_divergence_require_tenancy",
    ),
    ("claim_frames", "claim_frames_require_tenancy"),
    ("challenges", "challenges_require_tenancy"),
    ("reasoning_traces", "reasoning_traces_require_tenancy"),
    ("experiment_triples", "experiment_triples_require_tenancy"),
    (
        "experiment_entity_mentions",
        "experiment_entity_mentions_require_tenancy",
    ),
    ("claim_clusters", "claim_clusters_require_tenancy"),
    (
        "claim_cluster_membership",
        "claim_cluster_membership_require_tenancy",
    ),
    (
        "claim_neighborhood_membership",
        "claim_neighborhood_membership_require_tenancy",
    ),
    (
        "claim_signature_revocations",
        "claim_signature_revocations_require_tenancy",
    ),
    ("frames", "frames_require_tenancy"),
    ("contexts", "contexts_require_tenancy"),
    ("perspectives", "perspectives_require_tenancy"),
    ("communities", "communities_require_tenancy"),
    ("recall_events", "recall_events_require_tenancy"),
];

/// The triggers **migration 210** (per-team Atlas maps) adds, as
/// `(relation, trigger)`: the require-tenancy root trigger of each of its three
/// tables, and the three staleness triggers on `claims`, `edges` and
/// `evidence`. A dropped or disabled staleness trigger is the silent case: a
/// claim, edge or evidence row leaves a team's or the public map's readable
/// set, no epoch moves, and a stored map that still holds it keeps reporting
/// itself current and departure-free.
///
/// Required **only when one of [`MIGRATION_210_MARKERS`] exists**: an
/// unconditional entry would refuse every database that has not reached 210.
/// The marker is a FUNCTION, not a trigger: a gate keyed on the trigger would
/// vanish with the very trigger whose absence it exists to catch.
///
/// Migration 452 replaces these triggers and drops the markers, so this tier
/// is live only on a database between the two; [`TENANCY_TRIGGERS_452`] takes
/// over.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_210: &[(&str, &str)] = &[
    ("atlas_map_epochs", "atlas_map_epochs_require_tenancy"),
    ("atlas_map_runs", "atlas_map_runs_require_tenancy"),
    ("atlas_map_levels", "atlas_map_levels_require_tenancy"),
    ("claims", "claims_atlas_map_stale"),
    ("edges", "edges_atlas_map_stale"),
    ("evidence", "evidence_atlas_map_stale"),
];

/// The markers that migration 210 has run and 452 has not: the three functions
/// 210's staleness triggers use. Its documented undo
/// (`docs/runbooks/210-undo.sql`) and 452 each drop all three.
#[cfg(feature = "db")]
const MIGRATION_210_MARKERS: &[&str] = &[
    "epigraph_atlas_map_bump",
    "epigraph_atlas_map_stale",
    "epigraph_atlas_map_stale_row",
];

/// The tenancy triggers **migration 240** (backlog 88cf603b) adds, as
/// `(relation, trigger)`: the stamp that gives a `behavioral_executions` run
/// its workflow's pair at INSERT, and the two triggers that re-stamp the runs
/// when their `workflows` row or flat workflow claim changes its pair. A
/// dropped follow trigger is the silent case: the runs of a narrowed workflow
/// stay readable to its old readers, and nothing errors.
///
/// Required **only when one of [`MIGRATION_240_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_240: &[(&str, &str)] = &[
    (
        "behavioral_executions",
        "behavioral_executions_inherit_tenancy",
    ),
    (
        "workflows",
        "workflows_behavioral_executions_inherit_tenancy",
    ),
    ("claims", "claims_behavioral_executions_inherit_tenancy"),
];

/// The markers that migration 240 has run: the three functions its triggers
/// use. Any one present means 240 ran; its documented undo
/// (`docs/runbooks/240-undo.sql`) drops all three.
#[cfg(feature = "db")]
const MIGRATION_240_MARKERS: &[&str] = &[
    "epigraph_behavioral_execution_inherit_tenancy",
    "epigraph_workflow_behavioral_executions_follow",
    "epigraph_claim_behavioral_executions_follow",
];

/// The tenancy triggers **migration 363** (backlog 1b2a760b) adds, as
/// `(relation, trigger)`: the stamp that gives a `workflow_outcome_reports`
/// row its workflow's pair (or the reporter's own, for a report from a caller
/// without authority over the workflow) at INSERT, and the trigger that
/// re-stamps the plan-tenanted reports when their `workflows` row changes its
/// pair. A dropped follow trigger is the silent case: the reports of a
/// narrowed plan stay readable to its old readers.
///
/// Required **only when one of [`MIGRATION_363_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_363: &[(&str, &str)] = &[
    (
        "workflow_outcome_reports",
        "workflow_outcome_reports_inherit_tenancy",
    ),
    (
        "workflows",
        "workflows_workflow_outcome_reports_inherit_tenancy",
    ),
];

/// The markers that migration 363 has run: the two functions its triggers
/// use. Any one present means 363 ran; its documented undo
/// (`docs/runbooks/363-undo.sql`) drops both.
#[cfg(feature = "db")]
const MIGRATION_363_MARKERS: &[&str] = &[
    "epigraph_workflow_outcome_report_inherit_tenancy",
    "epigraph_workflow_outcome_reports_follow",
];

/// The tenancy trigger **migration 368** (backlog 67befd57) adds, as
/// `(relation, trigger)`: the re-meet of a `workflows` row's own edges when
/// the row changes its pair. A dropped one is the silent case: a plan moved
/// to another group, or narrowed from public, keeps edges that name it
/// readable to its old readers, and nothing errors.
///
/// Required **only when [`MIGRATION_368_MARKERS`] exists**, for the reasons
/// [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_368: &[(&str, &str)] = &[("workflows", "workflows_edges_inherit_tenancy")];

/// The marker that migration 368 has run: its trigger's function. Its
/// documented undo (`docs/runbooks/368-undo.sql`) drops it with the trigger.
#[cfg(feature = "db")]
const MIGRATION_368_MARKERS: &[&str] = &["epigraph_workflow_edges_follow"];

/// The tenancy triggers **migration 420** (backlog 19eebcc5) adds to the
/// per-space vector store, as `(relation, trigger)`: the refusal of a row
/// that declares no tenancy, and the stamp of the claim's tenancy onto every
/// inserted row. A dropped inherit trigger is the silent case: a vector row
/// keeps the tenancy its writer declared rather than its claim's, and nothing
/// errors.
///
/// Required **only when [`MIGRATION_420_MARKERS`] exists**, for the reasons
/// [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_420: &[(&str, &str)] = &[
    ("claim_embeddings", "claim_embeddings_inherit_tenancy"),
    ("claim_embeddings", "claim_embeddings_require_tenancy"),
];

/// The marker that migration 420 has run: the row guard of its store. Its
/// documented undo (`docs/runbooks/420-undo.sql`) drops it with the table.
#[cfg(feature = "db")]
const MIGRATION_420_MARKERS: &[&str] = &["epigraph_claim_embedding_guard"];

/// The tenancy triggers **migration 421** (backlog 95c3f4fc) adds, as
/// `(relation, trigger)`: the stamp that gives a `provenance_log` row its
/// record's pair at INSERT (an orphan when the record does not exist), and
/// the six follow arms that re-stamp a record's rows when the record changes
/// its pair. A dropped stamp lets a row land with no tenancy (refused by the
/// NOT NULL columns, loud); a dropped follow arm is the silent case: the
/// provenance of a narrowed record, patch payloads included, stays readable
/// to its old readers, and nothing errors.
///
/// Required **only when one of [`MIGRATION_421_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_421: &[(&str, &str)] = &[
    ("provenance_log", "provenance_log_inherit_tenancy"),
    ("claims", "claims_provenance_log_inherit_tenancy"),
    ("evidence", "evidence_provenance_log_inherit_tenancy"),
    (
        "reasoning_traces",
        "reasoning_traces_provenance_log_inherit_tenancy",
    ),
    ("frames", "frames_provenance_log_inherit_tenancy"),
    ("edges", "edges_provenance_log_inherit_tenancy"),
    ("agents", "agents_provenance_log_inherit_tenancy"),
];

/// The markers that migration 421 has run: the two functions its triggers
/// use. Any one present means 421 ran; its documented undo
/// (`docs/runbooks/421-undo.sql`) drops both.
#[cfg(feature = "db")]
const MIGRATION_421_MARKERS: &[&str] = &[
    "epigraph_provenance_log_inherit_tenancy",
    "epigraph_provenance_log_follow",
];

/// The tenancy trigger **migration 457** (backlog 4e88eb1c) adds, as
/// `(relation, trigger)`: the AFTER INSERT trigger that records the tenancy a
/// `provenance_log` payload row was written under. Dropped, it errors nowhere:
/// rows written meanwhile have no recorded tenancy, which cannot be computed
/// later, so they stay behind when their record returns to their group.
///
/// Its name matches neither pattern of the boot probe, so the probe names it.
///
/// Required **only when one of [`MIGRATION_457_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_457: &[(&str, &str)] =
    &[("provenance_log", "provenance_log_record_written_tenancy")];

/// The marker that migration 457 has run: the function its trigger uses. Its
/// documented undo (`docs/runbooks/457-undo.sql`) drops both.
#[cfg(feature = "db")]
const MIGRATION_457_MARKERS: &[&str] = &["epigraph_provenance_log_record_written_tenancy"];

/// The tenancy triggers **migration 472** (backlog 75d6dd3c) adds, as
/// `(relation, trigger)`: the stamp that gives an `analyses` row the pair its
/// concluded claims decide, the follow that derives it again when one of them
/// changes its pair, and the follow of the ledger rows about it. A dropped
/// stamp is loud (the NOT NULL columns refuse the row); a dropped follow is the
/// silent case: the write-up of a narrowed conclusion stays readable to its old
/// readers, and nothing errors.
///
/// Required **only when one of [`MIGRATION_472_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_472: &[(&str, &str)] = &[
    ("analyses", "analyses_inherit_tenancy"),
    ("claims", "claims_analyses_inherit_tenancy"),
    ("analyses", "analyses_provenance_log_inherit_tenancy"),
];

/// The markers that migration 472 has run: the two functions it creates for
/// its triggers. Any one present means 472 ran; its documented undo
/// (`docs/runbooks/472-undo.sql`) drops both.
#[cfg(feature = "db")]
const MIGRATION_472_MARKERS: &[&str] = &[
    "epigraph_analysis_inherit_tenancy",
    "epigraph_claim_analyses_follow",
];

/// The tenancy trigger **migration 494** (backlog 4e639884) adds, as
/// `(relation, trigger)`: the follow that carries a run's pair to the ledger
/// rows of its revisions. Dropped, it errors nowhere: the revisions of a run
/// that changes its pair keep the old one.
///
/// Required **only when one of [`MIGRATION_494_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_494: &[(&str, &str)] =
    &[("experiments", "experiments_provenance_log_inherit_tenancy")];

/// The markers that migration 494 has run: the three functions it creates for
/// its guards (the follow trigger uses 421's function). Any one present means
/// 494 ran; its documented undo (`docs/runbooks/494-undo.sql`) drops them all.
#[cfg(feature = "db")]
const MIGRATION_494_MARKERS: &[&str] = &[
    "epigraph_run_guard",
    "epigraph_run_revision_guard",
    "epigraph_run_revision_recorded",
];

/// The tenancy triggers **migration 544** (backlog wave e9) adds, as
/// `(relation, trigger)`: a change of audience of a row that can be the end of a
/// link waits for the links being written to it, and an application session
/// makes no private link public. Dropped, each errors nowhere: a link can stay
/// readable to those its end no longer admits.
///
/// Required **only when one of [`MIGRATION_544_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_544: &[(&str, &str)] = &[
    ("agents", "zz_waits_for_links"),
    ("analyses", "zz_waits_for_links"),
    ("claims", "zz_waits_for_links"),
    ("communities", "zz_waits_for_links"),
    ("contexts", "zz_waits_for_links"),
    ("evidence", "zz_waits_for_links"),
    ("experiment_results", "zz_waits_for_links"),
    ("experiments", "zz_waits_for_links"),
    ("frames", "zz_waits_for_links"),
    ("papers", "zz_waits_for_links"),
    ("perspectives", "zz_waits_for_links"),
    ("workflows", "zz_waits_for_links"),
    ("experiments", "experiments_edges_follow"),
    ("experiment_results", "experiment_results_edges_follow"),
    ("analyses", "analyses_edges_follow"),
    ("edges", "edges_ends_exist"),
    ("edges", "edges_tenancy_no_widening"),
];

/// The markers that migration 544 has run: its functions. Its documented undo
/// (`docs/runbooks/544-undo.sql`) drops them with the triggers.
#[cfg(feature = "db")]
const MIGRATION_544_MARKERS: &[&str] = &[
    "epigraph_lock_edge_ends",
    "epigraph_audience_change_waits_for_links",
    "epigraph_edges_no_widening",
    "epigraph_follower_edges_follow",
];

/// The tenancy triggers **migration 426** (backlog 75d6dd3c) adds, as
/// `(relation, trigger)`: the stamps that give an `experiments` row its
/// hypothesis claim's pair and an `experiment_results` row its experiment's
/// at INSERT, and the two follows that re-stamp them when the parent changes
/// its pair. A dropped stamp lets a row land with no tenancy (refused by the
/// NOT NULL columns, loud); a dropped follow is the silent case: the protocol
/// and measurements of a narrowed hypothesis stay readable to its old
/// readers, and nothing errors.
///
/// Required **only when one of [`MIGRATION_426_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_426: &[(&str, &str)] = &[
    ("experiments", "experiments_inherit_tenancy"),
    ("experiment_results", "experiment_results_inherit_tenancy"),
    ("claims", "claims_experiments_inherit_tenancy"),
    (
        "experiments",
        "experiments_experiment_results_inherit_tenancy",
    ),
];

/// The markers that migration 426 has run: the four functions its triggers
/// use. Any one present means 426 ran; its documented undo
/// (`docs/runbooks/426-undo.sql`) drops all four.
#[cfg(feature = "db")]
const MIGRATION_426_MARKERS: &[&str] = &[
    "epigraph_experiment_inherit_tenancy",
    "epigraph_experiment_result_inherit_tenancy",
    "epigraph_claim_experiments_follow",
    "epigraph_experiment_results_follow",
];

/// The tenancy triggers **migration 449** (backlog 770e32e0) adds, as
/// `(relation, trigger)`: the stamp that gives an `evidence_embeddings` row
/// its evidence row's pair at INSERT, and the follow that re-stamps it when
/// the evidence row changes its pair. A dropped stamp leaves the pair its
/// writer declared; a dropped follow is the silent case: the vectors of
/// narrowed evidence stay readable to its old readers, and nothing errors.
///
/// Required **only when one of [`MIGRATION_449_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_449: &[(&str, &str)] = &[
    ("evidence_embeddings", "evidence_embeddings_inherit_tenancy"),
    ("evidence", "evidence_evidence_embeddings_inherit_tenancy"),
];

/// The markers that migration 449 has run: the two functions its tenancy
/// triggers use. Any one present means 449 ran; its documented undo
/// (`docs/runbooks/449-undo.sql`) drops both.
#[cfg(feature = "db")]
const MIGRATION_449_MARKERS: &[&str] = &[
    "epigraph_evidence_embedding_inherit_tenancy",
    "epigraph_evidence_embeddings_follow",
];

/// The triggers **migration 452** (backlog f5b980b5, the readable-set epochs)
/// leaves in place of 197's and 210's, as `(relation, trigger)`: the
/// require-tenancy root triggers of the epochs and of the two Atlas map
/// tables, the narrowing triggers on `claims` and `edges`, and the shift
/// triggers on `claims`, `edges` and `evidence`. A dropped or disabled one of
/// the last five is the silent case: a row leaves a readable set, no epoch
/// moves, and a stored aggregate that still counts it goes on being served.
///
/// Required **only when one of [`MIGRATION_452_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_452: &[(&str, &str)] = &[
    ("readable_set_epochs", "readable_set_epochs_require_tenancy"),
    ("atlas_map_runs", "atlas_map_runs_require_tenancy"),
    ("atlas_map_levels", "atlas_map_levels_require_tenancy"),
    ("claims", "claims_audience_narrowed"),
    ("edges", "edges_audience_narrowed"),
    ("claims", "claims_audience_shifted"),
    ("edges", "edges_audience_shifted"),
    ("evidence", "evidence_audience_shifted"),
];

/// The markers that migration 452 has run: the four functions its epoch
/// triggers use. Any one present means 452 ran; its documented undo
/// (`docs/runbooks/452-undo.sql`) drops all four.
#[cfg(feature = "db")]
const MIGRATION_452_MARKERS: &[&str] = &[
    "epigraph_readable_set_narrowed",
    "epigraph_readable_set_bump",
    "epigraph_readable_set_shifted",
    "epigraph_readable_set_shifted_row",
];

/// The triggers **migration 471** (backlog 915dc064) adds: the follow that
/// narrows or moves a resolution claim with the claims it names, the guard that
/// refuses to make it wider than they are, the one that takes its words when a
/// claim it names is sealed, and the two that keep the record true when a
/// resolution would be retired or a challenge is withdrawn. Dropping any is
/// silent: the words of a decision about a narrowed or sealed claim stay
/// readable, or a settled challenge shows an answer nobody stands by, and
/// nothing errors.
///
/// Required **only when one of [`MIGRATION_471_MARKERS`] exists**, for the
/// reasons [`TENANCY_TRIGGERS_210`] gives.
#[cfg(feature = "db")]
const TENANCY_TRIGGERS_471: &[(&str, &str)] = &[
    ("claims", "claims_resolutions_follow"),
    ("claims", "claims_resolution_width_guard"),
    ("claims", "claims_resolution_not_retired"),
    ("challenges", "challenges_resolution_withdrawn"),
    ("claim_encryption", "claim_encryption_scrubs_resolutions"),
];

/// The markers that migration 471 has run: the functions of its triggers. Its
/// documented undo (`docs/runbooks/471-undo.sql`) drops them all.
#[cfg(feature = "db")]
const MIGRATION_471_MARKERS: &[&str] = &[
    "epigraph_claim_resolutions_follow",
    "epigraph_claim_resolution_width_guard",
    "epigraph_claim_resolution_not_retired",
    "epigraph_resolution_challenge_withdrawn",
    "epigraph_resolution_scrub",
];

impl AppState {
    /// Create new application state with the given configuration (no database)
    #[cfg(not(feature = "db"))]
    pub fn new(config: ApiConfig) -> Self {
        Self {
            config,
            propagation_orchestrator: Arc::new(RwLock::new(PropagationOrchestrator::new())),
            propagator: DatabasePropagator::with_defaults(),
            rate_limiter: None,
            address_rate_limiter: None,
            audit_log: Arc::new(InMemorySecurityAuditLog::new()),
            embedding_service: None,
            embedding_provider: None,
            challenge_service: Arc::new(ChallengeService::new()),
            claim_store: Arc::new(RwLock::new(HashMap::new())),
            event_bus: Arc::new(EventBus::new(1000)),
            started_at: Instant::now(),
            webhook_store: Arc::new(RwLock::new(HashMap::new())),
            webhook_egress: epigraph_jobs::egress::EgressGuard::system(),
            jwt_config: Self::default_jwt_config(),
            providers: Arc::new(ProviderRegistry::empty()),
            oauth_redirect_origins: crate::oauth::redirect::RedirectOrigins::default(),
            assertion_v1: crate::oauth::assertion::AssertionV1Policy::Accept,
            llm_provider: crate::llm_provider::LlmProviderSetting::default(),
        }
    }

    /// Create application state with a lazy DB pool from `DATABASE_URL`.
    ///
    /// The pool connects on first use, so this remains synchronous.
    /// Panics if `DATABASE_URL` is not set.
    #[cfg(feature = "db")]
    pub fn new(config: ApiConfig) -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set when db feature is enabled");
        let db_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect_lazy(&database_url)
            .expect("Failed to create lazy DB pool from DATABASE_URL");
        Self::with_db(db_pool, config)
    }

    /// Create new application state with database pool and configuration
    #[cfg(feature = "db")]
    pub fn with_db(db_pool: PgPool, config: ApiConfig) -> Self {
        Self {
            #[cfg(feature = "db")]
            ingest_walks: ingest_walks_for(&db_pool),
            db_pool,
            scoped: None,
            #[cfg(feature = "db")]
            admin_cascade: false,
            #[cfg(feature = "db")]
            run_tokens: epigraph_db::RunTokens::Off,
            #[cfg(feature = "db")]
            run_token_models: crate::oauth::run_token::RunTokenModels::default(),
            #[cfg(feature = "db")]
            legacy_redirect_uri: None,
            #[cfg(feature = "db")]
            token_exchange_audiences: crate::oauth::token_exchange::TokenExchangeAudiences::default(
            ),
            bp_apply: BpApply::Off,
            bp_runs: Arc::new(tokio::sync::Semaphore::new(BP_MAX_CONCURRENT_DEFAULT)),
            compound_write_guard: epigraph_engine::belief_modes::current().compound_write_guard(),
            contradict_compound_guard: epigraph_engine::belief_modes::current()
                .contradict_compound_guard(),
            guest_reads: GuestReads::Off,
            explorer_base: None,
            guest_rate_limiter: None,
            config,
            propagation_orchestrator: Arc::new(RwLock::new(PropagationOrchestrator::new())),
            propagator: DatabasePropagator::with_defaults(),
            rate_limiter: None,
            address_rate_limiter: None,
            audit_log: Arc::new(InMemorySecurityAuditLog::new()),
            embedding_service: None,
            embedding_provider: None,
            challenge_service: Arc::new(ChallengeService::new()),
            claim_store: Arc::new(RwLock::new(HashMap::new())),
            event_bus: Arc::new(EventBus::new(1000)),
            started_at: Instant::now(),
            webhook_store: Arc::new(RwLock::new(HashMap::new())),
            webhook_egress: epigraph_jobs::egress::EgressGuard::system(),
            jwt_config: Self::default_jwt_config(),
            search_cursor_key: crate::routes::search::SearchCursorKey::random(),
            providers: Arc::new(ProviderRegistry::empty()),
            oauth_redirect_origins: crate::oauth::redirect::RedirectOrigins::default(),
            assertion_v1: crate::oauth::assertion::AssertionV1Policy::Accept,
            llm_provider: crate::llm_provider::LlmProviderSetting::default(),
            entity_type_cache: Arc::new(std::sync::RwLock::new(HashMap::new())),
            admin_scope_arming: Arc::new(epigraph_db::AdminScopeArmingCache::default()),
            passkeys: None,
            edge_signer: None,
        }
    }

    /// Create application state from a [`epigraph_db::ScopedPool`].
    ///
    /// The only constructor that can populate [`Self::scoped`], and therefore
    /// the only one after which [`Self::maintenance_viewer`] can succeed.
    /// `bin/server.rs` uses it; it keeps the inner `PgPool` in `db_pool` so no
    /// existing handler changes shape.
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_scoped_pool(scoped: epigraph_db::ScopedPool, config: ApiConfig) -> Self {
        let db_pool = scoped.inner().clone();
        let mut st = Self::with_db(db_pool, config);
        st.scoped = Some(scoped);
        st
    }

    /// Enable (or not) the administrative cascade; see [`Self::admin_cascade`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_admin_cascade(mut self, enabled: bool) -> Self {
        self.admin_cascade = enabled;
        self
    }

    /// Set the token-exchange audiences; see [`Self::token_exchange_audiences`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_token_exchange_audiences(
        mut self,
        audiences: crate::oauth::token_exchange::TokenExchangeAudiences,
    ) -> Self {
        self.token_exchange_audiences = audiences;
        self
    }

    /// Set the delegated run-token switch; see [`Self::run_tokens`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_run_tokens(mut self, run_tokens: epigraph_db::RunTokens) -> Self {
        self.run_tokens = run_tokens;
        self
    }

    /// Set the models the run-token grant may mint for; see
    /// [`Self::run_token_models`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_run_token_models(
        mut self,
        models: crate::oauth::run_token::RunTokenModels,
    ) -> Self {
        self.run_token_models = models;
        self
    }

    /// Set the browser OAuth flow's legacy redirect-URI fallback; see
    /// [`Self::legacy_redirect_uri`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_legacy_redirect_uri(mut self, uri: Option<String>) -> Self {
        self.legacy_redirect_uri = uri;
        self
    }

    /// Set the BP-apply switch; see [`Self::bp_apply`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_bp_apply(mut self, bp_apply: BpApply) -> Self {
        self.bp_apply = bp_apply;
        self
    }

    /// Set how many `POST /api/v1/bp/propagate` runs may be in flight at
    /// once; see [`Self::bp_runs`]. `0` refuses every run.
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_bp_max_concurrent(mut self, limit: usize) -> Self {
        self.bp_runs = bp_runs_semaphore(limit);
        self
    }

    /// Set what a textless BBA write aimed at a compound does; see
    /// [`Self::compound_write_guard`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_compound_write_guard(
        mut self,
        guard: epigraph_engine::belief_modes::CompoundWriteGuard,
    ) -> Self {
        self.compound_write_guard = guard;
        self
    }

    /// Set what a `contradicts` / `refutes` edge onto an undecomposed
    /// compound-looking target does; see [`Self::contradict_compound_guard`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_contradict_compound_guard(
        mut self,
        guard: epigraph_engine::belief_modes::ContradictCompoundGuard,
    ) -> Self {
        self.contradict_compound_guard = guard;
        self
    }

    /// Set the guest-reads switch; see [`Self::guest_reads`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_guest_reads(mut self, guest_reads: GuestReads) -> Self {
        self.guest_reads = guest_reads;
        self
    }

    /// Set the Explorer's address; see [`Self::explorer_base`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_explorer_base(
        mut self,
        explorer_base: Option<epigraph_engine::export::prov::RecordIriBase>,
    ) -> Self {
        self.explorer_base = explorer_base;
        self
    }

    /// Set the guest reads' own limiter; see [`Self::guest_rate_limiter`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_guest_rate_limiter(mut self, limiter: AgentRateLimiter) -> Self {
        self.guest_rate_limiter = Some(limiter);
        self
    }

    /// The maintenance session the administrative cascade runs on (migration
    /// 117): the privileged connection and its bypass viewer.
    ///
    /// Not a content read on a caller's behalf. The caller's act has already
    /// committed on its own stamped transaction; what remains re-points and
    /// invalidates rows OTHER writers own, which the operator decided is an
    /// administrative function, run with the server's authority and audited in
    /// `security_events` under the caller's name.
    /// `SystemReason::BeliefRecomputation` is the reason: the cascade is belief
    /// invalidation and re-derivation, and the reason set only shrinks.
    ///
    /// # Errors
    /// A human-readable reason the cascade is deferred: not configured
    /// ([`Self::admin_cascade`] is false), the lease could not be minted, or the
    /// leased connection cannot bypass row security.
    #[cfg(feature = "db")]
    pub async fn admin_cascade_session(
        &self,
    ) -> Result<epigraph_db::MaintenanceSession<'_>, String> {
        if !self.admin_cascade {
            return Err(epigraph_engine::admin_cascade::REASON_NOT_CONFIGURED.to_string());
        }
        let mut session = self
            .maintenance_viewer(epigraph_db::visibility::SystemReason::BeliefRecomputation)
            .await
            .map_err(|e| {
                format!(
                    "the administrative (maintenance) connection could not be acquired, so the \
                     cascade is deferred: {e}"
                )
            })?;
        session.assert_privileged().await.map_err(|e| {
            format!(
                "the administrative (maintenance) connection cannot bypass row security, so the \
                 cascade is deferred: {e}"
            )
        })?;
        Ok(session)
    }

    /// A bypass viewer plus the maintenance connection it is inseparable from.
    ///
    /// This lives in `state.rs` and NOT under `routes/` on purpose:
    /// `crates/epigraph-api/tests/no_bypass_in_handlers.rs` (PR-03) fails the
    /// build on the literals `Viewer::system(` or `MaintenanceLease` anywhere
    /// under `crates/epigraph-api/src/routes/`. That lint is right — a bypass
    /// inside a request handler is the bug it exists to prevent — and the three
    /// genuine maintenance routes (`find_claims_needing_embeddings` is the one
    /// PR-06 converts) reach their bypass through here instead, where a reviewer
    /// looking for "who can bypass" will actually find it.
    ///
    /// Returns one [`epigraph_db::MaintenanceSession`] owning the privileged
    /// connection and the bypass viewer together: the viewer comes out only as
    /// `&Viewer`, so a call site that drops the connection and goes on using the
    /// viewer is now a borrow error rather than a review item. A previous
    /// revision of this sentence called that only the ACCIDENTAL half of
    /// `D-PR17-maintenance-lease-coupling-is-a-convention`, the deliberate half
    /// being open because `Viewer` was `Clone`. It is no longer `Clone`, so
    /// both halves are closed for the viewer this session owns — see
    /// [`epigraph_db::MaintenanceSession`]. The mint is
    /// `ScopedPool::maintenance_session`, shared with the CLI and MCP wrappers.
    ///
    /// The remaining discipline is one the type cannot express: from PR-15 on
    /// the statements must also RUN on that connection. A caller that holds the
    /// session and then queries `db_pool` gets a bypass viewer on an
    /// unprivileged connection — an empty result and a 200.
    /// `routes/claims.rs::find_claims_needing_embeddings` is the one call site
    /// and it takes both halves from [`epigraph_db::MaintenanceSession::split`].
    /// That residual is `D-PR17-hybrid-shape-lint`, which is a lint's job rather
    /// than a lifetime's.
    ///
    /// # Errors
    /// `DbError::InvalidData` when this `AppState` was not built from a
    /// `ScopedPool` (see [`Self::scoped`]); `DbError::ConnectionFailed` on the
    /// acquire.
    #[cfg(feature = "db")]
    pub async fn maintenance_viewer(
        &self,
        reason: epigraph_db::visibility::SystemReason,
    ) -> Result<epigraph_db::MaintenanceSession<'_>, MaintenanceViewerError> {
        let scoped = self
            .scoped
            .as_ref()
            .ok_or_else(|| epigraph_db::DbError::InvalidData {
                reason: "AppState was not built from a ScopedPool, so no maintenance \
                         lease can be minted; use AppState::with_scoped_pool"
                    .to_string(),
            })?;
        // Operator decision D9 (batch W12a): with no maintenance pool attached
        // -- every real `server`, which builds none -- `maintenance_session`
        // would lease from the APPLICATION pool. On a superuser application DSN
        // (any deployment before its app-role move) that is a bypass that keeps
        // serving a maintenance surface D9 removed; on the application role it is a
        // bypass viewer on a filtered connection, the empty-200 shape. So the
        // gate comes first, and the routes answer 501 MOVED. The mirror of
        // `epigraph-mcp/src/maintenance.rs::maintenance_viewer`'s first check.
        // `ScopedPool` itself no longer falls back either (backlog e27ad9b6:
        // it refuses with `MaintenancePoolNotAttached`); this gate stays so the
        // answer is the 501 MOVED the routes document, not a 500.
        if !scoped.has_maintenance_pool() {
            return Err(MaintenanceViewerError::NotServed);
        }
        Ok(scoped.maintenance_session(reason).await?)
    }

    /// Whether this process serves the MAINTENANCE surface at all: a
    /// maintenance pool is attached. Never true for `bin/server.rs` under
    /// operator decision D9 (it builds none); a test harness that attaches one
    /// exercises the handlers behind the gate. The same condition
    /// [`Self::maintenance_viewer`] refuses on.
    #[cfg(feature = "db")]
    #[must_use]
    pub fn serves_maintenance_surface(&self) -> bool {
        self.scoped
            .as_ref()
            .is_some_and(epigraph_db::ScopedPool::has_maintenance_pool)
    }

    /// A connection stamped with `viewer`'s tenancy context, in whichever form
    /// the deployment's [`epigraph_db::SessionGucMode`] requires.
    ///
    /// The read-side twin of [`Self::maintenance_viewer`], and the entry point
    /// the request path converts onto: a handler that has a `Viewer` (from
    /// `ViewerExtractor`) hands it here and gets back something it can `&mut *`
    /// into the repo layer, instead of reaching for the raw `db_pool`.
    ///
    /// # It REFUSES rather than falling back to `db_pool`, and that is the point
    ///
    /// [`Self::scoped`] is an `Option`, and of the thirteen `AppState`
    /// constructors exactly one — [`Self::with_scoped_pool`], which
    /// `bin/server.rs` calls — populates it. Every other constructor, including
    /// the ones the test suite builds state through, leaves it `None`.
    ///
    /// So a version of this that fell back to `self.db_pool` when `scoped` is
    /// `None` would pass every test in the workspace *and be inert in
    /// production*: the fallback would be the only branch fixtures ever take,
    /// the stamped branch the only one the server ever takes, and no test could
    /// tell a correctly plumbed request from an unstamped one. That is the same
    /// "the control exists only under test" defect the `ScopedPool` module doc
    /// exists to prevent, and under FORCE it degrades from inert to invisible:
    /// an unstamped connection makes the RLS policy and the in-query predicate
    /// disagree, and rows go missing from their own owners with a 200.
    ///
    /// Refusing instead means a process that did not build a `ScopedPool`
    /// cannot serve a scoped read at all — loudly, at the first request, rather
    /// than silently at step 11d.
    ///
    /// # Errors
    /// * `DbError::InvalidData` when this `AppState` was not built from a
    ///   `ScopedPool`, or when `viewer` is a bypass viewer — a bypass belongs on
    ///   [`Self::maintenance_viewer`], because on an application connection it
    ///   emits no predicate and is still filtered, so it reads zero rows.
    /// * `DbError::ConnectionFailed` / `DbError::QueryFailed` on the acquire or
    ///   the stamp.
    #[cfg(feature = "db")]
    pub async fn read_as(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
    ) -> Result<epigraph_db::ScopedRead<'_>, epigraph_db::DbError> {
        let scoped = self
            .scoped
            .as_ref()
            .ok_or_else(|| epigraph_db::DbError::InvalidData {
                reason: "AppState was not built from a ScopedPool, so this read cannot be \
                         stamped with the viewer's tenancy context. Refusing rather than \
                         falling back to the raw pool: an unstamped connection makes the RLS \
                         policy and the in-query predicate disagree, which hides rows from \
                         their own owners without an error. Use AppState::with_scoped_pool."
                    .to_string(),
            })?;
        scoped.read_as(viewer).await
    }

    /// Begin ONE transaction stamped with `viewer`'s tenancy context, for a
    /// handler's writes.
    ///
    /// The write-side twin of [`Self::read_as`], and it refuses for the same
    /// reason: a fallback to `db_pool` would be an UNSTAMPED write, which on a
    /// schema without the orphan `*_privacy` policies is refused for every
    /// caller (`claims_tenancy`'s `WITH CHECK` sees an empty writable set) and
    /// on one with them is admitted for every caller. Neither is an
    /// authorization decision. Stamped, the database decides by the row's owner
    /// group and the caller's writable set; a refusal is `42501`
    /// ([`crate::errors::is_insufficient_privilege`]), and nothing commits.
    ///
    /// `handler` names the call site in the log line.
    ///
    /// # Errors
    /// `ApiError::InternalError` when this `AppState` was not built from a
    /// `ScopedPool`, or when `BEGIN` / the stamp fails.
    #[cfg(feature = "db")]
    pub async fn write_as(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
        handler: &'static str,
    ) -> Result<epigraph_db::ScopedTx<'_>, crate::errors::ApiError> {
        let scoped = self.scoped.as_ref().ok_or_else(|| {
            tracing::error!(
                target: "tenancy.scoped_write",
                handler,
                "write refused: this process was not built from a ScopedPool"
            );
            crate::errors::ApiError::InternalError {
                message: "Failed to acquire a scoped transaction".to_string(),
            }
        })?;
        scoped.begin_as(viewer).await.map_err(|e| {
            // An elevated request asking to write is a DENIAL, not a fault.
            if matches!(e, epigraph_db::DbError::ElevatedReadOnly) {
                tracing::info!(
                    target: "tenancy.scoped_write",
                    handler,
                    "write refused: the request is elevated (read-only)"
                );
                return crate::errors::ApiError::from(e);
            }
            tracing::error!(
                target: "tenancy.scoped_write",
                error = %e,
                handler,
                "could not begin a viewer-stamped transaction"
            );
            crate::errors::ApiError::InternalError {
                message: "Failed to acquire a scoped transaction".to_string(),
            }
        })
    }

    /// Begin the ONE transaction a claim-writing handler writes its claim on,
    /// stamped with the request's `viewer` so that migration 122's claims
    /// trigger binds the principal the request AUTHENTICATED, not only the
    /// author its body names.
    ///
    /// # Why this may fall back when [`Self::write_as`] refuses to
    ///
    /// Every server process is built through [`Self::with_scoped_pool`], so on
    /// a server this is exactly `write_as`. The fallback to a plain
    /// transaction on `db_pool` exists for the test-built states (no
    /// `ScopedPool`) that the create-claim, packet and hypothesis suites drive
    /// these handlers through. `write_as`'s objection to a fallback is that
    /// an unstamped write would then pass every test and fail open in
    /// production. That no longer holds for a CLAIM write: once the database
    /// is armed, migration 122 refuses a claim written by an unstamped
    /// application session (`OPL01`), so a process that somehow reached this
    /// branch in production fails closed, loudly. The stamped branch is the
    /// one the app-role suites (`claim_routes_bind_the_caller.rs`) measure.
    ///
    /// # Errors
    /// `ApiError::InternalError` when `BEGIN` or the stamp fails.
    #[cfg(feature = "db")]
    pub async fn begin_claim_write(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
        handler: &'static str,
    ) -> Result<ClaimWriteTx<'_>, crate::errors::ApiError> {
        // Refused BEFORE the branch, so the unscoped fallback below cannot
        // become a way for an elevated request to write.
        if viewer.is_elevated() {
            return Err(epigraph_db::DbError::ElevatedReadOnly.into());
        }
        if self.scoped.is_some() {
            return Ok(ClaimWriteTx::Stamped(self.write_as(viewer, handler).await?));
        }
        let tx = self.db_pool.begin().await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_write",
                error = %e,
                handler,
                "could not begin a claim-write transaction"
            );
            crate::errors::ApiError::InternalError {
                message: "Failed to begin transaction".to_string(),
            }
        })?;
        Ok(ClaimWriteTx::Unscoped(tx))
    }

    /// The backstop behind [`Self::storing_embedding_service`]: a store helper
    /// refuses a vector from a provider that does not own the column, whatever
    /// its caller generated it with.
    #[cfg(feature = "db")]
    fn refuse_non_owning_provider(&self) -> Result<(), String> {
        match self.embedding_provider {
            Some(provider) if !provider.may_restore_claim_embeddings() => Err(format!(
                "this process's embedding provider is {}, which does not own the stored \
                 vector columns; nothing was stored",
                provider.as_str()
            )),
            _ => Ok(()),
        }
    }

    /// Store a claim's embedding after the claim's own write committed, on the
    /// SAME authority that wrote it: a [`Self::begin_claim_write`] transaction
    /// stamped with the request's `viewer`.
    ///
    /// # Why not `db_pool`
    ///
    /// An `UPDATE claims SET embedding` on the unstamped pool carries no
    /// writable set. Migration 077's `claims_tenancy` lets that session SEE a
    /// public row (`USING … visibility = 'public'`) and then refuses the new
    /// row (`WITH CHECK owner_group_id = ANY(epigraph_writable_groups())`, an
    /// empty set): "new row violates row-level security policy for table
    /// \"claims\"". The claim-write routes swallowed that refusal by design (a
    /// failed embed must not unwind a committed claim), so they answered 2xx
    /// and left the claim with no vector, invisible to dense recall. The
    /// viewer that just passed the INSERT's `WITH CHECK` passes the UPDATE's.
    ///
    /// # Why `store_embedding_if_unsealed`
    ///
    /// The provider round trip sits between the commit and this store, and a
    /// claim can be sealed or superseded inside that window. The repository
    /// call takes the row lock first, re-checks `claim_encryption` and
    /// `is_current`, and splices the viewer's `{WRITABLE:c}` predicate so the
    /// statement's qual agrees with the stamp. The caller generates the vector
    /// BEFORE calling this, so no transaction is held across the provider call.
    ///
    /// # The unscoped fallback fails closed
    ///
    /// `begin_claim_write` falls back to a plain `db_pool` transaction only for
    /// a test-built state with no `ScopedPool`. A production process without
    /// one would run this UPDATE unstamped, which `claims_tenancy` refuses:
    /// the vector is not stored and the caller logs why. Nothing is admitted.
    ///
    /// # Returns
    ///
    /// `Ok(true)` when the vector landed. `Ok(false)` when the statement ran and
    /// matched no row (claim missing, sealed, superseded, or not writable by
    /// `viewer`). `Err` names a failed begin/stamp, statement, or commit.
    #[cfg(feature = "db")]
    pub async fn store_claim_embedding_as(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
        claim_id: Uuid,
        embedding_pgvector: &str,
        handler: &'static str,
    ) -> Result<bool, String> {
        self.refuse_non_owning_provider()?;
        let mut tx = self
            .begin_claim_write(viewer, handler)
            .await
            .map_err(|e| format!("could not begin a viewer-stamped transaction: {e:?}"))?;
        let stored = epigraph_db::ClaimRepository::store_embedding_if_unsealed(
            &mut tx,
            viewer,
            claim_id,
            embedding_pgvector,
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.commit()
            .await
            .map_err(|e| format!("the embedding UPDATE ran but could not commit: {e}"))?;
        Ok(stored)
    }

    /// Generate `text`'s embedding and store it on `claim_id` through
    /// [`Self::store_claim_embedding_as`], for a write path whose claim has
    /// already committed. Best-effort by contract (CLAUDE.md "Embedding
    /// policy"): every failure is warned and reported as `false`, never
    /// returned, because a failed embed must not unwind a committed claim.
    ///
    /// `false` also when no embedding service is configured, or when its
    /// provider does not own `claims.embedding`.
    #[cfg(feature = "db")]
    pub async fn embed_claim_as(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
        claim_id: Uuid,
        text: &str,
        handler: &'static str,
    ) -> bool {
        // The storing accessor (backlog 211bd623): a non-owning provider makes
        // no provider call, where `store_claim_embedding_as` would refuse its
        // vector anyway.
        let Some(embedder) = self.storing_embedding_service() else {
            tracing::debug!(claim_id = %claim_id, handler, "no embedding service that may store claim vectors; skipping embed");
            return false;
        };
        let embedding = match embedder.generate(text).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(claim_id = %claim_id, handler, error = %e, "embedding generation failed (claim still stored)");
                return false;
            }
        };
        let pgvec = epigraph_db::pgvector_literal(&embedding);
        match self
            .store_claim_embedding_as(viewer, claim_id, &pgvec, handler)
            .await
        {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!(claim_id = %claim_id, handler, "embedding matched no row (claim missing, sealed, superseded, or not writable by the caller); no vector stored");
                false
            }
            Err(e) => {
                tracing::warn!(claim_id = %claim_id, handler, error = %e, "embedding not stored (claim still stored)");
                false
            }
        }
    }

    /// Store an evidence row's embedding after the packet that inserted it
    /// committed, on a [`Self::begin_claim_write`] transaction stamped with the
    /// same `viewer`. The evidence twin of [`Self::store_claim_embedding_as`],
    /// for the same reason: `evidence` carries the same generic tenancy policy
    /// as `claims`, so the unstamped UPDATE is refused by its `WITH CHECK`.
    /// Stored through `EvidenceRepository::store_embedding_as`, which splices
    /// the viewer's `{WRITABLE:e}` predicate and skips a sealed row.
    ///
    /// # Returns
    ///
    /// `Ok(true)` when a row was updated, `Ok(false)` when none matched, `Err`
    /// on a failed begin/stamp, statement, or commit.
    #[cfg(feature = "db")]
    pub async fn store_evidence_embedding_as(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
        evidence_id: Uuid,
        embedding_pgvector: &str,
        handler: &'static str,
    ) -> Result<bool, String> {
        self.refuse_non_owning_provider()?;
        let mut tx = self
            .begin_claim_write(viewer, handler)
            .await
            .map_err(|e| format!("could not begin a viewer-stamped transaction: {e:?}"))?;
        let stored = epigraph_db::EvidenceRepository::store_embedding_as(
            &mut tx,
            viewer,
            epigraph_core::EvidenceId::from_uuid(evidence_id),
            embedding_pgvector,
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.commit()
            .await
            .map_err(|e| format!("the embedding UPDATE ran but could not commit: {e}"))?;
        Ok(stored)
    }

    /// Create new application state with custom propagation configuration
    #[cfg(not(feature = "db"))]
    pub fn with_propagation_config(
        config: ApiConfig,
        propagation_config: PropagationConfig,
    ) -> Self {
        Self {
            config,
            propagation_orchestrator: Arc::new(RwLock::new(PropagationOrchestrator::new())),
            propagator: DatabasePropagator::new(propagation_config),
            rate_limiter: None,
            address_rate_limiter: None,
            audit_log: Arc::new(InMemorySecurityAuditLog::new()),
            embedding_service: None,
            embedding_provider: None,
            challenge_service: Arc::new(ChallengeService::new()),
            claim_store: Arc::new(RwLock::new(HashMap::new())),
            event_bus: Arc::new(EventBus::new(1000)),
            started_at: Instant::now(),
            webhook_store: Arc::new(RwLock::new(HashMap::new())),
            webhook_egress: epigraph_jobs::egress::EgressGuard::system(),
            jwt_config: Self::default_jwt_config(),
            providers: Arc::new(ProviderRegistry::empty()),
            oauth_redirect_origins: crate::oauth::redirect::RedirectOrigins::default(),
            assertion_v1: crate::oauth::assertion::AssertionV1Policy::Accept,
            llm_provider: crate::llm_provider::LlmProviderSetting::default(),
        }
    }

    /// Create new application state with database pool and custom propagation configuration
    #[cfg(feature = "db")]
    pub fn with_db_and_propagation_config(
        db_pool: PgPool,
        config: ApiConfig,
        propagation_config: PropagationConfig,
    ) -> Self {
        Self {
            #[cfg(feature = "db")]
            ingest_walks: ingest_walks_for(&db_pool),
            db_pool,
            scoped: None,
            #[cfg(feature = "db")]
            admin_cascade: false,
            #[cfg(feature = "db")]
            run_tokens: epigraph_db::RunTokens::Off,
            #[cfg(feature = "db")]
            run_token_models: crate::oauth::run_token::RunTokenModels::default(),
            #[cfg(feature = "db")]
            legacy_redirect_uri: None,
            #[cfg(feature = "db")]
            token_exchange_audiences: crate::oauth::token_exchange::TokenExchangeAudiences::default(
            ),
            bp_apply: BpApply::Off,
            bp_runs: Arc::new(tokio::sync::Semaphore::new(BP_MAX_CONCURRENT_DEFAULT)),
            compound_write_guard: epigraph_engine::belief_modes::current().compound_write_guard(),
            contradict_compound_guard: epigraph_engine::belief_modes::current()
                .contradict_compound_guard(),
            guest_reads: GuestReads::Off,
            explorer_base: None,
            guest_rate_limiter: None,
            config,
            propagation_orchestrator: Arc::new(RwLock::new(PropagationOrchestrator::new())),
            propagator: DatabasePropagator::new(propagation_config),
            rate_limiter: None,
            address_rate_limiter: None,
            audit_log: Arc::new(InMemorySecurityAuditLog::new()),
            embedding_service: None,
            embedding_provider: None,
            challenge_service: Arc::new(ChallengeService::new()),
            claim_store: Arc::new(RwLock::new(HashMap::new())),
            event_bus: Arc::new(EventBus::new(1000)),
            started_at: Instant::now(),
            webhook_store: Arc::new(RwLock::new(HashMap::new())),
            webhook_egress: epigraph_jobs::egress::EgressGuard::system(),
            jwt_config: Self::default_jwt_config(),
            search_cursor_key: crate::routes::search::SearchCursorKey::random(),
            providers: Arc::new(ProviderRegistry::empty()),
            oauth_redirect_origins: crate::oauth::redirect::RedirectOrigins::default(),
            assertion_v1: crate::oauth::assertion::AssertionV1Policy::Accept,
            llm_provider: crate::llm_provider::LlmProviderSetting::default(),
            entity_type_cache: Arc::new(std::sync::RwLock::new(HashMap::new())),
            admin_scope_arming: Arc::new(epigraph_db::AdminScopeArmingCache::default()),
            passkeys: None,
            edge_signer: None,
        }
    }

    /// Default JWT config from the environment
    /// ([`epigraph_auth::JwtConfig::from_kernel_env`]): EdDSA when
    /// `EPIGRAPH_JWT_SIGNING_KEY` is set (with `EPIGRAPH_JWT_SECRET`, if set,
    /// as the accept-only HS256 window), else HS256 from the secret. With
    /// neither there is no key: no token is signed or admitted, and when
    /// `EPIGRAPH_ENV` is set to anything but a known non-production name the
    /// constructor panics; see [`jwt_config_from_env_values`]. It panics too
    /// when one of the variables is set to something that is not Unicode.
    ///
    /// `bin/server.rs` does not serve with this config: it replaces it with
    /// the one the boot gates built ([`Self::with_jwt_config`]). It stands for
    /// a library caller that installs none. A test that needs tokens asks for
    /// the development secret with [`Self::with_dev_jwt_fallback`].
    fn default_jwt_config() -> Arc<crate::oauth::JwtConfig> {
        jwt_config_from_lookup(|name| {
            crate::unicode_value(name, std::env::var_os(name))
                .unwrap_or_else(|var| panic!("FATAL: {}", crate::not_unicode(&var)))
        })
    }

    /// The admin-scope switch for one request (elevation plan EL-10): read on
    /// the request pool through this process's cache, failing closed
    /// ([`epigraph_db::AdminScopeArmingCache::armed`]). A build without a
    /// database has no switch: unarmed, as before the switch existed.
    pub async fn admin_scope_posture(&self) -> epigraph_auth::AdminScopePosture {
        #[cfg(feature = "db")]
        {
            if self.admin_scope_arming.armed(&self.db_pool).await {
                return epigraph_auth::AdminScopePosture::Armed;
            }
        }
        epigraph_auth::AdminScopePosture::Unarmed
    }

    /// Replace the admin-scope switch's cache with one whose reads stand for
    /// `ttl` (`Duration::ZERO`: every request reads the switch). For tests that
    /// arm or disarm mid-run.
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_admin_scope_arming_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.admin_scope_arming = Arc::new(epigraph_db::AdminScopeArmingCache::with_ttl(ttl));
        self
    }

    /// Get a reference to the audit log for logging security events
    pub fn audit(&self) -> &InMemorySecurityAuditLog {
        &self.audit_log
    }

    /// Prime the `entity_type_cache` from the `entity_types` registry.
    ///
    /// The sync `with_db*` constructors cannot `SELECT` (they receive a
    /// possibly-lazy pool), so the cache starts empty and this loader is called
    /// once at startup right after the pool connects (see server.rs), and by
    /// tests right after `with_db`. Owned-table (`is_optional=false`) absence is
    /// a loud `tracing::error!` — an epigraph-owned backing table that failed
    /// `to_regclass` means the schema is broken.
    ///
    /// # Errors
    /// Returns the underlying `DbError` if the registry query fails.
    #[cfg(feature = "db")]
    pub async fn load_entity_type_cache(&self) -> Result<(), epigraph_db::DbError> {
        let entries = epigraph_db::EntityTypeRepository::list_all(&self.db_pool).await?;
        let mut map = HashMap::with_capacity(entries.len());
        for (name, entry) in entries {
            if !entry.is_optional && entry.table.is_some() && !entry.table_present {
                tracing::error!(
                    entity_type = %name,
                    schema = %entry.schema,
                    table = ?entry.table,
                    "Owned entity-type backing table absent at cache load — edges of this type will fail loud"
                );
            }
            map.insert(name, entry);
        }
        if let Ok(mut cache) = self.entity_type_cache.write() {
            *cache = map;
        }
        Ok(())
    }

    /// PR-16 boot assertion: **the tenancy triggers are armed.**
    ///
    /// Plan §8.2 A5, checked at startup rather than only in the test suite.
    /// `ALTER TABLE … DISABLE TRIGGER` and `SET session_replication_role =
    /// 'replica'` are the two ways to revert D1's whole write-side enforcement
    /// with no diff and no migration, and migration 074's own header names them
    /// as the residual it cannot close. Both need table ownership, which the
    /// application role does not have — but a database restored from a dump, or
    /// one an operator "fixed" during an incident, can arrive with a trigger
    /// disabled and nothing would say so.
    ///
    /// **This one refuses to serve.** A disabled require-tenancy trigger is
    /// indistinguishable at the row level from an absent one: writes succeed
    /// and land on nothing, because migration 074 also removed the DEFAULT that
    /// used to catch them. Serving in that state produces rows with a `NOT
    /// NULL` violation waiting to happen and, worse, a corpus whose tenancy
    /// nobody declared.
    ///
    /// Placed here, not in `with_db`: that constructor is sync and cannot
    /// `SELECT`. [`Self::load_entity_type_cache`] is the existing precedent for
    /// a post-connect async boot step, and `bin/server.rs` calls both together.
    ///
    /// # The set is checked by NAME, not by count — and it is STAGED
    ///
    /// A "non-empty, none disabled" probe passes on a database that is missing
    /// `claims_require_tenancy` and nothing else, because the other 43 matching
    /// triggers are still there. That is the case that matters: it is D1's
    /// primary enforcement, and after 074 there is no `DEFAULT` left behind it.
    /// So the expected `(relation, trigger)` pairs are enumerated below, the
    /// same way `visibility_lint.rs::EXPECTED_EXEMPTIONS` and
    /// `viewer_route_table_lint.rs::FAIL_OPEN_SCOPE_SITES` enumerate theirs.
    ///
    /// **It is staged on purpose, and transcribing 074's arrays as one flat
    /// required set would brick plan §9.2 step (i).** That step deploys these
    /// binaries with 074 NOT YET APPLIED, to watch PR-12's
    /// `tenancy_undeclared_writes` counter sit at zero for 24 hours before the
    /// migration commits. On such a database 074's 23 additional
    /// `*_require_tenancy` triggers and `claims_block_widening` do not exist,
    /// and a flat assertion would refuse to boot — turning the control that
    /// prevents the outage into the outage.
    ///
    /// Hence two tiers:
    ///   * [`TENANCY_TRIGGERS_070`] is required unconditionally. Every database
    ///     that has applied 070 has it, before and after 074.
    ///   * [`TENANCY_TRIGGERS_074`] is required only once `claims_block_widening`
    ///     is present, which is the marker that 074 has run. A half-applied 074
    ///     (some roots armed, `claims_block_widening` created) is therefore
    ///     still caught, because that trigger is created in section 4, before
    ///     section 5 drops the defaults.
    ///   * [`TENANCY_TRIGGERS_210`] is required only once any of
    ///     [`MIGRATION_210_MARKERS`] — 210's staleness functions — is present.
    ///     The marker is deliberately NOT the trigger: a gate keyed on the
    ///     thing it checks for is vacuous.
    ///   * [`TENANCY_TRIGGERS_240`] is required only once any of
    ///     [`MIGRATION_240_MARKERS`] — 240's stamp and follow functions — is
    ///     present.
    ///   * [`TENANCY_TRIGGERS_363`] is required only once any of
    ///     [`MIGRATION_363_MARKERS`] — 363's report stamp and follow functions
    ///     — is present.
    ///   * [`TENANCY_TRIGGERS_368`] is required only once
    ///     [`MIGRATION_368_MARKERS`] — 368's edge re-meet function — is present.
    ///   * [`TENANCY_TRIGGERS_420`] is required only once
    ///     [`MIGRATION_420_MARKERS`] — 420's vector-store row guard — is
    ///     present.
    ///   * [`TENANCY_TRIGGERS_421`] is required only once any of
    ///     [`MIGRATION_421_MARKERS`] — 421's provenance stamp and follow
    ///     functions — is present.
    ///   * [`TENANCY_TRIGGERS_426`] is required only once any of
    ///     [`MIGRATION_426_MARKERS`] — 426's experiment stamps and follow
    ///     functions — is present.
    ///   * [`TENANCY_TRIGGERS_449`] is required only once any of
    ///     [`MIGRATION_449_MARKERS`] — 449's evidence-vector stamp and follow
    ///     functions — is present.
    ///   * [`TENANCY_TRIGGERS_452`] is required only once any of
    ///     [`MIGRATION_452_MARKERS`] — 452's epoch functions — is present.
    ///   * [`TENANCY_TRIGGERS_457`] is required only once
    ///     [`MIGRATION_457_MARKERS`] — 457's written-tenancy recorder — is
    ///     present.
    ///   * [`TENANCY_TRIGGERS_471`] is required only once any of
    ///     [`MIGRATION_471_MARKERS`] — 471's resolution triggers — is
    ///     present.
    ///   * [`TENANCY_TRIGGERS_472`] is required only once any of
    ///     [`MIGRATION_472_MARKERS`] — 472's analysis stamp and follow
    ///     functions — is present.
    ///   * [`TENANCY_TRIGGERS_494`] is required only once any of
    ///     [`MIGRATION_494_MARKERS`] — 494's run guards — is present.
    ///   * [`TENANCY_TRIGGERS_544`] is required only once any of
    ///     [`MIGRATION_544_MARKERS`] — 544's lock functions — is present.
    ///
    /// A trigger whose *table* does not exist is not required — 070 and 074
    /// both guard their `CREATE TRIGGER` with `IF EXISTS (… relkind = 'r')`, so
    /// requiring it would refuse on exactly the databases those guards exist
    /// for. Missing-table is reported as a warning, not a refusal.
    ///
    /// # Errors
    /// Returns `DbError::InvalidData` if an expected trigger is absent on a
    /// table that exists, or if any matching trigger is not `tgenabled = 'O'`.
    #[cfg(feature = "db")]
    pub async fn assert_tenancy_triggers_armed_on(
        pool: &PgPool,
    ) -> Result<(), epigraph_db::DbError> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT c.relname, t.tgname, t.tgenabled::text \
               FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
              WHERE NOT t.tgisinternal \
                AND (t.tgname LIKE '%\\_require\\_tenancy' \
                     OR t.tgname LIKE '%\\_inherit\\_tenancy' \
                     OR t.tgname IN ('edges_tenancy','claims_propagate_tenancy', \
                                     'claims_block_widening', 'claims_atlas_map_stale', \
                                     'edges_atlas_map_stale', 'evidence_atlas_map_stale', \
                                     'claims_audience_narrowed', 'edges_audience_narrowed', \
                                     'claims_audience_shifted', 'edges_audience_shifted', \
                                     'evidence_audience_shifted', \
                                     'provenance_log_record_written_tenancy', \
                                     'claims_resolutions_follow', \
                                     'claims_resolution_width_guard', \
                                     'claims_resolution_not_retired', \
                                     'challenges_resolution_withdrawn', \
                                     'claim_encryption_scrubs_resolutions', \
                                     'zz_waits_for_links', \
                                     'edges_ends_exist', \
                                     'edges_tenancy_no_widening')) \
              ORDER BY c.relname, t.tgname",
        )
        .fetch_all(pool)
        .await?;

        let present: std::collections::HashSet<(&str, &str)> = rows
            .iter()
            .map(|(rel, tg, _)| (rel.as_str(), tg.as_str()))
            .collect();

        // Which of the expected tables actually exist. `relkind = 'r'` matches
        // the guard 070/074 use, so a VIEW or an absent relation is excluded
        // here for the same reason no trigger was created on it there.
        let existing_tables: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
              WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname = ANY($1)",
        )
        .bind(
            // EVERY tier's relations. A relation missing from this bind list
            // falls to `table_absent` and WARNS instead of refusing — so
            // forgetting one here makes the tier that names it fail open,
            // which is the defect this whole function exists to remove.
            TENANCY_TRIGGERS_070
                .iter()
                .chain(TENANCY_TRIGGERS_074.iter())
                .chain(TENANCY_TRIGGERS_210.iter())
                .chain(TENANCY_TRIGGERS_240.iter())
                .chain(TENANCY_TRIGGERS_363.iter())
                .chain(TENANCY_TRIGGERS_368.iter())
                .chain(TENANCY_TRIGGERS_420.iter())
                .chain(TENANCY_TRIGGERS_421.iter())
                .chain(TENANCY_TRIGGERS_426.iter())
                .chain(TENANCY_TRIGGERS_449.iter())
                .chain(TENANCY_TRIGGERS_452.iter())
                .chain(TENANCY_TRIGGERS_457.iter())
                .chain(TENANCY_TRIGGERS_471.iter())
                .chain(TENANCY_TRIGGERS_472.iter())
                .chain(TENANCY_TRIGGERS_494.iter())
                .chain(TENANCY_TRIGGERS_544.iter())
                .map(|(rel, _)| (*rel).to_string())
                .collect::<Vec<_>>(),
        )
        .fetch_all(pool)
        .await?;
        let existing: std::collections::HashSet<&str> =
            existing_tables.iter().map(String::as_str).collect();

        // 210 ran iff one of its functions is installed. Keyed on the FUNCTION rather
        // than on the trigger, because the state this tier exists to catch is
        // the trigger's absence and a marker that disappears with its subject
        // can never fire. `pg_proc`, not `_sqlx_migrations`: the catalog is what
        // the trigger actually lives in, and a hand-edited migrations table
        // would otherwise decide a safety check.
        // One read for every marker-gated tier (210's, 240's, 363's, 368's,
        // 420's, 421's, 426's, 449's, 452's, 457's, 472's, 494's and 544's), so the boot check
        // keeps a single catalog probe.
        let markers: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.proname::text FROM pg_proc p \
               JOIN pg_namespace n ON n.oid = p.pronamespace \
              WHERE n.nspname = 'public' AND p.proname = ANY($1)",
        )
        .bind(
            MIGRATION_210_MARKERS
                .iter()
                .copied()
                .chain(MIGRATION_240_MARKERS.iter().copied())
                .chain(MIGRATION_363_MARKERS.iter().copied())
                .chain(MIGRATION_368_MARKERS.iter().copied())
                .chain(MIGRATION_420_MARKERS.iter().copied())
                .chain(MIGRATION_421_MARKERS.iter().copied())
                .chain(MIGRATION_426_MARKERS.iter().copied())
                .chain(MIGRATION_449_MARKERS.iter().copied())
                .chain(MIGRATION_452_MARKERS.iter().copied())
                .chain(MIGRATION_457_MARKERS.iter().copied())
                .chain(MIGRATION_471_MARKERS.iter().copied())
                .chain(MIGRATION_472_MARKERS.iter().copied())
                .chain(MIGRATION_494_MARKERS.iter().copied())
                .chain(MIGRATION_544_MARKERS.iter().copied())
                .map(str::to_string)
                .collect::<Vec<_>>(),
        )
        .fetch_all(pool)
        .await?;
        let migration_210_applied = markers
            .iter()
            .any(|m| MIGRATION_210_MARKERS.contains(&m.as_str()));
        let migration_240_applied = markers
            .iter()
            .any(|m| MIGRATION_240_MARKERS.contains(&m.as_str()));
        let migration_363_applied = markers
            .iter()
            .any(|m| MIGRATION_363_MARKERS.contains(&m.as_str()));
        let migration_368_applied = markers
            .iter()
            .any(|m| MIGRATION_368_MARKERS.contains(&m.as_str()));
        let migration_420_applied = markers
            .iter()
            .any(|m| MIGRATION_420_MARKERS.contains(&m.as_str()));
        let migration_421_applied = markers
            .iter()
            .any(|m| MIGRATION_421_MARKERS.contains(&m.as_str()));
        let migration_426_applied = markers
            .iter()
            .any(|m| MIGRATION_426_MARKERS.contains(&m.as_str()));
        let migration_449_applied = markers
            .iter()
            .any(|m| MIGRATION_449_MARKERS.contains(&m.as_str()));
        let migration_452_applied = markers
            .iter()
            .any(|m| MIGRATION_452_MARKERS.contains(&m.as_str()));
        let migration_457_applied = markers
            .iter()
            .any(|m| MIGRATION_457_MARKERS.contains(&m.as_str()));
        let migration_471_applied = markers
            .iter()
            .any(|m| MIGRATION_471_MARKERS.contains(&m.as_str()));
        let migration_472_applied = markers
            .iter()
            .any(|m| MIGRATION_472_MARKERS.contains(&m.as_str()));
        let migration_494_applied = markers
            .iter()
            .any(|m| MIGRATION_494_MARKERS.contains(&m.as_str()));
        let migration_544_applied = markers
            .iter()
            .any(|m| MIGRATION_544_MARKERS.contains(&m.as_str()));

        // 074 ran iff `claims_block_widening` is installed. It is created in
        // section 4, ahead of section 5's `DROP DEFAULT`, so this marker cannot
        // be true on a database that still has the defaults to fall back on.
        let migration_074_applied = present.contains(&("claims", "claims_block_widening"));

        let mut required: Vec<(&str, &str)> = TENANCY_TRIGGERS_070.to_vec();
        if migration_074_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_074);
        }
        if migration_210_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_210);
        }
        if migration_240_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_240);
        }
        if migration_363_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_363);
        }
        if migration_368_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_368);
        }
        if migration_420_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_420);
        }
        if migration_421_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_421);
        }
        if migration_426_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_426);
        }
        if migration_449_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_449);
        } else if !existing.contains("evidence_embeddings") {
            // Behind, not broken, so it serves; but this binary's seal deletes
            // from the table, and the route hides the database's 42P01.
            tracing::warn!(
                table = "evidence_embeddings",
                migration = 449,
                "table missing: migration 449 has not run here, and every privatization seal \
                 will fail until it has. Run epigraph-migrate."
            );
        }
        if migration_452_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_452);
        }
        if migration_457_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_457);
        }
        if migration_471_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_471);
        }
        if migration_472_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_472);
        }
        if migration_494_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_494);
        }
        if migration_544_applied {
            required.extend_from_slice(TENANCY_TRIGGERS_544);
        }

        let mut missing: Vec<String> = Vec::new();
        let mut table_absent: Vec<&str> = Vec::new();
        for (rel, tg) in required {
            if !existing.contains(rel) {
                table_absent.push(rel);
                continue;
            }
            if !present.contains(&(rel, tg)) {
                missing.push(format!("{rel}.{tg}"));
            }
        }
        if !table_absent.is_empty() {
            table_absent.sort_unstable();
            table_absent.dedup();
            tracing::warn!(
                tables = ?table_absent,
                "tenancy-trigger tables absent; their triggers are not required on this database"
            );
        }
        if !missing.is_empty() {
            return Err(epigraph_db::DbError::InvalidData {
                reason: format!(
                    "refusing to serve: {} expected tenancy trigger(s) are MISSING: {}. \
                     Migration 070 installs the first tier and 074 the second; a database \
                     without them accepts writes that declare no owner, and after 074 there \
                     is no DEFAULT left to catch them. Re-run epigraph-migrate, then restart.",
                    missing.len(),
                    missing.join(", ")
                ),
            });
        }

        let disabled: Vec<String> = rows
            .iter()
            .filter(|(_, _, e)| e != "O")
            .map(|(rel, tg, e)| format!("{rel}.{tg}={e}"))
            .collect();
        if !disabled.is_empty() {
            return Err(epigraph_db::DbError::InvalidData {
                reason: format!(
                    "refusing to serve: {} tenancy trigger(s) are not ENABLED \
                     (tgenabled <> 'O'): {}. Re-enable them with ALTER TABLE … ENABLE \
                     TRIGGER as the table owner, then restart.",
                    disabled.len(),
                    disabled.join(", ")
                ),
            });
        }

        tracing::info!(
            triggers = rows.len(),
            migration_074_applied,
            migration_210_applied,
            migration_240_applied,
            migration_452_applied,
            "tenancy triggers armed"
        );
        Ok(())
    }

    /// [`Self::assert_tenancy_triggers_armed_on`] on this state's pool.
    ///
    /// # Errors
    /// See [`Self::assert_tenancy_triggers_armed_on`].
    #[cfg(feature = "db")]
    pub async fn assert_tenancy_triggers_armed(&self) -> Result<(), epigraph_db::DbError> {
        Self::assert_tenancy_triggers_armed_on(&self.db_pool).await
    }

    /// Ask the database the questions [`rls_verdict`] decides on.
    ///
    /// One round trip for the role/catalog facts and one for the canary, which
    /// has to be a separate statement because it may not exist yet and a
    /// missing relation is a parse-time error, not a row-level one.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the catalog cannot be read at all.
    #[cfg(feature = "db")]
    pub async fn probe_rls_posture_on(pool: &PgPool) -> Result<RlsPosture, epigraph_db::DbError> {
        // The seed column asks what the `*_require_tenancy` triggers ask AT
        // THIS DATABASE'S MIGRATION LEVEL: since 216 an explicit grant, not
        // `pg_has_role`, which every superuser satisfies. See
        // `epigraph_db::repos::seed_posture` for why it is an expression.
        let sql = format!(
            "SELECT current_user::text, \
                    COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = session_user), false), \
                    COALESCE((SELECT rolbypassrls FROM pg_roles WHERE rolname = session_user), \
                             false), \
                    {seed}, \
                    (SELECT count(*) FROM pg_class c \
                       JOIN pg_namespace n ON n.oid = c.relnamespace \
                      WHERE n.nspname = 'public' AND c.relname = ANY($1) \
                        AND c.relkind IN ('r','p') AND c.relforcerowsecurity), \
                    (SELECT count(*) FROM pg_class c \
                       JOIN pg_namespace n ON n.oid = c.relnamespace \
                      WHERE n.nspname = 'public' AND c.relname = ANY($1) \
                        AND c.relkind IN ('r','p'))",
            seed = epigraph_db::repos::seed_posture::SESSION_IS_SEED_SQL,
        );
        let (current_user, is_superuser, has_bypassrls, is_seed_member, forced, protected): (
            String,
            bool,
            bool,
            bool,
            i64,
            i64,
        ) = sqlx::query_as(&sql)
            .bind(FORCE_PROTECTED_SET)
            .fetch_one(pool)
            .await?;

        // Below 078 there is no canary. `to_regclass` returns NULL rather than
        // raising, so this is one statement either way.
        let canary_exists: bool =
            sqlx::query_scalar("SELECT to_regclass('public.rls_canary') IS NOT NULL")
                .fetch_one(pool)
                .await?;
        let canary_visible: i64 = if canary_exists {
            sqlx::query_scalar("SELECT count(*) FROM public.rls_canary")
                .fetch_one(pool)
                .await?
        } else {
            0
        };

        Ok(RlsPosture {
            current_user,
            is_superuser,
            has_bypassrls,
            is_seed_member,
            forced_count: forced,
            protected_count: protected,
            canary_exists,
            canary_visible,
        })
    }

    /// [`Self::probe_rls_posture_on`] on this state's pool.
    ///
    /// # Errors
    /// See [`Self::probe_rls_posture_on`].
    #[cfg(feature = "db")]
    pub async fn probe_rls_posture(&self) -> Result<RlsPosture, epigraph_db::DbError> {
        Self::probe_rls_posture_on(&self.db_pool).await
    }

    /// Probe, decide, and either log or refuse. The PR-17 boot assertion.
    ///
    /// See [`rls_verdict`] for the staging rule and for the one acceptance item
    /// this deliberately leaves as a warning.
    ///
    /// # A FAILURE TO *READ* THE POSTURE IS NOT A REFUSAL
    ///
    /// The caller ([`crate::boot::check_db_posture`]) turns anything returned
    /// here into a boot refusal. Staging the VERDICT (see [`rls_verdict`]) buys nothing if the
    /// PROBE is unconditionally fatal, and the probe has a reachable failure
    /// that has nothing to do with posture: its canary read needs the GRANT that
    /// migration 078 issues inside `IF EXISTS (SELECT 1 FROM pg_roles WHERE
    /// rolname = 'epigraph_app')`. Migration 060 only `NOTICE`s when it cannot
    /// `CREATE ROLE` — the managed-Postgres case — so on any cluster where the
    /// tenancy roles are provisioned out of band AFTER the migrations, that
    /// grant silently no-ops and the read raises `42501 permission denied for
    /// table rls_canary`. Propagating that would crash-loop a database whose RLS
    /// posture is perfectly fine, and would make the documented sub-minute
    /// rollback un-bootable for the same reason an unstaged verdict would.
    ///
    /// So the two outcomes are separated: a probe error WARNS and continues,
    /// matching [`Self::warn_on_privileged_connection`] next to it in the boot
    /// sequence; only an [`rls_verdict`] refusal is returned. "Cannot measure"
    /// and "measured, and it is wrong" are different claims, and the metrics
    /// side already models the distinction with its `-1` unmeasured value.
    ///
    /// # Errors
    /// Propagates [`rls_verdict`] refusals ONLY.
    #[cfg(feature = "db")]
    pub async fn assert_rls_posture_on(pool: &PgPool) -> Result<(), epigraph_db::DbError> {
        let posture = match Self::probe_rls_posture_on(pool).await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not read the RLS posture; continuing without the assertion"
                );
                return Ok(());
            }
        };
        match rls_verdict(&posture)? {
            RlsVerdict::Armed => {
                tracing::info!(
                    current_user = %posture.current_user,
                    forced = posture.forced_count,
                    protected = posture.protected_count,
                    canary_exists = posture.canary_exists,
                    "RLS posture armed: connected as the application role, canary invisible"
                );
            }
            RlsVerdict::NotYetTheAppRole(warning) => {
                tracing::warn!(
                    current_user = %posture.current_user,
                    superuser = posture.is_superuser,
                    bypassrls = posture.has_bypassrls,
                    seed_member = posture.is_seed_member,
                    canary_visible = posture.canary_visible,
                    "{warning}"
                );
            }
        }
        Ok(())
    }

    /// [`Self::assert_rls_posture_on`] on this state's pool.
    ///
    /// # Errors
    /// See [`Self::assert_rls_posture_on`].
    #[cfg(feature = "db")]
    pub async fn assert_rls_posture(&self) -> Result<(), epigraph_db::DbError> {
        Self::assert_rls_posture_on(&self.db_pool).await
    }

    /// The number of `rls_canary` rows visible on the API pool.
    ///
    /// Zero is healthy on an app connection; non-zero means row security is not
    /// protecting this database. Sampled on the 60-second gauge tick by
    /// [`crate::tenancy_gauge::TenancyGaugeSampler`], which is where the plan's
    /// "60-second canary health metric" lives. `None` below migration 078.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the read fails.
    #[cfg(feature = "db")]
    pub async fn rls_canary_visible(&self) -> Result<Option<i64>, epigraph_db::DbError> {
        let exists: bool =
            sqlx::query_scalar("SELECT to_regclass('public.rls_canary') IS NOT NULL")
                .fetch_one(&self.db_pool)
                .await?;
        if !exists {
            return Ok(None);
        }
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM public.rls_canary")
            .fetch_one(&self.db_pool)
            .await?;
        Ok(Some(n))
    }

    /// PR-16 boot posture check: **is this process connecting as the
    /// application role, and can it take the seed escape hatch?**
    ///
    /// # Why this WARNS and does not refuse — a correction to the plan
    ///
    /// PR-16's *Files* line says the boot assertions gain, alongside
    /// `tgenabled='O'`, "not-a-member-of-`epigraph_seed`" and
    /// `current_user = 'epigraph_app'`. Measured on this tree: the connecting
    /// role is `epigraph`, which is `rolsuper` and therefore satisfies
    /// `pg_has_role(session_user, 'epigraph_seed', 'MEMBER')` for free, and
    /// `current_user` is `epigraph`, not `epigraph_app`. Making either a hard
    /// refusal would stop the API booting in CI and in every development
    /// environment **today**, before anything has gone wrong — a self-inflicted
    /// outage in service of a posture nothing yet establishes.
    ///
    /// The credential split is plan §9.2's week 11d, and PR-17 owns it by name:
    /// its *Acceptance* line already reads "the process refuses to serve as a
    /// superuser or `BYPASSRLS` holder … refuses if `current_user <>
    /// 'epigraph_app'`". So the two checks are duplicated across PR-16 and
    /// PR-17's *Files* lines, and PR-17 is where they can be armed, because
    /// that is the PR that repoints `DATABASE_URL`.
    ///
    /// Shipping them as WARNs now is not a no-op: it puts the measurement in
    /// the boot log of every environment, so week 11d's flip is a change whose
    /// blast radius is already known rather than discovered on the day.
    ///
    /// # Since migration 216
    ///
    /// The "`rolsuper` satisfies it for free" above describes 074's trigger
    /// question. 216 made the hatch require an explicit grant, so the probe
    /// now asks what the triggers ask at the database's migration level
    /// (`epigraph_db::repos::seed_posture`), and a superuser without the grant
    /// gets its own warning saying what its undeclared writes do instead.
    ///
    /// # Errors
    /// Returns the underlying `DbError` if the catalog probe itself fails. The
    /// posture findings are logged, not returned.
    #[cfg(feature = "db")]
    pub async fn warn_on_privileged_connection_on(
        pool: &PgPool,
    ) -> Result<(), epigraph_db::DbError> {
        // See `epigraph_db::repos::seed_posture`: the seed column is the
        // question the triggers ask at this migration level, and the last
        // column says which question that is (216's explicit grant, or 074's
        // `pg_has_role`, which every superuser satisfies).
        let sql = format!(
            "SELECT current_user::text, {seed}, \
                    COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = session_user), \
                             false), \
                    {explicit}",
            seed = epigraph_db::repos::seed_posture::SESSION_IS_SEED_SQL,
            explicit = epigraph_db::repos::seed_posture::SEED_FUNCTION_EXISTS_SQL,
        );
        let (current_user, is_seed_member, is_super, explicit_seed_question): (
            String,
            bool,
            bool,
            bool,
        ) = sqlx::query_as(&sql).fetch_one(pool).await?;

        if current_user != "epigraph_app" {
            tracing::warn!(
                current_user = %current_user,
                "connecting as a role other than epigraph_app. PR-17 (plan §9.2 week 11d) \
                 turns this into a refusal; until then it is a posture note."
            );
        }
        if is_seed_member {
            tracing::warn!(
                current_user = %current_user,
                superuser = is_super,
                "this connection can take migration 074's epigraph_seed escape hatch, so an \
                 undeclared write is STAMPED ('public', <seed group>) instead of raising \
                 23502. Audit with: SELECT count(*) FROM claims WHERE owner_group_id = \
                 '00000000-0000-0000-0000-00000000dead'. \
                 Arming this as a refusal is D-PR16-seed-membership-refusal-downgraded, \
                 owned by PR-17."
            );
        } else if is_super && explicit_seed_question {
            // Migration 216: a superuser is no longer a seed by implication, so
            // the message above would be false for it. Say what does happen.
            tracing::warn!(
                current_user = %current_user,
                "connected as a SUPERUSER that holds no grant of epigraph_seed. Since migration \
                 216 this connection does NOT take the seed escape hatch: an undeclared claim, \
                 root row, or claim-derived row with no parent claim raises 23502. A superuser \
                 still bypasses every row-level security policy; move this service onto \
                 epigraph_app."
            );
        }
        Ok(())
    }

    /// [`Self::warn_on_privileged_connection_on`] on this state's pool.
    ///
    /// # Errors
    /// See [`Self::warn_on_privileged_connection_on`].
    #[cfg(feature = "db")]
    pub async fn warn_on_privileged_connection(&self) -> Result<(), epigraph_db::DbError> {
        Self::warn_on_privileged_connection_on(&self.db_pool).await
    }

    /// Replace the webhook-registration egress guard. See
    /// [`Self::webhook_egress`].
    #[must_use]
    pub fn with_webhook_egress(mut self, guard: epigraph_jobs::egress::EgressGuard) -> Self {
        self.webhook_egress = guard;
        self
    }

    /// Set the rate limiter for this state (builder pattern)
    ///
    /// # Example
    ///
    /// ```ignore
    /// use epigraph_api::{AgentRateLimiter, RateLimitConfig};
    /// use epigraph_api::state::{ApiConfig, AppState};
    ///
    /// let rate_limiter = AgentRateLimiter::new(RateLimitConfig {
    ///     default_rpm: 60,
    ///     global_rpm: 1000,
    ///     replenish_interval_secs: 1,
    ///     enable_global_limit: true,
    /// });
    ///
    /// let state = AppState::new(ApiConfig::default())
    ///     .with_rate_limiter(rate_limiter);
    /// ```
    #[must_use]
    pub fn with_rate_limiter(mut self, rate_limiter: AgentRateLimiter) -> Self {
        self.rate_limiter = Some(rate_limiter);
        self
    }

    /// Set the per-address limiter; see [`Self::address_rate_limiter`].
    #[must_use]
    pub fn with_address_rate_limiter(mut self, limiter: AgentRateLimiter) -> Self {
        self.address_rate_limiter = Some(limiter);
        self
    }

    /// Set the embedding service for this state (builder pattern)
    ///
    /// When an embedding service is configured, semantic search will use it
    /// to generate real vector embeddings. When absent, falls back to mock embeddings.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use std::sync::Arc;
    /// use epigraph_api::state::{ApiConfig, AppState};
    /// use epigraph_embeddings::{EmbeddingConfig, MockProvider};
    ///
    /// let config = EmbeddingConfig::openai(1536);
    /// let provider = MockProvider::new(config);
    ///
    /// let state = AppState::with_db(pool, ApiConfig::default())
    ///     .with_embedding_service(Arc::new(provider));
    /// ```
    #[must_use]
    pub fn with_embedding_service(mut self, service: SharedEmbeddingService) -> Self {
        self.embedding_service = Some(service);
        self
    }

    /// Get a reference to the embedding service if configured.
    ///
    /// For QUERY vectors (search, density, affinity lookups). A write path
    /// that will STORE the vector asks [`Self::storing_embedding_service`].
    #[must_use]
    pub fn embedding_service(&self) -> Option<&SharedEmbeddingService> {
        self.embedding_service.as_ref()
    }

    /// Declare which provider the configured embedding service is (builder
    /// pattern), so that write paths can tell whether its vectors belong in
    /// the stored columns.
    #[must_use]
    pub fn with_embedding_provider(
        mut self,
        provider: crate::embedding_restore::EmbeddingProviderKind,
    ) -> Self {
        self.embedding_provider = Some(provider);
        self
    }

    /// Whether this process's embedding provider may write the stored vector
    /// columns (`claims.embedding`, `evidence.embedding`,
    /// `workflows.goal_embedding`, `behavioral_executions.goal_embedding`,
    /// `methods.embedding`; backlog 21b7319a): the rule
    /// [`EmbeddingProviderKind::may_restore_claim_embeddings`] states for the
    /// job handler, applied to the request-serving write paths too (backlog
    /// 211bd623). `true` when no provider was declared.
    ///
    /// [`EmbeddingProviderKind::may_restore_claim_embeddings`]: crate::embedding_restore::EmbeddingProviderKind::may_restore_claim_embeddings
    #[must_use]
    pub fn may_store_embeddings(&self) -> bool {
        self.embedding_provider.is_none_or(
            crate::embedding_restore::EmbeddingProviderKind::may_restore_claim_embeddings,
        )
    }

    /// The embedding service for a vector that will be STORED (on a claim,
    /// evidence, workflow, behavioral-execution or method row), or `None` when
    /// there is no service or its provider does not own those columns.
    ///
    /// `embedding_service_from_env` falls through OpenAI, Jina and a mock, and
    /// only the job handler was told which one it got. An API process started
    /// without `OPENAI_API_KEY` therefore wrote deterministic mock vectors, or
    /// Jina-space vectors, into `claims.embedding` from every inline write
    /// path: one ANN column holding two vector spaces, with no error anywhere.
    /// The service stays available for query embedding through
    /// [`Self::embedding_service`]; this accessor is what a write path uses,
    /// so a non-owning provider costs no generate call either.
    #[must_use]
    pub fn storing_embedding_service(&self) -> Option<&SharedEmbeddingService> {
        if self.may_store_embeddings() {
            self.embedding_service.as_ref()
        } else {
            None
        }
    }

    /// Set a custom challenge service for this state (builder pattern)
    ///
    /// Replaces the default `ChallengeService` with a provided one.
    /// Useful for testing with pre-populated challenge data.
    #[must_use]
    pub fn with_challenge_service(mut self, service: SharedChallengeService) -> Self {
        self.challenge_service = service;
        self
    }

    /// Set the extra OAuth redirect origins; see
    /// [`Self::oauth_redirect_origins`].
    #[must_use]
    pub fn with_oauth_redirect_origins(
        mut self,
        origins: crate::oauth::redirect::RedirectOrigins,
    ) -> Self {
        self.oauth_redirect_origins = origins;
        self
    }

    /// Set the LLM provider of `POST /api/v1/analyze/unconstrained`; see
    /// [`Self::llm_provider`].
    #[must_use]
    pub fn with_llm_provider(mut self, provider: crate::llm_provider::LlmProviderSetting) -> Self {
        self.llm_provider = provider;
        self
    }

    /// Set whether a version-1 agent assertion is still accepted; see
    /// [`Self::assertion_v1`].
    #[must_use]
    pub fn with_assertion_v1(mut self, policy: crate::oauth::assertion::AssertionV1Policy) -> Self {
        self.assertion_v1 = policy;
        self
    }

    /// Install the JWT config the boot gates built
    /// (`crate::boot::EnvPosture::jwt_config`), in place of the one the
    /// constructor read from the environment itself.
    #[must_use]
    pub fn with_jwt_config(mut self, config: Arc<crate::oauth::JwtConfig>) -> Self {
        self.jwt_config = config;
        self
    }

    /// Sign and accept tokens with the published development secret
    /// ([`epigraph_auth::DEV_JWT_SECRET`]) when this state holds no key of its
    /// own; a state that holds one keeps it. For tests and local tools only:
    /// anyone can mint a token such a state admits. In this crate only the
    /// `build_app_for_tests*` fixtures call it
    /// (`tests/no_library_env_reads.rs` checks that).
    #[must_use]
    pub fn with_dev_jwt_fallback(self) -> Self {
        if !self.jwt_config.holds_no_key() {
            return self;
        }
        self.with_jwt_config(Arc::new(crate::oauth::JwtConfig::from_secret(
            epigraph_auth::DEV_JWT_SECRET,
        )))
    }

    /// Install the search key cursors' MAC key the boot gates derived
    /// (`crate::boot::EnvPosture::search_cursor_key`); see
    /// [`Self::search_cursor_key`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_search_cursor_key(mut self, key: crate::routes::search::SearchCursorKey) -> Self {
        self.search_cursor_key = key;
        self
    }

    /// Replace the external-provider registry (builder pattern).
    ///
    /// Call at startup after loading `providers.toml`. When omitted, the registry
    /// is empty — agent/service/refresh auth still works; external grant types
    /// return 400 unsupported_grant_type.
    #[must_use]
    pub fn with_providers(mut self, providers: Arc<ProviderRegistry>) -> Self {
        self.providers = providers;
        self
    }

    /// Install the passkey relying party (`None`: passkeys off, the ceremony
    /// endpoints answer 503).
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_passkeys(mut self, passkeys: Option<Arc<epigraph_passkey::Passkeys>>) -> Self {
        self.passkeys = passkeys;
        self
    }

    /// Attach the API's edge signing key; see [`Self::edge_signer`].
    #[cfg(feature = "db")]
    #[must_use]
    pub fn with_edge_signer(
        mut self,
        edge_signer: Option<Arc<crate::edge_signer::ApiEdgeSigner>>,
    ) -> Self {
        self.edge_signer = edge_signer;
        self
    }

    /// The key an HTTP edge writer passes to the `EdgeRepository::*_signed_conn`
    /// primitives: the API's own (ruling R-50), or `None` (unsigned).
    #[cfg(feature = "db")]
    #[must_use]
    pub fn edge_signing_key(&self) -> Option<epigraph_db::repos::EdgeSigningKey<'_>> {
        self.edge_signer
            .as_deref()
            .map(crate::edge_signer::ApiEdgeSigner::key)
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            require_packet_signatures: false,
            max_request_size: 10 * 1024 * 1024, // 10MB
            public_base_url: "http://localhost:8080".to_string(),
            // Fail closed. An operator who wants the old allow-all posture must
            // say so with EPIGRAPH_ALLOW_ALL_IDENTITIES=true.
            allow_all_identities: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ApiConfig::default();
        assert!(!config.require_packet_signatures);
        assert_eq!(config.max_request_size, 10 * 1024 * 1024);
        // PR-02 decision Q4: fail closed. Flipping this default silently
        // restores allow-all external provisioning on every deployment.
        assert!(
            !config.allow_all_identities,
            "allow_all_identities must default to false"
        );
    }

    #[test]
    fn test_config_clone() {
        let config = ApiConfig {
            require_packet_signatures: true,
            max_request_size: 2048,
            ..ApiConfig::default()
        };
        let cloned = config.clone();
        assert!(cloned.require_packet_signatures);
        assert_eq!(cloned.max_request_size, 2048);
    }

    #[cfg(not(feature = "db"))]
    #[test]
    fn test_appstate_with_embedding_service() {
        use epigraph_embeddings::{EmbeddingConfig, MockProvider};

        let config = EmbeddingConfig::openai(1536);
        let provider = MockProvider::new(config);
        let service: SharedEmbeddingService = Arc::new(provider);

        let state = AppState::new(ApiConfig::default()).with_embedding_service(service);

        assert!(state.embedding_service().is_some());
    }

    #[cfg(not(feature = "db"))]
    #[test]
    fn test_appstate_without_embedding_service_is_none() {
        let state = AppState::new(ApiConfig::default());
        assert!(state.embedding_service().is_none());
    }
}

/// PR-17: the staging rule for [`rls_verdict`], proved on the pure function.
///
/// These are unit tests and not `#[sqlx::test]`s on purpose. The refusal
/// branches are unreachable against a real connection in this repository — CI
/// and every developer host connect as the superuser `epigraph`, so
/// `current_user` is never `epigraph_app` and the armed half never executes.
/// Splitting the I/O from the decision is what makes it testable at all, which
/// is the same split (and the same justification) as
/// `epigraph_db::maintenance_verdict`.
///
/// **The three-state property is the point.** A FORCE assertion that is not
/// staged bricks plan §9.2 step 11d, the 077→079 window, and the documented
/// `NO FORCE` rollback. Each of those is a test below, so "inert where it must
/// be inert" is asserted rather than argued.
#[cfg(all(test, feature = "db"))]
mod rls_verdict_tests {
    use super::{rls_verdict, RlsPosture, RlsVerdict, EXPECTED_APP_ROLE, FORCE_PROTECTED_SET};

    /// One row of the identity-refusal table: `(label, mutation, expected
    /// phrase)`. Named because the tuple trips `clippy::type_complexity`.
    type PostureCase = (&'static str, fn(&mut RlsPosture), &'static str);

    /// A posture with nothing wrong with it, as the app role at rest.
    fn armed() -> RlsPosture {
        let n = i64::try_from(FORCE_PROTECTED_SET.len()).expect("small");
        RlsPosture {
            current_user: EXPECTED_APP_ROLE.to_string(),
            is_superuser: false,
            has_bypassrls: false,
            is_seed_member: false,
            forced_count: n,
            protected_count: n,
            canary_exists: true,
            canary_visible: 0,
        }
    }

    #[test]
    fn a_correctly_configured_app_connection_is_armed() {
        assert_eq!(rls_verdict(&armed()).unwrap(), RlsVerdict::Armed);
    }

    /// STATE 1 — plan §9.2 step 11d: `DATABASE_URL` already points at
    /// `epigraph_app`, the migrations have NOT run yet, and the runbook says
    /// "confirm the six boot assertions, **then run**" them.
    ///
    /// A flat `relforcerowsecurity` assertion refuses here, and step 11d can
    /// then never reach "then run" — the control that prevents the outage
    /// becomes the outage.
    #[test]
    fn step_11d_boots_before_the_migrations_have_run() {
        let mut p = armed();
        p.forced_count = 0;
        p.canary_exists = false;
        p.protected_count = 0;
        assert_eq!(rls_verdict(&p).unwrap(), RlsVerdict::Armed);
    }

    /// STATE 2 — the window between 077 (ENABLE) and 079 (FORCE). Policies are
    /// live and filtering every non-owner; FORCE is not applied yet.
    #[test]
    fn the_enable_to_force_window_boots() {
        let mut p = armed();
        p.forced_count = 0;
        assert_eq!(rls_verdict(&p).unwrap(), RlsVerdict::Armed);
    }

    /// STATE 3 — after `docs/runbooks/079-undo.sql`. This is step 11d's own
    /// documented rollback, and an assertion that refuses here makes the
    /// rollback un-bootable.
    #[test]
    fn the_no_force_kill_switch_leaves_the_process_bootable() {
        let mut p = armed();
        p.forced_count = 0;
        // The canary stays FORCEd — 078 creates it that way and 079-undo.sql
        // deliberately does not touch it — so it is still invisible.
        assert_eq!(rls_verdict(&p).unwrap(), RlsVerdict::Armed);
    }

    /// STATE 4 — the rollback that also reverts `DATABASE_URL` to the owner.
    /// Everything is inert, and it must WARN rather than refuse.
    #[test]
    fn reverting_the_dsn_to_the_owner_role_warns_and_boots() {
        let mut p = armed();
        p.current_user = "epigraph".to_string();
        p.is_superuser = true;
        p.has_bypassrls = true;
        p.is_seed_member = true;
        p.canary_visible = 1;
        let RlsVerdict::NotYetTheAppRole(w) = rls_verdict(&p).unwrap() else {
            panic!("a non-app role must never refuse: that is what makes the rollback bootable");
        };
        assert!(w.contains("epigraph"), "the warning names the role: {w}");
    }

    /// Every environment that exists today: CI and every developer host.
    /// Nothing here is a refusal, which is what lets this code deploy at all.
    #[test]
    fn a_superuser_dev_or_ci_connection_warns_and_boots() {
        let mut p = armed();
        p.current_user = "epigraph".to_string();
        p.is_superuser = true;
        p.has_bypassrls = true;
        assert!(matches!(
            rls_verdict(&p).unwrap(),
            RlsVerdict::NotYetTheAppRole(_)
        ));
    }

    /// A strict subset FORCEd refuses whatever role is connecting, because the
    /// state is wrong for all of them. The message names the remedy for each
    /// cause, a single table's undo file included.
    #[test]
    fn a_partially_forced_set_refuses_for_any_role() {
        for user in [EXPECTED_APP_ROLE, "epigraph", "epigraph_admin"] {
            let mut p = armed();
            p.current_user = user.to_string();
            p.forced_count = p.protected_count - 1;
            let err = rls_verdict(&p).expect_err("a partial flip must refuse");
            let msg = format!("{err}");
            assert!(
                msg.contains("079-undo") && msg.contains("subset"),
                "the refusal must name both directions of the fix: {msg}"
            );
            assert!(
                msg.contains("<version>-undo.sql")
                    && msg.contains("epigraph-migrate does not bring it back")
                    && msg.contains("older than that migration"),
                "the refusal must say what to do after one table's undo: {msg}"
            );
        }
    }

    /// The canary is the instrument that replaces the `current_user` refusal.
    #[test]
    fn a_visible_canary_refuses_under_the_app_role() {
        let mut p = armed();
        p.canary_visible = 1;
        let err = rls_verdict(&p).expect_err("a visible canary must refuse");
        assert!(format!("{err}").contains("rls_canary"));
    }

    /// ...and it cannot fire before migration 078 exists to make it meaningful.
    #[test]
    fn the_canary_check_is_inert_before_migration_078() {
        let mut p = armed();
        p.canary_exists = false;
        p.canary_visible = 7; // nonsense, and unreadable: the table is absent
        assert_eq!(rls_verdict(&p).unwrap(), RlsVerdict::Armed);
    }

    /// The three identity refusals, including `rolbypassrls`, which was probed
    /// NOWHERE in `crates/epigraph-api` before PR-17 — half of the plan's first
    /// acceptance refusal had no measurement at all.
    #[test]
    fn a_privileged_app_role_refuses_on_each_attribute_independently() {
        // (label, mutation, a phrase the refusal must contain). Each attribute
        // is set on an OTHERWISE-CLEAN posture, so a single over-broad refusal
        // cannot satisfy all three.
        let cases: [PostureCase; 3] = [
            ("superuser", |p| p.is_superuser = true, "SUPERUSER"),
            ("bypassrls", |p| p.has_bypassrls = true, "BYPASSRLS"),
            (
                "epigraph_seed",
                |p| p.is_seed_member = true,
                "epigraph_seed",
            ),
        ];
        for (label, mutate, phrase) in cases {
            let mut p = armed();
            mutate(&mut p);
            let err = rls_verdict(&p)
                .err()
                .unwrap_or_else(|| panic!("{label} must refuse under the app role"));
            let msg = format!("{err}");
            assert!(
                msg.contains(phrase),
                "the {label} refusal must name what is wrong and how to fix it; got: {msg}"
            );
        }
    }

    /// ...and none of the three fires when the connection is not the app role,
    /// which is what keeps CI and every dev host bootable.
    #[test]
    fn the_identity_refusals_are_staged_on_the_connecting_role() {
        let mut p = armed();
        p.current_user = "epigraph".to_string();
        p.is_superuser = true;
        p.has_bypassrls = true;
        p.is_seed_member = true;
        assert!(
            matches!(rls_verdict(&p).unwrap(), RlsVerdict::NotYetTheAppRole(_)),
            "all three identity findings are true here and NONE may refuse: this is the \
             posture of every environment that has not done the §9.2 11d credential split"
        );
    }
}

/// Why [`AppState::maintenance_viewer`] handed out no session.
#[cfg(feature = "db")]
#[derive(Debug, thiserror::Error)]
pub enum MaintenanceViewerError {
    /// This process serves no maintenance surface (operator decision D9): no
    /// maintenance pool is attached. A route answers it with 501 MOVED
    /// ([`crate::errors::ApiError::MaintenanceSurfaceNotServed`]).
    #[error(
        "this unit does not serve the maintenance surface (operator decision D9): it holds no \
         maintenance connection"
    )]
    NotServed,
    /// Building or acquiring the session failed.
    #[error(transparent)]
    Db(#[from] epigraph_db::DbError),
}

/// Whether a process that HOLDS a maintenance DSN may run the ADMINISTRATIVE
/// CASCADE (migration 117) in-process: only for a DSN that was CONFIGURED
/// through `MAINTENANCE_DATABASE_URL` (never the documented fallback to
/// `DATABASE_URL`, which would derive an administrative act from the
/// application DSN) AND whose login bypasses row security.
///
/// No request-serving binary holds one after operator decision D9 (batch
/// W12a): `bin/server.rs` refuses to start when the variable is set
/// ([`request_unit_may_start`]) and never enables the cascade, so every cascade
/// it triggers is deferred (recorded) and applied by the replay timer. The rule
/// is kept because it is still the rule for any state that is handed a
/// maintenance pool (the test harness's
/// `build_app_for_tests_with_admin_cascade`).
#[cfg(feature = "db")]
#[must_use]
pub fn admin_cascade_enabled(source: epigraph_db::MaintenanceDsnSource, bypass: bool) -> bool {
    source == epigraph_db::MaintenanceDsnSource::Configured && bypass
}

/// `EPIGRAPH_ALLOW_INSECURE_SECRET`'s truthy set (`1`, `true`, `yes`, any
/// case): the opt-out from the JWT key check, for local development and CI.
/// Shared by `bin/server.rs::main`'s boot gate and
/// [`AppState`]'s default JWT config so both read the flag the same way.
#[must_use]
pub fn allow_insecure_secret(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// The refusal printed when [`epigraph_auth::check_kernel_jwt_keys`] rejects
/// the configured keys. One text for `bin/server.rs::main` and for
/// [`jwt_config_from_env_values`].
#[must_use]
pub fn jwt_key_refusal(reason: &str) -> String {
    format!(
        "FATAL: {reason}. Set {} (64 hex characters, an Ed25519 seed) or a real \
         EPIGRAPH_JWT_SECRET (>= 32 bytes, not the dev literal), or set \
         EPIGRAPH_ALLOW_INSECURE_SECRET=1 for local dev/CI.",
        epigraph_auth::JWT_SIGNING_KEY_VAR
    )
}

/// Does this `EPIGRAPH_ENV` value demand the JWT key check, for the
/// dev-secret refusal?
///
/// Fail closed on every value that is SET: anything but a known
/// non-production name ([`crate::oauth::providers::env_is_production`]'s
/// allowlist: `development`, `dev`, `test`, `testing`, `local`, `ci`) is
/// production, so `prod`, `staging` or a typo of `production` refuses to
/// build a state without a real key (standing decision Q4, the rule
/// `env_is_production` documents).
///
/// The one difference from `env_is_production`: an UNSET, empty or
/// whitespace-only value is not refused, because every test and builder
/// constructor runs with `EPIGRAPH_ENV` unset. Such a state holds no key. The
/// server binary does not depend on this predicate; `bin/server.rs::main`
/// runs [`epigraph_auth::check_kernel_jwt_keys`] in every environment before
/// any state is built.
fn jwt_env_is_production(env: Option<&str>) -> bool {
    env.map(str::trim)
        .filter(|e| !e.is_empty())
        .is_some_and(crate::oauth::providers::env_is_production)
}

/// [`AppState`]'s JWT config from a variable lookup: the four variables
/// `AppState::default_jwt_config` reads, by name, passed to
/// [`jwt_config_from_env_values`]. `default_jwt_config` passes
/// `std::env::var`; a test passes a closure, so the variable NAMES are
/// covered without mutating the process environment.
fn jwt_config_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Arc<crate::oauth::JwtConfig> {
    let signing_key = lookup(epigraph_auth::JWT_SIGNING_KEY_VAR);
    let secret = lookup("EPIGRAPH_JWT_SECRET");
    let env = lookup("EPIGRAPH_ENV");
    let allow_insecure = lookup("EPIGRAPH_ALLOW_INSECURE_SECRET");
    jwt_config_from_env_values(
        signing_key.as_deref(),
        secret.as_deref(),
        env.as_deref(),
        allow_insecure_secret(allow_insecure.as_deref()),
    )
}

/// [`AppState`]'s JWT config from the raw environment values. Pure, so every
/// arm is testable without mutating the process environment.
///
/// When `EPIGRAPH_ENV` is set to anything but a known non-production name
/// (see [`jwt_env_is_production`]) the keys must pass
/// [`epigraph_auth::check_kernel_jwt_keys`] (the binary's boot gate), so an
/// embedder that builds `AppState` in production with no key, or with only
/// the dev secret, gets a panic at startup. `allow_insecure`
/// (`EPIGRAPH_ALLOW_INSECURE_SECRET`) skips that check.
///
/// Where the check does not apply and neither variable holds a key, the
/// config is [`epigraph_auth::JwtConfig::without_keys`]: the published dev
/// secret is never a default. A caller that wants it asks with
/// [`AppState::with_dev_jwt_fallback`].
///
/// # Panics
/// With [`jwt_key_refusal`]'s text when production refuses the keys, and with
/// `FATAL:` in every environment when a set signing key does not parse (a
/// malformed key must never fall back to shared-secret signing).
pub fn jwt_config_from_env_values(
    signing_key: Option<&str>,
    secret: Option<&str>,
    env: Option<&str>,
    allow_insecure: bool,
) -> Arc<crate::oauth::JwtConfig> {
    if jwt_env_is_production(env) {
        if let Err(reason) =
            epigraph_auth::check_kernel_jwt_keys(signing_key, secret, allow_insecure)
        {
            panic!("{}", jwt_key_refusal(&reason));
        }
    }
    let is_set = |v: Option<&str>| v.is_some_and(|v| !v.trim().is_empty());
    // `from_kernel_env` would sign with the dev secret here.
    if !is_set(signing_key) && secret.is_none_or(str::is_empty) {
        return Arc::new(crate::oauth::JwtConfig::without_keys());
    }
    let config = crate::oauth::JwtConfig::from_kernel_env(signing_key, secret)
        .unwrap_or_else(|reason| panic!("FATAL: {reason}"));
    Arc::new(config)
}

/// Whether the API `server` may start, given the value of
/// `MAINTENANCE_DATABASE_URL` in its environment (operator decision D9).
///
/// A request-serving process never holds the maintenance DSN: the variable SET
/// refuses boot (exit 1, in every environment, no override), and absent is the
/// only supported state. `epigraph-mcp-full` applies the same rule through the
/// same predicate, `epigraph_db::request_unit_maintenance_dsn_check`. An
/// exported-but-empty value counts as absent (it carries no credential), the
/// same rule `epigraph_db::resolve_maintenance_url` applies.
///
/// A build without the `db` feature connects to no database at all, so it
/// holds no DSN of either kind and does not carry this check.
///
/// # Errors
/// The D9 refusal text, which `bin/server.rs` prints before exiting.
#[cfg(feature = "db")]
pub fn request_unit_may_start(configured: Option<&str>) -> Result<(), &'static str> {
    epigraph_db::request_unit_maintenance_dsn_check(configured)
}

#[cfg(all(test, feature = "db"))]
mod request_unit_boot_tests {
    use super::request_unit_may_start;

    /// Absent (or exported empty) serves; any value refuses with the D9 text,
    /// whatever it names. A DSN that happens to be the application DSN, or an
    /// unprivileged login, is refused too: the rule is about the process
    /// holding the variable, not about what the variable can do.
    #[test]
    fn a_set_maintenance_dsn_refuses_boot_and_absent_serves() {
        assert_eq!(request_unit_may_start(None), Ok(()));
        assert_eq!(request_unit_may_start(Some("")), Ok(()));
        assert_eq!(request_unit_may_start(Some("   ")), Ok(()));
        for set in [
            "postgres://maint@db/epigraph",
            "postgres://app@db/epigraph",
            "x",
        ] {
            let err = request_unit_may_start(Some(set))
                .expect_err("a request-serving process started holding the maintenance DSN");
            assert!(
                err.starts_with("MAINTENANCE_DATABASE_URL is set;")
                    && err.contains("(operator decision D9)")
                    && err.contains("epigraph-cascade-replay.timer"),
                "the refusal does not name the rule and the fix: {err}"
            );
        }
    }
}

#[cfg(all(test, feature = "db"))]
mod admin_cascade_gate_tests {
    use super::admin_cascade_enabled;
    use epigraph_db::MaintenanceDsnSource;

    /// The fallback-with-bypass case is the one that matters: a server whose
    /// APPLICATION DSN is a superuser must not run the cross-owner cascade just
    /// because nobody set `MAINTENANCE_DATABASE_URL`.
    #[test]
    fn only_a_configured_bypassing_dsn_enables_the_administrative_cascade() {
        assert!(admin_cascade_enabled(
            MaintenanceDsnSource::Configured,
            true
        ));
        assert!(
            !admin_cascade_enabled(MaintenanceDsnSource::FellBackToApplicationDsn, true),
            "the application DSN derived an administrative act"
        );
        assert!(
            !admin_cascade_enabled(MaintenanceDsnSource::Configured, false),
            "a configured login that cannot bypass row security would re-point nothing"
        );
        assert!(!admin_cascade_enabled(
            MaintenanceDsnSource::FellBackToApplicationDsn,
            false
        ));
    }
}

/// The transaction [`AppState::begin_claim_write`] hands a claim-writing
/// handler: stamped with the request's viewer on every server, a plain one on
/// a test-built state. Both deref to the connection the repository layer
/// takes.
#[cfg(feature = "db")]
pub enum ClaimWriteTx<'a> {
    /// Stamped with the request's viewer (`ScopedPool::begin_as`).
    Stamped(epigraph_db::ScopedTx<'a>),
    /// A test-built `AppState` with no `ScopedPool`.
    Unscoped(sqlx::Transaction<'static, sqlx::Postgres>),
}

#[cfg(feature = "db")]
impl ClaimWriteTx<'_> {
    /// Commit the transaction.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the commit fails.
    pub async fn commit(self) -> Result<(), epigraph_db::DbError> {
        match self {
            Self::Stamped(tx) => tx.commit().await,
            Self::Unscoped(tx) => tx.commit().await.map_err(epigraph_db::DbError::from),
        }
    }
}

#[cfg(feature = "db")]
impl std::ops::Deref for ClaimWriteTx<'_> {
    type Target = sqlx::PgConnection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Stamped(tx) => tx,
            Self::Unscoped(tx) => tx,
        }
    }
}

#[cfg(feature = "db")]
impl std::ops::DerefMut for ClaimWriteTx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Stamped(tx) => &mut *tx,
            Self::Unscoped(tx) => &mut *tx,
        }
    }
}

#[cfg(test)]
mod default_jwt_config_tests {
    //! [`super::jwt_config_from_env_values`], the pure core of
    //! `AppState::default_jwt_config`, and [`super::jwt_config_from_lookup`],
    //! which reads the variables by name. No test here touches the process
    //! environment.
    use super::{allow_insecure_secret, jwt_config_from_env_values, jwt_config_from_lookup};
    use jsonwebtoken::Algorithm;

    /// A valid Ed25519 seed (64 hex characters).
    const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    /// A secret `assert_production_secret` admits (>= 32 bytes, not the dev
    /// literal).
    const REAL_SECRET: &str = "a-real-production-secret-of-48-bytes-0123456789ab";

    fn dev_secret() -> &'static str {
        std::str::from_utf8(epigraph_auth::DEV_JWT_SECRET).expect("dev secret is utf-8")
    }

    #[test]
    #[should_panic(expected = "FATAL")]
    fn production_with_no_key_panics() {
        let _ = jwt_config_from_env_values(None, None, Some("production"), false);
    }

    #[test]
    #[should_panic(expected = "EPIGRAPH_ALLOW_INSECURE_SECRET=1")]
    fn production_with_only_the_dev_secret_panics() {
        let _ = jwt_config_from_env_values(None, Some(dev_secret()), Some("production"), false);
    }

    #[test]
    #[should_panic(expected = "FATAL")]
    fn production_is_matched_trimmed_and_case_insensitively() {
        let _ = jwt_config_from_env_values(None, None, Some(" Production "), false);
    }

    #[test]
    fn production_with_a_valid_signing_key_builds_eddsa() {
        let cfg = jwt_config_from_env_values(Some(SEED), None, Some("production"), false);
        assert_eq!(cfg.signing_algorithm(), Some(Algorithm::EdDSA));
    }

    #[test]
    fn production_with_a_real_secret_builds_hs256() {
        let cfg = jwt_config_from_env_values(None, Some(REAL_SECRET), Some("production"), false);
        assert_eq!(cfg.signing_algorithm(), Some(Algorithm::HS256));
    }

    /// The opt-out skips the refusal; it does not bring the dev secret back.
    #[test]
    fn production_with_the_insecure_opt_out_and_no_key_holds_no_key() {
        let cfg = jwt_config_from_env_values(None, None, Some("production"), true);
        assert!(cfg.holds_no_key());
    }

    /// Unset, empty and the known non-production names are not refused, and
    /// the state they build holds no key: not the dev secret, which anyone
    /// can sign with. An empty variable counts as unset.
    #[test]
    fn non_production_with_no_key_holds_no_key() {
        for env in [
            None,
            Some(""),
            Some("  "),
            Some("test"),
            Some("development"),
            Some("dev"),
            Some("testing"),
            Some("local"),
            Some("CI"),
        ] {
            for (key, secret) in [(None, None), (Some(" "), Some(""))] {
                let cfg = jwt_config_from_env_values(key, secret, env, false);
                assert!(cfg.holds_no_key(), "env={env:?} key={key:?}");
            }
        }
    }

    /// Outside production a configured secret is used as given, the dev
    /// literal included: naming it in the environment is asking for it.
    #[test]
    fn non_production_with_a_secret_signs_with_it() {
        for secret in [REAL_SECRET, dev_secret()] {
            let cfg = jwt_config_from_env_values(None, Some(secret), None, false);
            assert_eq!(cfg.signing_algorithm(), Some(Algorithm::HS256));
        }
    }

    /// Fail closed: a SET value that is not a known non-production name is
    /// production, so a deployment that spells it `prod` or `staging` does
    /// not start without a real key.
    #[test]
    fn an_unrecognised_env_value_is_production() {
        for env in ["prod", "staging", "prd", "productoin"] {
            let outcome = std::panic::catch_unwind(|| {
                jwt_config_from_env_values(None, None, Some(env), false)
            });
            let Err(payload) = outcome else {
                panic!("EPIGRAPH_ENV={env:?} with no key must be refused");
            };
            let text = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .unwrap_or_default();
            assert!(
                text.starts_with("FATAL: ") && text.contains("EPIGRAPH_ALLOW_INSECURE_SECRET=1"),
                "EPIGRAPH_ENV={env:?} refused with the wrong text: {text:?}"
            );
        }
    }

    /// The wiring: `EPIGRAPH_ENV` is read by that name and reaches the
    /// production check. A lookup that answers only `EPIGRAPH_ENV` (no key, no
    /// opt-out) must refuse; one that also answers the opt-out by its name
    /// must not.
    #[test]
    fn the_lookup_reads_epigraph_env_by_name() {
        let refused = std::panic::catch_unwind(|| {
            jwt_config_from_lookup(|name| (name == "EPIGRAPH_ENV").then(|| "production".into()))
        });
        assert!(
            refused.is_err(),
            "EPIGRAPH_ENV=production with no key must be refused"
        );

        let opted_out = jwt_config_from_lookup(|name| match name {
            "EPIGRAPH_ENV" => Some("production".into()),
            "EPIGRAPH_ALLOW_INSECURE_SECRET" => Some("1".into()),
            _ => None,
        });
        assert!(opted_out.holds_no_key());
    }

    /// The wiring: the signing key and the secret are read by their names.
    #[test]
    fn the_lookup_reads_the_keys_by_name() {
        let eddsa = jwt_config_from_lookup(|name| match name {
            "EPIGRAPH_ENV" => Some("production".into()),
            "EPIGRAPH_JWT_SIGNING_KEY" => Some(SEED.into()),
            _ => None,
        });
        assert_eq!(eddsa.signing_algorithm(), Some(Algorithm::EdDSA));

        let hs256 = jwt_config_from_lookup(|name| match name {
            "EPIGRAPH_ENV" => Some("production".into()),
            "EPIGRAPH_JWT_SECRET" => Some(REAL_SECRET.into()),
            _ => None,
        });
        assert_eq!(hs256.signing_algorithm(), Some(Algorithm::HS256));
    }

    /// A malformed signing key never falls back, in any environment.
    #[test]
    #[should_panic(expected = "FATAL")]
    fn a_malformed_signing_key_panics_outside_production_too() {
        let _ = jwt_config_from_env_values(Some("not-hex"), None, None, true);
    }

    #[test]
    fn the_insecure_opt_out_parses_like_the_boot_gate() {
        for on in ["1", "true", "TRUE", "yes", "Yes"] {
            assert!(allow_insecure_secret(Some(on)), "{on:?}");
        }
        for off in ["", "0", "false", "no", "on"] {
            assert!(!allow_insecure_secret(Some(off)), "{off:?}");
        }
        assert!(!allow_insecure_secret(None));
    }
}
