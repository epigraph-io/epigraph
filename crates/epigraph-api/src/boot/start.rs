// UNSCOPED-POOL-EXEMPT: Boot and spawned long-lived tasks, in TWO different senses — see the
// matching entry in `epigraph-db/tests/no_unscoped_pool.rs`, which is authoritative for the reason.
// (a) Boot hydration and the metrics sampler: no principal exists at process start or inside the
// sampler, so there is nothing to stamp a connection from. (b) The webhook-dispatcher handoff is
// NOT of that kind: the dispatcher resolves a real `Viewer` per subscription downstream, so a
// Viewer IS constructible there. The follow-up this used to be exempt-until — migration 086, which
// repaired `ClaimRepository::hidden_claim_ids` by putting both arms of its set difference inside a
// SECURITY DEFINER frame — has landed, and the exemption STANDS anyway: this pool is handed over
// once at process start and travels as a `&PgPool` parameter into a detached task, and the probe it
// feeds is now correct on an unstamped connection. Converting it is a separate decision, not a
// consequence of 086.
//
// OPERATOR DECISION D9 (batch W12a): this process holds NO maintenance DSN. It
// refuses to start when `MAINTENANCE_DATABASE_URL` is set, and builds no job
// pool, no maintenance pool and no job runner, and runs no stale-job reaper.
// Every administrative cascade it triggers is deferred (recorded in the act's
// own transaction) and applied by `epigraph-cascade-replay.timer`
// (`replay_deferred_cascades`); the job queue is drained by
// `epigraph-jobs-drain.timer` (`drain_jobs`, in this crate).
//! [`boot`]: the whole server startup, as one library call.

use std::sync::Arc;

use axum::Router;
use tokio::task::JoinHandle;

use super::BootRefusal;
use crate::metrics::Metrics;
use crate::routes::create_router_with_extensions;
use crate::routes::extensions::{duplicate_name, RouterExtension};
use crate::routes::webhooks::{
    start_webhook_dispatcher, WebhookDeliveryConfig, WebhookSecretKey, WEBHOOK_SECRET_KEY_ENV,
    WEBHOOK_SECRET_KEY_ID_ENV,
};
use crate::serving::{RequestPoolSettings, ServeSettings};
use crate::state::{ApiConfig, AppState};

/// What [`boot`] started beside the router, for the caller that serves it.
///
/// Dropping it stops nothing: the background tasks are detached and run until
/// the process ends or a caller aborts them.
#[must_use = "the listener address and shutdown grace to serve the router with are in here"]
#[non_exhaustive]
pub struct BootHandles {
    /// The bind address and shutdown grace to serve the router with
    /// ([`crate::serving::serve_until_signal`]). The request timeout and the
    /// body limit in it are already applied to the router.
    pub serve: ServeSettings,
    /// The state the router serves with.
    pub state: AppState,
    /// The registry the router counts into and the internal listener serves.
    pub metrics: Arc<Metrics>,
    /// The webhook dispatcher's subscription to the state's event bus.
    pub webhook_subscription: epigraph_events::SubscriptionId,
    /// The task that feeds the tenancy gauges.
    pub tenancy_sampler: JoinHandle<()>,
    /// The internal `/metrics` listener; `None` when its address could not be
    /// bound (logged, not a refusal).
    pub metrics_listener: Option<JoinHandle<()>>,
}

/// Start an EpiGraph API from the process environment and return the router
/// to serve, with [`BootHandles`]: everything `bin/server.rs` does between
/// setting up logging and binding its listener. An embedding program passes
/// its [`RouterExtension`]s and gets the server's own refusals, in the
/// server's order:
///
/// 1. the environment gates ([`super::check_env_gates`]), then the webhook
///    secret key, before any connection;
/// 2. the request pool, and the session-GUC probe on it;
/// 3. migrations, only under `EPIGRAPH_MIGRATE_ON_BOOT`;
/// 4. the database-posture gates ([`super::check_db_posture`]);
/// 5. the edge signing key, the settings the state is built from, the entity
///    type cache and the identity providers registry.
///
/// Then nothing refuses any more: it starts the running posture and
/// signing-key watches, hydrates the webhook store, starts the webhook
/// dispatcher, the gauge sampler and the internal metrics listener, and
/// builds the router with every layer the server serves it under.
///
/// The caller owns logging (call this after a `tracing` subscriber is
/// installed, or the startup lines are lost) and the listener. Serve the
/// router with connect info, as [`crate::serving::serve_until_signal`] does:
/// the rate limiter keys an anonymous request on its TCP peer.
///
/// Call it once per process: the resource-metadata URL it installs is
/// process-wide. It needs a Tokio runtime.
///
/// # While it serves
/// The two watches EXIT THE PROCESS (status 1, the reason on stderr) when
/// the database or the signing key reaches a state this function would have
/// refused, in an embedding program as in the server.
///
/// # Errors
/// The first [`BootRefusal`] met. Nothing it spawns is running then. Two
/// extensions that share a name are refused before anything else.
pub async fn boot(extensions: Vec<RouterExtension>) -> Result<(Router, BootHandles), BootRefusal> {
    // Mounting them panics on this, after the watches below have started.
    if let Some(name) = duplicate_name(&extensions) {
        return Err(BootRefusal::DuplicateExtension(name.to_owned()));
    }
    journal_belief_modes_and_calibration();

    // The environment gates (`check_env_gates`, whose doc gives the order),
    // before any connection. A refusal is returned; the settings they parsed
    // are logged below. In order:
    //
    // Operator decision D9: a request-serving process never holds the
    // maintenance DSN. Checked before any other gate and before any connection,
    // so the refusal is the first and only thing a misconfigured unit reports.
    // One code path, every environment, no override flag.
    //
    // Fail-closed JWT key gate (`epigraph_auth::check_kernel_jwt_keys`).
    // Prod refuses to boot with neither EPIGRAPH_JWT_SIGNING_KEY (Ed25519,
    // EdDSA tokens) nor a real EPIGRAPH_JWT_SECRET (HS256, or the accept-only
    // window beside a signing key), and with an unset/dev secret when it is
    // the only key; dev/CI opt out with EPIGRAPH_ALLOW_INSECURE_SECRET=1. A
    // malformed signing key refuses boot even under the opt-out. This gate runs
    // in EVERY environment, and the state serves with the config it built
    // (`with_jwt_config` below).
    //
    // Rate limiting (backlog 966164c8), read once. Until this block the
    // limiter the router layers (`middleware::rate_limit`) was never built in
    // the server binary, so every request, including the anonymous `/oauth/token`,
    // `/oauth/register` and `/elevate/*`, was unlimited. OFF unless configured
    // (the operator's ruling: a deployment that sets none of the variables
    // must not start rate limiting); once configured it is keyed on the
    // principal or the TCP peer. A
    // malformed limit or proxy list refuses to start, because the silent
    // alternative (a different limit, or every client behind the proxy in one
    // bucket) is worse than a refusal. Built here, before any connection, so
    // the boot log says whether it is on even when the database is down.
    //
    // Serving settings (backlog ebd7952c), for the same reason: a malformed
    // bind address or limit refuses to start before any connection. The
    // request pool's size and statement timeout (backlog b4c4337f), likewise.
    //
    // The passkey relying party (elevation plan EL-3). Unset is "off" (the
    // enrollment endpoints answer 503); a partial or malformed configuration
    // refuses to start rather than silently serving 503s.
    //
    // The RFC 9728 resource-metadata URL, advertised in the
    // `WWW-Authenticate` challenge on every 401. Defaults to the document
    // this deployment already serves at `/.well-known/oauth-protected-resource`,
    // derived from `EPIGRAPH_PUBLIC_BASE_URL`, so the URL named in the
    // challenge and the URL that answers cannot drift; override only when the
    // metadata document is fronted by a different host. Fail fast rather than
    // degrade: a value that cannot be embedded in a header (control
    // characters, non-ASCII) would make every 401 silently drop the challenge,
    // and a newline would let an operator inject a second header. Same shape
    // as `epigraph-mcp`'s `--resource-metadata-url` check.
    let env = super::check_env_gates()?;
    let webhook_secret_key = webhook_secret_key_from_env()?;

    let rate_limit = env.rate_limit;
    if rate_limit.unrecognised_switch {
        tracing::warn!(
            "EPIGRAPH_RATE_LIMIT is set to a value that is neither `on` nor `off`: rate \
             limiting is ON (only `off` disables it)"
        );
    }
    let rate_limiter = rate_limit.build();
    // The per-address limiter (backlog 20210eaa), outside authentication and
    // routing; opt-in through EPIGRAPH_RATE_LIMIT_ADDRESS_RPM, independent of
    // the principal limiter, off under EPIGRAPH_RATE_LIMIT=off.
    let address_rate_limiter = rate_limit.build_address();
    match (&address_rate_limiter, rate_limit.per_address_rpm) {
        (Some(_), Some(rpm)) => tracing::info!(
            per_address_rpm = rpm,
            trusted_proxies = %rate_limit.trusted_proxies,
            "per-address rate limiter ON: every request but /health, 401s and \
             unknown paths included, is charged to its client address before authentication"
        ),
        (None, Some(_)) => tracing::warn!(
            "EPIGRAPH_RATE_LIMIT_ADDRESS_RPM is set but EPIGRAPH_RATE_LIMIT=off: the \
             per-address rate limiter is OFF"
        ),
        _ => tracing::info!(
            "per-address rate limiter OFF (EPIGRAPH_RATE_LIMIT_ADDRESS_RPM unset): 401s and \
             unknown-path 404s are not rate limited by this process"
        ),
    }

    // Guest reads (backlog `1deb9dbf`), read here, next to the rate limit,
    // because they decide whether the guest routes get a limiter of their own
    // (the operator's ruling of 2026-11-16): with guest reads on and no
    // limiter configured, the four `/api/v1/guest/*` routes, and no other,
    // are limited at #841's default, keyed on the client address. Built by
    // the same installer as the configured limiter
    // (`RateLimitSettings::guest_default`, then `build`).
    let guest_reads = guest_reads_from_env();
    let guest_rate_limit = match guest_reads {
        crate::state::GuestReads::On => rate_limit.guest_default(),
        crate::state::GuestReads::Off => None,
    };
    let guest_rate_limiter = guest_rate_limit.as_ref().and_then(|s| s.build());

    // Serving settings (backlog ebd7952c): the log says what is in force.
    let serve = env.serve;
    tracing::info!(
        bind_ip = %serve.bind_ip,
        request_timeout_secs = ?serve.request_timeout.map(|t| t.as_secs()),
        shutdown_grace_secs = serve.shutdown_grace.as_secs(),
        max_request_bytes = serve.max_request_bytes,
        "serving settings"
    );
    // The request pool's size and statement timeout (backlog b4c4337f).
    let request_pool = env.request_pool;
    tracing::info!(
        db_max_connections = request_pool.max_connections,
        db_statement_timeout_ms = ?request_pool.statement_timeout.map(|t| t.as_millis()),
        "request pool settings"
    );
    if serve.request_timeout.is_none() {
        tracing::warn!(
            "EPIGRAPH_REQUEST_TIMEOUT_SECS=0: the request timeout is OFF; a stuck handler \
             holds its connection indefinitely"
        );
    }
    if rate_limiter.is_some() {
        tracing::info!(
            per_key_rpm = rate_limit.per_key_rpm,
            global_rpm = ?rate_limit.global_rpm,
            trusted_proxies = %rate_limit.trusted_proxies,
            "rate limiter ON: authenticated requests are charged to their principal, \
             anonymous ones to their client address (X-Forwarded-For believed only from \
             trusted_proxies)"
        );
    } else if rate_limit.switched_off {
        tracing::warn!(
            "rate limiter OFF (EPIGRAPH_RATE_LIMIT=off): no request is rate limited by this \
             process, the anonymous OAuth and elevation endpoints included"
        );
        if guest_reads == crate::state::GuestReads::On {
            tracing::warn!(
                "EPIGRAPH_RATE_LIMIT=off with EPIGRAPH_GUEST_READS=on: the guest reads under \
                 /api/v1/guest/ are UNLIMITED; any signed-out caller may read the public \
                 graph at any rate. Unset EPIGRAPH_RATE_LIMIT to limit them by default, or \
                 limit at the reverse proxy."
            );
        }
    } else if let Some(guest) = &guest_rate_limit {
        tracing::warn!(
            "rate limiter OFF except on the guest reads: EPIGRAPH_RATE_LIMIT_RPM is not set, \
             so no other request is rate limited by this process, the anonymous OAuth and \
             elevation endpoints included. Set it, or limit at the reverse proxy."
        );
        tracing::info!(
            per_key_rpm = guest.per_key_rpm,
            trusted_proxies = %guest.trusted_proxies,
            "guest routes are rate limited by default (EPIGRAPH_GUEST_READS=on): each \
             client address may make per_key_rpm requests a minute to /api/v1/guest/ \
             (X-Forwarded-For believed only from trusted_proxies). Set \
             EPIGRAPH_RATE_LIMIT_RPM to limit every route instead, or EPIGRAPH_RATE_LIMIT=off \
             to remove the limit."
        );
    } else {
        tracing::warn!(
            "rate limiter OFF: EPIGRAPH_RATE_LIMIT_RPM is not set, so no request is rate \
             limited by this process, the anonymous OAuth and elevation endpoints included. \
             Set it, or limit at the reverse proxy."
        );
    }

    // The passkey relying party (elevation plan EL-3), built by the gates.
    let passkey_config = env.passkey_config;
    let passkeys = log_passkeys(env.passkeys);

    // Configure API settings.
    //
    // `require_packet_signatures` enables the Ed25519 **payload** signature gate
    // on `POST /api/v1/submit/packet`. The verifier is implemented
    // (`routes/submit.rs:689` onwards, keyed on `agents.key_kind = 'ed25519'`),
    // so turning this on rejects unsigned and badly-signed packets rather than
    // failing closed on everything.
    //
    // The flag gates ONLY payload-level packet signatures. The old
    // request-signing middleware (`middleware::require_signature`) was deleted;
    // transport authentication is OAuth2 Bearer, unconditionally.
    //
    // The operator-facing env var name is deliberately unchanged.
    let require_packet_signatures = std::env::var("EPIGRAPH_REQUIRE_SIGNATURES")
        .ok()
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    // Public HTTPS base URL this API is reachable at externally (no trailing
    // slash), used to build OAuth discovery documents and consent/redirect
    // links. Defaults to localhost for local dev/CI (read by the gates).
    let public_base_url = env.public_base_url;
    // Re-open the pre-PR-02 allow-all identity posture. Default false: a
    // provider with no `allowed_emails`/`allowed_domains` provisions NOBODY,
    // and under EPIGRAPH_ENV=production that combination refuses to boot at all
    // (see oauth::providers::build_registry).
    //
    // EPIGRAPH_ENV is introduced by PR-02. Read ONCE here and threaded into
    // build_registry, rather than read inside it: a hidden env read in a
    // helper is untestable without mutating process state.
    //
    // UNSET means production. That is the whole point — EPIGRAPH_ENV is new, so
    // it is unset in every deployment that exists today, which is exactly the
    // population the boot assertion is for. Set it explicitly to "development" /
    // "test" / "ci" / "local" (see providers::NON_PRODUCTION_ENVS) to downgrade
    // the empty-allowlist abort to a warning so dev and CI still run.
    let epigraph_env = std::env::var("EPIGRAPH_ENV").unwrap_or_default();
    let allow_all_identities =
        std::env::var("EPIGRAPH_ALLOW_ALL_IDENTITIES").as_deref() == Ok("true");
    let config = ApiConfig {
        require_packet_signatures,
        // EPIGRAPH_MAX_REQUEST_BYTES; 10 MiB by default (figure evidence
        // carries base64 images).
        max_request_size: serve.max_request_bytes,
        public_base_url,
        allow_all_identities,
    };

    // RFC 9728 resource-metadata URL, advertised in the `WWW-Authenticate`
    // challenge on every 401; validated by the gates.
    let resource_metadata_url = env.resource_metadata_url;
    crate::errors::init_resource_metadata_url(Some(resource_metadata_url.clone()));
    tracing::info!(
        resource_metadata_url = %resource_metadata_url,
        "401 responses will advertise this resource-metadata URL"
    );

    // Create embedding service for semantic search. The provider KIND decides
    // whether this process's inline write paths may STORE its vectors
    // (`AppState::storing_embedding_service`, backlog 211bd623): only the
    // provider that owns `claims.embedding` may, the rule the
    // `embedding_generation` job handler in the `drain_jobs` timer (D9)
    // already applies. A non-owning provider still serves query embedding.
    let (embedding_service, provider_kind) =
        crate::embedding_restore::embedding_service_from_env().map_err(BootRefusal::NotUnicode)?;
    if !provider_kind.may_restore_claim_embeddings() {
        tracing::warn!(
            provider = provider_kind.as_str(),
            "Embedding provider does not own claims.embedding: this process will store NO \
             claim or evidence vectors (claims written here are unembedded until a backfill \
             by the owning provider); query embedding is unaffected"
        );
    }

    let scoped = connect_request_pool(&request_pool).await?;
    migrate_if_asked().await?;

    // Operator decision D9: no maintenance pool, no job pool, no job runner
    // and no reaper in this process, and the administrative cascade is
    // never enabled here. Every cascade a request triggers is deferred and
    // recorded in the act's own transaction (`cascade.deferred`), and the
    // replay timer applies it; the job queue is the drain timer's. The
    // connection budget is therefore the application pool alone
    // (`docs/deploy.md` §1c-bis).
    tracing::info!(
        target: "tenancy.maintenance",
        "{}",
        epigraph_db::MAINTENANCE_SURFACE_NOT_SERVED
    );
    // The database-posture gates (`check_db_posture`, whose doc gives the
    // order and each gate's reason): the pgvector floor (backlog
    // e30316ae); the TEST-ONLY software-attestation flag (elevation plan
    // EL-3, EQ-1 (a)) on a database armed for operator binding, checked
    // before OQ-7 so the flag is the reason printed; OQ-7 (b)'s refusal of
    // a privileged DSN of an armed database (migration 122; one code path,
    // every environment, no override; an unarmed database is not
    // refused); the PR-16 tenancy-trigger assertion; the connection-posture
    // warnings; and PR-17's staged RLS posture assertion. A refusal is
    // returned with its reason, before anything is spawned or served.
    let allows_software = passkey_config
        .as_ref()
        .is_some_and(epigraph_passkey::PasskeyConfig::allows_software_attestation);
    super::check_db_posture(
        scoped.inner(),
        super::DbPostureOptions {
            unit: "epigraph-api",
            allows_software_attestation: allows_software,
        },
    )
    .await?;

    // The API's own edge signing key (ruling R-50): unset = unsigned edges,
    // logged once; set but unusable = refuse to start.
    // A borrowed key (another agent's, or not the named signer's) is
    // refused unless the operator overrides it (backlog d03c7e78). This
    // boot reads the variables; `edge_signer` takes their values.
    let expected_signer = crate::edge_signer::parse_expected_signer(
        // Lossy, so a value that is not UTF-8 fails the parse instead of
        // reading as unset.
        std::env::var_os(crate::edge_signer::ENV_SIGNER_AGENT_ID)
            .map(|v| v.to_string_lossy().into_owned())
            .as_deref(),
    )
    .map_err(BootRefusal::EdgeSigner)?;
    let edge_signer = crate::edge_signer::boot(
        scoped.inner(),
        crate::unicode_value(
            crate::edge_signer::ENV_KEY_FILE,
            std::env::var_os(crate::edge_signer::ENV_KEY_FILE),
        )
        .map_err(BootRefusal::NotUnicode)?
        .as_deref(),
        expected_signer,
        crate::edge_signer::BorrowedSigner::from_env_value(
            std::env::var(crate::edge_signer::ENV_ALLOW_BORROWED_SIGNER)
                .ok()
                .as_deref(),
        ),
    )
    .await
    .map_err(BootRefusal::EdgeSigner)?;
    // For the running watches, spawned once nothing below can refuse.
    let watch_pool = scoped.inner().clone();
    let state = AppState::with_scoped_pool(scoped, config)
        .with_embedding_service(embedding_service)
        .with_embedding_provider(provider_kind)
        .with_admin_cascade(false)
        .with_run_tokens(run_tokens_from_env())
        .with_run_token_models(crate::oauth::run_token::RunTokenModels::from_env())
        // The browser OAuth flow's legacy redirect fallback, read once
        // here rather than on every auth-url/exchange request.
        .with_legacy_redirect_uri(std::env::var("EPIGRAPH_REDIRECT_URI").ok())
        .with_token_exchange_audiences(token_exchange_audiences_from_env())
        .with_oauth_redirect_origins(oauth_redirect_origins_from_env()?)
        .with_assertion_v1(assertion_v1_from_env()?)
        // The analyze route's LLM provider, read once here rather than on
        // every request (backlog e8e14178). Only a `genai` build (which
        // implies `db`) asks it.
        .with_llm_provider(crate::llm_provider::LlmProviderSetting::from_env())
        .with_bp_apply(bp_apply_from_env())
        .with_bp_max_concurrent(bp_max_concurrent_from_env())
        .with_guest_reads(guest_reads)
        .with_explorer_base(env.explorer_base)
        .with_passkeys(passkeys)
        .with_edge_signer(edge_signer.clone());

    // Prime the entity_types registry cache. `with_db` is sync and can't
    // SELECT, so the cache loads here — after migrations (054 seeds the
    // registry) and after the pool is live. A failure is fatal: an empty
    // cache would 400 every edge write at the validity gate.
    state
        .load_entity_type_cache()
        .await
        .map_err(failed("Failed to load entity_types registry cache"))?;
    tracing::info!("entity_types registry cache loaded");

    // The token keys the gates admitted, read once there: the state serves
    // with exactly the config that passed, and its search cursors are MACed
    // under the key derived from the same secret.
    let state = state
        .with_jwt_config(env.jwt_config)
        .with_search_cursor_key(env.search_cursor_key);

    // Load external identity providers from providers.toml.
    // EPIGRAPH_PROVIDERS_CONFIG overrides the default path. Missing config is
    // a hard startup error to prevent silent degradation to an empty registry.
    let state = {
        let providers_path = std::env::var("EPIGRAPH_PROVIDERS_CONFIG")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from("providers.toml"));
        // build_registry now returns Err (rather than only warning) when a
        // provider has an empty identity allowlist, allow_all_identities is
        // false and EPIGRAPH_ENV does not name a non-production environment.
        // That refuses the start.
        let providers = crate::oauth::providers::build_registry(
            providers_path.as_path(),
            allow_all_identities,
            &epigraph_env,
        )
        .map_err(failed("failed to build providers registry"))?;
        state.with_providers(providers)
    };

    // Install the limiter built above (or none when it is off).
    let state = match rate_limiter {
        Some(limiter) => state.with_rate_limiter(limiter),
        None => state,
    };
    // And the guest reads' default limiter, when it applies (see above).
    let state = match guest_rate_limiter {
        Some(limiter) => state.with_guest_rate_limiter(limiter),
        None => state,
    };
    // And the per-address limiter, when configured (see above).
    let state = match address_rate_limiter {
        Some(limiter) => state.with_address_rate_limiter(limiter),
        None => state,
    };

    // And for as long as it serves: the deploy order starts this unit
    // before the database is armed, so the boot check alone would let a
    // privileged DSN keep serving once it is (review R2-OQ-COR-1). The
    // watch re-reads the posture and exits the process on that state. ONE
    // watch, with the software-attestation flag's rule ahead of OQ-7's
    // (a second watch would race OQ-7's to name the reason).
    epigraph_db::operator_binding::spawn_posture_watch(
        watch_pool.clone(),
        "epigraph-api",
        crate::passkey_boot::running_stop(allows_software),
    );
    // While it serves, a key the verifier stops admitting (revoked, rotated
    // out, window closed) stops the process, as it would refuse the boot.
    if let Some(signer) = &edge_signer {
        crate::edge_signer::spawn_admission_watch(
            watch_pool,
            std::sync::Arc::clone(signer),
            std::env::var(crate::edge_signer::ENV_RECHECK_SECS)
                .ok()
                .as_deref(),
        );
    }

    // Hydrate the in-process webhook store from `webhook_subscriptions`
    // (migration 085, PR-10). Before this table existed the store was empty on
    // every boot, so every deploy silently unsubscribed everyone and the
    // symptom — a webhook that stops firing — was indistinguishable from an idle
    // corpus.
    //
    // A hydration failure is logged, not fatal. The server is useful without
    // webhooks; refusing to boot because a delivery cache could not be filled
    // would convert a degraded feature into an outage. It fails in the closed
    // direction anyway: an empty store delivers nothing.
    //
    // The mapping itself lives in `crate::state::hydrate_webhook_store`
    // rather than here, so it is reachable from a test on its own.
    match crate::state::hydrate_webhook_store(&state.db_pool, &state.webhook_store).await {
        Ok(count) => {
            tracing::info!(count, "webhook subscriptions hydrated");
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "failed to hydrate webhook subscriptions; the fan-out will \
                 deliver nothing until the next successful registration"
            );
        }
    }

    let webhook_delivery_config = WebhookDeliveryConfig {
        secret_key: webhook_secret_key.clone(),
        ..WebhookDeliveryConfig::default()
    };

    // Start webhook dispatcher (subscribes to event bus for delivery)
    let webhook_subscription = start_webhook_dispatcher(
        &state.event_bus,
        state.db_pool.clone(),
        state.webhook_store.clone(),
        webhook_delivery_config,
    );
    tracing::info!("Webhook dispatcher started");

    let metrics = Arc::new(Metrics::new());
    let tenancy_sampler = spawn_tenancy_sampler(&state, &metrics);

    // The request-id, trace and timeout layers wrap the whole router
    // (`crate::serving::apply_layers`).
    let router = create_router_with_extensions(state.clone(), extensions)
        .layer(axum::Extension(metrics.clone()));
    // Absent when no key is configured; `register_webhook` reads it as an
    // `Option` and answers 503 without it.
    let router = match webhook_secret_key {
        Some(key) => router.layer(axum::Extension(key)),
        None => router,
    };
    let router = crate::serving::apply_layers(router, &serve);

    let metrics_listener = spawn_metrics_listener(metrics.clone()).await;

    Ok((
        router,
        BootHandles {
            serve,
            state,
            metrics,
            webhook_subscription,
            tenancy_sampler,
            metrics_listener,
        },
    ))
}

/// A startup step that failed with `error`, as [`BootRefusal::Startup`].
fn failed<E: std::fmt::Debug>(step: &'static str) -> impl FnOnce(E) -> BootRefusal {
    move |error| BootRefusal::Startup(format!("{step}: {error:?}"))
}

/// Log which belief modes and calibration this process runs with.
fn journal_belief_modes_and_calibration() {
    tracing::info!(
        belief_modes = %epigraph_engine::belief_modes::current().summary(),
        "belief modes read at startup"
    );
    // A typo runs the flag's default; logged here, under this
    // crate's target, because the engine logs nothing and the default filter must keep
    // the warning.
    for flag in epigraph_engine::belief_modes::unrecognised() {
        tracing::warn!("belief-mode flag ignored: {flag}");
    }
    // Calibration (backlog 7cb71243): resolved and journalled at boot, like the
    // belief modes, so a CALIBRATION_PATH that does not load or an empty
    // evidence-type vocabulary is reported at startup. Reported, not fatal.
    tracing::info!(
        calibration = %epigraph_engine::calibration::CalibrationConfig::cached_source(),
        "calibration loaded at startup"
    );
    for problem in epigraph_engine::calibration::CalibrationConfig::startup_problems() {
        tracing::error!("calibration: {problem}");
    }
    for warning in epigraph_engine::calibration::CalibrationConfig::startup_warnings() {
        tracing::warn!("calibration: {warning}");
    }
}

/// The key that seals webhook signing secrets, or `None` when unset.
fn webhook_secret_key_from_env() -> Result<Option<Arc<WebhookSecretKey>>, BootRefusal> {
    // The key that seals webhook signing secrets at rest (migration 408). Read
    // ONCE here and handed to registration (a router `Extension`) and to the
    // dispatcher; nothing reads the environment per request. Both unset is
    // not fatal (the server is useful without webhooks) but it is loud:
    // registration answers 503 and no stored subscription is delivered to.
    // Configured WRONGLY (one variable without the other, a key that is not
    // 32 bytes of standard base64, a blank key id) refuses the boot, like the
    // sibling key variables: a typo must not become a silent outage of every
    // stored subscription. Read here, before any connection, so the refusal
    // does not wait on the database (the rate-limit block's precedent). Only
    // variable NAMES and the key id are ever logged, never the key.
    let key = match WebhookSecretKey::from_env() {
        Ok(Some(key)) => {
            tracing::info!(key_id = key.key_id(), "webhook secret key loaded");
            Some(Arc::new(key))
        }
        Ok(None) => {
            tracing::warn!(
                "{WEBHOOK_SECRET_KEY_ENV} / {WEBHOOK_SECRET_KEY_ID_ENV} are not set: \
                 POST /api/v1/webhooks answers 503 and stored subscriptions are not delivered"
            );
            None
        }
        Err(e) => {
            return Err(BootRefusal::WebhookSecretKey(e));
        }
    };
    Ok(key)
}

/// Log what the passkey relying party is, and share it.
fn log_passkeys(
    passkeys: Option<epigraph_passkey::Passkeys>,
) -> Option<Arc<epigraph_passkey::Passkeys>> {
    match passkeys {
        None => {
            tracing::info!(
                target: "elevate",
                "passkeys not configured (EPIGRAPH_WEBAUTHN_RP_ID / _ORIGIN unset): the \
                 enrollment ceremony answers 503"
            );
            None
        }
        Some(rp) => {
            tracing::info!(
                target: "elevate",
                rp_id = %rp.config().rp_id,
                origin = %rp.config().origin,
                software_attestation = rp.config().allows_software_attestation(),
                synced_anchored = rp.allows_synced_anchored(),
                "passkey relying party configured"
            );
            // The Android attestation status list's age, so a refresh job
            // that stopped shows before the 48h refusal (never refuses boot).
            match rp.android_status_report(std::time::SystemTime::now()) {
                None => {}
                Some(Ok(r)) if r.freshness == epigraph_passkey::android::StatusFreshness::Fresh => {
                    tracing::info!(
                        target: "elevate",
                        path = %r.path.display(),
                        age_hours = r.age.as_secs() / 3600,
                        entries = r.entries,
                        "Android attestation status list"
                    );
                }
                Some(Ok(r)) => tracing::warn!(
                    target: "elevate",
                    path = %r.path.display(),
                    age_hours = r.age.as_secs() / 3600,
                    entries = r.entries,
                    freshness = ?r.freshness,
                    "the Android attestation status list is older than 24h: its refresh job has \
                     missed a run; past 48h every Android enrollment and anchor is refused"
                ),
                Some(Err(why)) => tracing::warn!(
                    target: "elevate",
                    reason = %why,
                    "the Android attestation status list cannot be checked; Android enrollments \
                     and anchors are refused until it can"
                ),
            }
            Some(Arc::new(rp))
        }
    }
}

/// Connect the request pool and prove that session GUCs survive on it.
async fn connect_request_pool(
    request_pool: &RequestPoolSettings,
) -> Result<epigraph_db::ScopedPool, BootRefusal> {
    let database_url = std::env::var("DATABASE_URL").map_err(|e| {
        BootRefusal::Startup(match e {
            std::env::VarError::NotPresent => {
                format!("DATABASE_URL must be set when running with db feature: {e:?}")
            }
            // Not `e`: its text is the value, which holds a password.
            std::env::VarError::NotUnicode(_) => {
                "DATABASE_URL is not valid UTF-8 (its value is not shown)".to_owned()
            }
        })
    })?;
    tracing::info!("Connecting to PostgreSQL...");

    // Constructed through ScopedPool, not `PgPool::connect`, and that is
    // load-bearing rather than stylistic: `PgPoolOptions::after_release` —
    // the hook that scrubs a released connection's tenancy GUCs, and the
    // single mechanism standing between a recycled connection and a
    // cross-tenant read — can only be installed at pool BUILD time, and
    // `PgPool` exposes no setter for it. A pool built any other way cannot
    // have the scrub retrofitted, so the control would exist only under
    // test.
    let guc_mode = epigraph_db::SessionGucMode::from_env(
        std::env::var("EPIGRAPH_SESSION_GUC_MODE")
            .unwrap_or_default()
            .as_str(),
    );
    // `connect_recording_elevated_access`: this process RECORDS every
    // elevated access (the router's per-access recorder layer, elevation
    // plan EL-8), so its pool declares the recorder, migration 125's second
    // key. Sizing and statement timeout are EPIGRAPH_DB_MAX_CONNECTIONS
    // and EPIGRAPH_DB_STATEMENT_TIMEOUT_MS (read by the environment gates;
    // unset, ten and five minutes).
    let scoped = epigraph_db::ScopedPool::connect_recording_elevated_access(
        &database_url,
        guc_mode,
        request_pool.pool_options(),
    )
    .await
    .map_err(failed("Failed to connect to PostgreSQL"))?;
    // PR-06 stops discarding the `ScopedPool`. `AppState` now carries it
    // alongside the inner `PgPool`, because `Viewer::system` requires a
    // `MaintenanceLease` and `ScopedPool::unscoped_for_maintenance` is the
    // only mint — a process that throws the `ScopedPool` away can never
    // construct a bypass viewer for its own backfill routes. Most handlers
    // still read the raw pool; the conversion target is `AppState::read_as`
    // (reads) and `ScopedPool::begin_as` (writes) — NOT `acquire_as`, which
    // hard-refuses `EPIGRAPH_SESSION_GUC_MODE=transaction`, the pooler
    // fallback this same file advertises to operators a few lines below.
    // `epigraph-db/tests/no_unscoped_pool.rs` is the register of what
    // remains. (This comment previously named `acquire_as` and PR-07/PR-17;
    // both were stale.) PR-15 gave this pool a maintenance *sibling*; D9
    // removed it again, so `AppState::maintenance_viewer` refuses (the
    // routes that used it answer 501 MOVED) and this pool is the process's
    // only one.
    tracing::info!("PostgreSQL connected");

    // Plan §0.5 boot probe. Session-scoped `set_config` is the whole
    // mechanism by which a request's group set reaches the RLS policies; if
    // the deployment sits behind a transaction-mode pooler the GUCs silently
    // vanish between statements and every policy collapses to
    // `visibility = 'public'`. That is a fail-CLOSED data-loss shape, not an
    // error, so it must be caught at boot rather than in production traffic.
    //
    // It lives on ScopedPool rather than on AppState because
    // `AppState::with_db` is sync and receives a possibly-lazy pool — the
    // same wall `load_entity_type_cache` exists to work around.
    if guc_mode == epigraph_db::SessionGucMode::Transaction {
        tracing::warn!(
            "EPIGRAPH_SESSION_GUC_MODE=transaction — skipping the session-GUC probe. \
             Every scoped read will run inside begin_as, at a cost of two extra round \
             trips. Unset this variable on a session-mode endpoint."
        );
    } else {
        scoped.probe_session_gucs().await.map_err(failed(
            "FATAL: session GUCs do not survive between statements on one pooled connection. \
             This deployment is behind a transaction-mode pooler. Set \
             EPIGRAPH_SESSION_GUC_MODE=transaction to switch every read to begin_as, \
             or point DATABASE_URL at a session-mode endpoint.",
        ))?;
        tracing::info!("Session-GUC probe passed");
    }
    Ok(scoped)
}

/// Apply pending migrations, when `EPIGRAPH_MIGRATE_ON_BOOT` asks for it.
async fn migrate_if_asked() -> Result<(), BootRefusal> {
    // Migrations 074/075/084 are DESIGNED to RAISE when their tenancy
    // preconditions do not hold, and a failure here refuses the
    // start — so an environment that ships them without an operator in the
    // loop gets an api process that fails on EVERY boot. Migrations now run only when
    // explicitly asked for; `epigraph-migrate` (ExecStartPre=) is the
    // supported path and is unchanged.
    if crate::should_migrate_on_boot(std::env::var("EPIGRAPH_MIGRATE_ON_BOOT").ok().as_deref()) {
        // On the MIGRATION DSN, not on the request pool (backlog
        // e1b96df7): migrating needs DDL privilege, which the application
        // role must not have, so on a deployment that has split the
        // credentials the request pool cannot migrate at all. Same rule as
        // `epigraph-migrate`: MIGRATION_DATABASE_URL, falling back to
        // DATABASE_URL with a WARN.
        let dsn = match crate::migrate::migration_dsn_from_env() {
            Ok(dsn) => dsn,
            Err(reason) => {
                return Err(BootRefusal::MigrationDsn(reason));
            }
        };
        if dsn.fell_back() {
            tracing::warn!("{}", crate::migrate::MIGRATION_DSN_FALLBACK_WARNING);
        }
        tracing::info!(
            dsn_var = dsn.var,
            "migrating on boot over the migration DSN"
        );
        // A short-lived pool on the MIGRATION DSN (DDL privilege, a
        // stronger role than the maintenance one), built only under
        // EPIGRAPH_MIGRATE_ON_BOOT by the shared constructor and closed
        // below, before this process serves anything.
        let migration_pool = match crate::migrate::connect_migration_pool(&dsn).await {
            Ok(p) => p,
            Err(e) => {
                return Err(BootRefusal::MigrationDatabase {
                    var: dsn.var,
                    error: e.to_string(),
                });
            }
        };
        // Same schema-head checks as `epigraph-migrate` (issue #492): a
        // database carrying migrations this binary does not embed is
        // refused unless EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD opts in to the
        // rollback case.
        let migrated =
            crate::run_migrations(&migration_pool, crate::migrate::MigrateOptions::from_env())
                .await;
        migration_pool.close().await;
        let report = migrated.map_err(|e| {
            BootRefusal::Startup(format!("Failed to apply pending migrations: {e}"))
        })?;
        tracing::info!(
            db_head = report.db_head,
            binary_head = report.binary_head,
            applied = report.applied_this_run,
            db_ahead = report.db_ahead,
            ahead = ?report.ahead,
            "Migrations up to date"
        );
    } else {
        tracing::info!(
            "EPIGRAPH_MIGRATE_ON_BOOT unset — skipping migrations; run `epigraph-migrate`"
        );
    }
    Ok(())
}

/// Spawn the task that samples the tenancy gauges into `metrics`.
fn spawn_tenancy_sampler(state: &AppState, metrics: &Arc<Metrics>) -> JoinHandle<()> {
    // ---------------------------------------------------------------------
    // Tenancy undeclared-write sampler (PR-12).
    //
    // Feeds `epigraph_tenancy_undeclared_writes`, the gauge plan §9.2's
    // week-11b gate reads before migration 074 turns migration 070 arm (a)'s
    // `RAISE WARNING` into a hard `23502`.
    //
    // WHY A TASK AND NOT A COLLECTOR. `prometheus_client` does expose
    // `Registry::register_collector`, but `Collector::encode` is SYNCHRONOUS
    // and cannot await an sqlx query, so the value has to be pushed in. That is
    // the whole reason this lives in the boot and not in `metrics.rs`.
    //
    // WHY NOT IN A HANDLER. `no_bypass_in_handlers.rs` and
    // `viewer_route_table_lint.rs` both police request handlers; more to the
    // point, `public_router_allowlist.rs::metrics_is_not_registered_on_either_router`
    // asserts `routes/mod.rs` mentions neither `/metrics` nor `metrics_router`.
    // This adds no route at all — it writes into the same `Arc<Metrics>` the
    // internal listener below already serves.
    //
    // It needs no `Viewer`: `tenancy_undeclared_writes` is an operational
    // counter with no content and no `owner_group_id` (see
    // `CorpusStatsRepository::undeclared_writes_today`).
    //
    // A sampling failure is logged and retried, never fatal: a database blip
    // must not take the API down, and a stale gauge is visible in the
    // scrape's staleness rather than silently reading zero.
    let sampler_pool = state.db_pool.clone();
    // PR-17's canary rides the SAME tick. `AppState` is cheap to clone
    // (every field behind it is an `Arc` or a pool handle) and
    // `sample_canary` needs the state, not the bare pool, so the probe and
    // the boot assertion read through one definition
    // (`AppState::rls_canary_visible`) rather than two copies of the SQL.
    let canary_state = state.clone();
    let sampler_metrics = metrics.clone();
    let interval_secs: u64 = std::env::var("EPIGRAPH_TENANCY_GAUGE_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    // THE SAMPLER IS STATEFUL, which is why it is a type in
    // `crate::tenancy_gauge` and not a closure here: a pass that
    // writes only the rows its query returned can never take a series back
    // DOWN, and `undeclared_writes_today` filters on `current_date`, so the
    // day after an undeclared write the gauge would keep yesterday's value
    // for the life of the process. See that module for the whole argument.
    let task = tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(interval_secs.max(1)));
        let mut sampler = crate::tenancy_gauge::TenancyGaugeSampler::new();
        loop {
            ticker.tick().await;
            if let Err(e) = sampler.sample(&sampler_pool, &sampler_metrics).await {
                tracing::warn!(
                    error = %e,
                    "tenancy undeclared-write sampler failed; gauge will go stale"
                );
            }
            // FINAL-PLAN §6.7's re-key backlog rides the same tick, for
            // the same reason the canary does: one interval for an
            // operator to keep in step, and no second pool of connections
            // held for periodic work. A failed count exports -1.
            if let Err(e) = sampler
                .sample_reseal_required(&sampler_pool, &sampler_metrics)
                .await
            {
                tracing::warn!(
                    error = %e,
                    "groups reseal-required sampler failed; exporting -1 (unmeasured)"
                );
            }
            // Returns no error by design: a canary probe that fails must
            // export -1 ("unmeasured"), never the previous value and never
            // zero. See `TenancyGaugeSampler::sample_canary`.
            sampler.sample_canary(&canary_state, &sampler_metrics).await;
        }
    });
    tracing::info!(
        interval_secs,
        "Tenancy undeclared-write gauge sampler started"
    );
    task
}

/// Bind and spawn the internal metrics listener.
async fn spawn_metrics_listener(metrics: Arc<Metrics>) -> Option<JoinHandle<()>> {
    // ---------------------------------------------------------------------
    // Internal metrics listener (PR-03, §10.3 Q1 option (a)).
    //
    // `/metrics` no longer exists on the application router. Prometheus text
    // exposition is an operational surface: it enumerates counters that
    // describe corpus activity, and with the application router now
    // authenticated by default, leaving one unauthenticated route open to the
    // internet would be the single exception that swallows the rule.
    //
    // It binds to 127.0.0.1 by default, so a scraper must be on the host or
    // inside the network namespace. Set EPIGRAPH_METRICS_ADDR to widen it
    // deliberately (e.g. "0.0.0.0:9090" inside a private network).
    //
    // SPAWNED BY THE BOOT ON PURPOSE — not by the caller, whose plain and TLS
    // listeners are separate paths: a listener spawned on one of them would
    // leave the other with no metrics at all, and the failure would be silent.
    //
    // A bind failure is a warning, not an abort: losing metrics must not take
    // the API down with it. It is logged loudly enough to alert on.
    let metrics_addr =
        std::env::var("EPIGRAPH_METRICS_ADDR").unwrap_or_else(|_| "127.0.0.1:9090".to_string());
    match tokio::net::TcpListener::bind(&metrics_addr).await {
        Ok(metrics_listener) => {
            tracing::info!(
                addr = %metrics_addr,
                "Internal metrics listener started — update the Prometheus \
                 scrape target: /metrics is no longer on the application port"
            );
            let metrics_app = crate::metrics::metrics_router(metrics);
            Some(tokio::spawn(async move {
                if let Err(e) = axum::serve(metrics_listener, metrics_app).await {
                    tracing::error!(error = %e, "Internal metrics listener stopped");
                }
            }))
        }
        Err(e) => {
            tracing::error!(
                addr = %metrics_addr,
                error = %e,
                "Failed to bind the internal metrics listener; metrics will not \
                 be scrapeable. The API continues to serve."
            );
            None
        }
    }
}

/// `EPIGRAPH_BP_APPLY`, as the belief modes read it at boot: whether
/// `POST /api/v1/bp/propagate` may write its results
/// (`crate::state::BpApply`). BP apply is retired and OFF by default; a
/// value that is neither `on` nor `off` is reported with the other belief-mode
/// typos at boot, and ON is logged, so a journal shows which processes were
/// armed.
fn bp_apply_from_env() -> crate::state::BpApply {
    use crate::state::BpApply;
    let switch = epigraph_engine::belief_modes::current().bp_apply();
    if switch == BpApply::On {
        tracing::warn!(
            "EPIGRAPH_BP_APPLY=on: POST /api/v1/bp/propagate may write BP results to atom \
             claims (BP apply is retired; compounds are never written)"
        );
    }
    switch
}

/// `EPIGRAPH_BP_MAX_CONCURRENT`, read once at boot: how many
/// `POST /api/v1/bp/propagate` runs may be in flight at once
/// (`AppState::bp_runs`, backlog b02347c6). Unset is the default; a value
/// that is not a non-negative integer, or is above the runtime semaphore's
/// maximum, is warned about and the default is used. `0` refuses every run.
fn bp_max_concurrent_from_env() -> usize {
    use crate::state::{parse_bp_max_concurrent, BP_MAX_CONCURRENT_DEFAULT, BP_MAX_CONCURRENT_ENV};
    match std::env::var(BP_MAX_CONCURRENT_ENV) {
        Err(_) => BP_MAX_CONCURRENT_DEFAULT,
        Ok(raw) => match parse_bp_max_concurrent(&raw) {
            Some(limit) => {
                tracing::info!(
                    limit,
                    "EPIGRAPH_BP_MAX_CONCURRENT: concurrent BP runs capped"
                );
                limit
            }
            None => {
                tracing::warn!(
                    value = %raw,
                    default = BP_MAX_CONCURRENT_DEFAULT,
                    "EPIGRAPH_BP_MAX_CONCURRENT is not a non-negative integer the semaphore can hold; using the default"
                );
                BP_MAX_CONCURRENT_DEFAULT
            }
        },
    }
}

/// `EPIGRAPH_GUEST_READS`, read once at boot: whether the anonymous guest
/// reads under `/api/v1/guest/` answer (`crate::state::GuestReads`).
/// OFF unless the value is exactly `on`; logged either way, so a journal
/// shows whether the public graph is open to signed-out callers.
fn guest_reads_from_env() -> crate::state::GuestReads {
    use crate::state::{GuestReads, GUEST_READS_ENV};
    let raw = std::env::var(GUEST_READS_ENV).ok();
    if GuestReads::is_unrecognised(raw.as_deref()) {
        tracing::warn!(
            value = raw.as_deref().unwrap_or_default(),
            "EPIGRAPH_GUEST_READS is set to a value that is neither `on` nor `off`: guest \
             reads stay OFF on this process (only `on` enables them)"
        );
    }
    let switch = GuestReads::parse(raw.as_deref());
    if switch == GuestReads::On {
        tracing::warn!(
            "EPIGRAPH_GUEST_READS=on: every `visibility = 'public'` claim, edge and theme \
             count is readable WITHOUT a credential under /api/v1/guest/"
        );
    } else {
        tracing::info!("guest reads OFF: /api/v1/guest/ answers 404");
    }
    switch
}

/// `EPIGRAPH_TOKEN_EXCHANGE_AUDIENCES`, read once at boot: the federation
/// extensions the RFC 8693 token-exchange grant may mint for. Logged either
/// way, so a journal shows whether a gateway's exchanges can succeed.
fn token_exchange_audiences_from_env() -> crate::oauth::token_exchange::TokenExchangeAudiences {
    let audiences = crate::oauth::token_exchange::TokenExchangeAudiences::from_env();
    if audiences.as_slice().is_empty() {
        tracing::info!(
            "EPIGRAPH_TOKEN_EXCHANGE_AUDIENCES unset: the token-exchange grant refuses every \
             audience (a federation gateway's calls to its extensions will fail)"
        );
    } else {
        tracing::info!(
            audiences = ?audiences.as_slice(),
            "token-exchange grant may mint extension-audience tokens"
        );
    }
    audiences
}

/// `EPIGRAPH_OAUTH_REDIRECT_ORIGINS`, read once at boot: the extra HTTPS
/// origins `/oauth/register` accepts redirect URIs on. An entry that is not
/// exactly an https origin REFUSES the boot, so a typo never silently changes
/// the allowlist. Logged when set.
fn oauth_redirect_origins_from_env() -> Result<crate::oauth::redirect::RedirectOrigins, BootRefusal>
{
    let origins = crate::oauth::redirect::RedirectOrigins::from_env()
        .map_err(|e| BootRefusal::Startup(format!("refusing to start: {e}")))?;
    if !origins.to_strings().is_empty() {
        tracing::warn!(
            origins = ?origins.to_strings(),
            "extra OAuth redirect origins configured: dynamic client registration accepts \
             redirect URIs on these origins"
        );
    }
    Ok(origins)
}

/// `EPIGRAPH_ASSERTION_V1`, read once at boot: whether a version-1 agent
/// assertion (bound to no issuer) is still accepted. Unset is `accept`; a
/// value that is neither `accept` nor `refuse` REFUSES the boot, so a typo
/// never silently changes which assertions authenticate. Logged when `refuse`.
fn assertion_v1_from_env() -> Result<crate::oauth::assertion::AssertionV1Policy, BootRefusal> {
    let policy = crate::oauth::assertion::AssertionV1Policy::from_env()
        .map_err(|e| BootRefusal::Startup(format!("refusing to start: {e}")))?;
    tracing::info!(
        policy = policy.as_str(),
        "version-1 agent assertions (bound to no issuer): {}",
        policy.as_str()
    );
    Ok(policy)
}

/// `EPIGRAPH_RUN_TOKENS`, read once at boot: whether this process admits a
/// delegated run token (`epigraph_db::RunTokens`). Logged when ON, so a
/// journal shows which processes were armed.
fn run_tokens_from_env() -> epigraph_db::RunTokens {
    let raw = std::env::var(epigraph_db::RUN_TOKENS_ENV).ok();
    if epigraph_db::RunTokens::is_unrecognised(raw.as_deref()) {
        tracing::warn!(
            value = raw.as_deref().unwrap_or_default(),
            "EPIGRAPH_RUN_TOKENS is set to a value that is neither `on` nor `off`: delegated \
             run tokens stay OFF on this process (only `on` admits them)"
        );
    }
    let switch = epigraph_db::RunTokens::parse(raw.as_deref());
    if switch == epigraph_db::RunTokens::On {
        tracing::warn!(
            "EPIGRAPH_RUN_TOKENS=on: delegated run tokens are admitted where their delegation \
             is live"
        );
    }
    switch
}
