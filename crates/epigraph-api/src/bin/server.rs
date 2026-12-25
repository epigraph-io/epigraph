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
use epigraph_api::metrics::Metrics;
use epigraph_api::routes::webhooks::{
    start_webhook_dispatcher, WebhookDeliveryConfig, WebhookSecretKey, WEBHOOK_SECRET_KEY_ENV,
    WEBHOOK_SECRET_KEY_ID_ENV,
};
use epigraph_api::{create_router, ApiConfig, AppState};
use std::sync::Arc;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--export-openapi") {
        let spec = epigraph_api::openapi::openapi_spec();
        let json = spec
            .to_pretty_json()
            .expect("Failed to serialize OpenAPI spec");
        println!("{}", json);
        return;
    }
    // Before tracing starts (its lines go to stdout) and before any gate or
    // connection: stdout is the JWK Set alone. Lossy, so a key that is not
    // UTF-8 is refused as malformed, not reported as unset.
    if args.iter().any(|arg| arg == "--print-jwks") {
        let signing_key = std::env::var_os(epigraph_auth::JWT_SIGNING_KEY_VAR);
        let signing_key = signing_key.as_deref().map(std::ffi::OsStr::to_string_lossy);
        match epigraph_api::boot::public_jwks_json(signing_key.as_deref()) {
            Ok(jwks) => println!("{jwks}"),
            Err(reason) => {
                eprintln!("ERROR: --print-jwks: {reason}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Initialize tracing subscriber for structured logging.
    //
    // When the `otel` feature is enabled and OTEL_EXPORTER_OTLP_ENDPOINT is
    // set, an additional OpenTelemetry layer is attached that exports spans via
    // OTLP (gRPC) to the configured collector endpoint.  Otherwise only the
    // human-readable stderr formatter is used.
    #[cfg(not(feature = "otel"))]
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,epigraph_api=debug".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    #[cfg(feature = "otel")]
    {
        // TODO(otel): When deploying with OTLP support, initialise the pipeline here:
        //
        //   let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
        //   if let Some(endpoint) = otlp_endpoint {
        //       let exporter = opentelemetry_otlp::new_exporter()
        //           .tonic()
        //           .with_endpoint(endpoint);
        //       let tracer = opentelemetry_otlp::new_pipeline()
        //           .tracing()
        //           .with_exporter(exporter)
        //           .with_trace_config(opentelemetry_sdk::trace::config()
        //               .with_resource(opentelemetry_sdk::Resource::new(vec![
        //                   opentelemetry::KeyValue::new("service.name", "epigraph-api"),
        //               ])))
        //           .install_batch(opentelemetry_sdk::runtime::Tokio)
        //           .expect("Failed to install OTLP tracer");
        //       let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
        //       tracing_subscriber::registry()
        //           .with(tracing_subscriber::EnvFilter::new(
        //               std::env::var("RUST_LOG").unwrap_or_else(|_| "info,epigraph_api=debug".into()),
        //           ))
        //           .with(tracing_subscriber::fmt::layer())
        //           .with(otel_layer)
        //           .init();
        //   } else {
        //       // fall through to stderr-only
        //   }
        //
        // The exact API surface changes between opentelemetry* crate versions.
        // This block compiles (feature flag presence is what matters for CI/CD
        // deployment decisions) but the init is deferred to deployment time.
        tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::new(
                std::env::var("RUST_LOG").unwrap_or_else(|_| "info,epigraph_api=debug".into()),
            ))
            .with(tracing_subscriber::fmt::layer())
            .init();

        if std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").is_ok() {
            tracing::info!(
                "OTEL_EXPORTER_OTLP_ENDPOINT is set; \
                 OTLP exporter init is pending deployment configuration"
            );
        }
    }

    // Belief modes (SPEC §10.2): read once, here, and journalled, so the log
    // shows which modes this process booted with; `/health` reports the same.
    tracing::info!(
        belief_modes = %epigraph_engine::belief_modes::current().summary(),
        "belief modes read at startup"
    );
    // A typo runs the flag's default; logged here, under this binary's own
    // target, because the engine logs nothing and the default filter must keep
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

    // The environment gates (`epigraph_api::boot::check_env_gates`, whose
    // doc gives the order), before any connection. A refusal prints its line
    // and exits 1; the settings it parsed are logged below. In order:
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
    // (`with_jwt_config` below). AppState::default_jwt_config applies the same
    // predicate, flag parse and message whenever EPIGRAPH_ENV is set to
    // anything but a known non-production name
    // (state::jwt_config_from_env_values), so a library embedder in production
    // cannot reach the dev fallback, while the test suite (EPIGRAPH_ENV unset
    // or `test`) keeps it.
    //
    // Rate limiting (backlog 966164c8), read once. Until this block the
    // limiter the router layers (`middleware::rate_limit`) was never built in
    // this binary, so every request, including the anonymous `/oauth/token`,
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
    let env = match epigraph_api::boot::check_env_gates() {
        Ok(env) => env,
        // Logged, not printed, as it always was.
        Err(epigraph_api::boot::BootRefusal::ResourceMetadataUrl { url, error }) => {
            tracing::error!(
                url = %url,
                error = %error,
                "EPIGRAPH_RESOURCE_METADATA_URL is unusable; refusing to start"
            );
            std::process::exit(1);
        }
        Err(refusal) => {
            eprintln!("{}", refusal.line());
            std::process::exit(1);
        }
    };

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
    let webhook_secret_key = match WebhookSecretKey::from_env() {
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
            eprintln!(
                "ERROR: the webhook secret key ({WEBHOOK_SECRET_KEY_ENV} / \
                 {WEBHOOK_SECRET_KEY_ID_ENV}) is misconfigured: {e}. Set both correctly, \
                 or unset both to run without webhooks."
            );
            std::process::exit(1);
        }
    };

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
        epigraph_api::state::GuestReads::On => rate_limit.guest_default(),
        epigraph_api::state::GuestReads::Off => None,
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
        if guest_reads == epigraph_api::state::GuestReads::On {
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
    #[cfg(feature = "db")]
    let passkey_config = env.passkey_config;
    #[cfg(feature = "db")]
    let passkeys = match env.passkeys {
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
    };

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
    // build_registry, rather than read inside the library: a hidden env read in
    // a library function is untestable without mutating process state.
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
    epigraph_api::errors::init_resource_metadata_url(Some(resource_metadata_url.clone()));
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
        epigraph_api::embedding_restore::embedding_service_from_env();
    if !provider_kind.may_restore_claim_embeddings() {
        tracing::warn!(
            provider = provider_kind.as_str(),
            "Embedding provider does not own claims.embedding: this process will store NO \
             claim or evidence vectors (claims written here are unembedded until a backfill \
             by the owning provider); query embedding is unaffected"
        );
    }

    // Create application state — connect to PostgreSQL when db feature is enabled
    #[cfg(feature = "db")]
    let state = {
        let database_url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set when running with db feature");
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
        // `connect_recording_elevated_access`: this binary RECORDS every
        // elevated access (the router's per-access recorder layer, elevation
        // plan EL-8), so its pool declares the recorder, migration 125's second
        // key. Sizing and statement timeout are EPIGRAPH_DB_MAX_CONNECTIONS
        // and EPIGRAPH_DB_STATEMENT_TIMEOUT_MS (read at the top of `main`;
        // unset, ten and five minutes).
        let scoped = epigraph_db::ScopedPool::connect_recording_elevated_access(
            &database_url,
            guc_mode,
            request_pool.pool_options(),
        )
        .await
        .expect("Failed to connect to PostgreSQL");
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
            scoped.probe_session_gucs().await.expect(
                "FATAL: session GUCs do not survive between statements on one pooled connection. \
                 This deployment is behind a transaction-mode pooler. Set \
                 EPIGRAPH_SESSION_GUC_MODE=transaction to switch every read to begin_as, \
                 or point DATABASE_URL at a session-mode endpoint.",
            );
            tracing::info!("Session-GUC probe passed");
        }

        // Migrations 074/075/084 are DESIGNED to RAISE when their tenancy
        // preconditions do not hold, and this call site .expect()s — so an
        // environment that ships them without an operator in the loop gets an
        // api binary that panics on EVERY boot. Migrations now run only when
        // explicitly asked for; `epigraph-migrate` (ExecStartPre=) is the
        // supported path and is unchanged.
        if epigraph_api::should_migrate_on_boot(
            std::env::var("EPIGRAPH_MIGRATE_ON_BOOT").ok().as_deref(),
        ) {
            // On the MIGRATION DSN, not on the request pool (backlog
            // e1b96df7): migrating needs DDL privilege, which the application
            // role must not have, so on a deployment that has split the
            // credentials the request pool cannot migrate at all. Same rule as
            // `epigraph-migrate`: MIGRATION_DATABASE_URL, falling back to
            // DATABASE_URL with a WARN.
            let dsn = match epigraph_api::migrate::migration_dsn_from_env() {
                Ok(dsn) => dsn,
                Err(reason) => {
                    eprintln!("ERROR: EPIGRAPH_MIGRATE_ON_BOOT is set: {reason}");
                    std::process::exit(1);
                }
            };
            if dsn.fell_back() {
                tracing::warn!("{}", epigraph_api::migrate::MIGRATION_DSN_FALLBACK_WARNING);
            }
            tracing::info!(
                dsn_var = dsn.var,
                "migrating on boot over the migration DSN"
            );
            // A short-lived pool on the MIGRATION DSN (DDL privilege, a
            // stronger role than the maintenance one), built only under
            // EPIGRAPH_MIGRATE_ON_BOOT by the shared constructor and closed
            // below, before this process serves anything.
            let migration_pool = match epigraph_api::migrate::connect_migration_pool(&dsn).await {
                Ok(p) => p,
                Err(e) => {
                    eprintln!(
                        "ERROR: EPIGRAPH_MIGRATE_ON_BOOT is set and the migration database \
                         ({}) cannot be reached: {e}",
                        dsn.var
                    );
                    std::process::exit(1);
                }
            };
            // Same schema-head checks as `epigraph-migrate` (issue #492): a
            // database carrying migrations this binary does not embed is
            // refused unless EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD opts in to the
            // rollback case.
            let migrated = epigraph_api::run_migrations(
                &migration_pool,
                epigraph_api::migrate::MigrateOptions::from_env(),
            )
            .await;
            migration_pool.close().await;
            let report =
                migrated.unwrap_or_else(|e| panic!("Failed to apply pending migrations: {e}"));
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
        // The database-posture gates, as one library call an embedder makes
        // too (`epigraph_api::boot::check_db_posture`, whose doc gives the
        // order and each gate's reason): the pgvector floor (backlog
        // e30316ae); the TEST-ONLY software-attestation flag (elevation plan
        // EL-3, EQ-1 (a)) on a database armed for operator binding, checked
        // before OQ-7 so the flag is the reason printed; OQ-7 (b)'s refusal of
        // a privileged DSN of an armed database (migration 122; one code path,
        // every environment, no override; an unarmed database is not
        // refused); the PR-16 tenancy-trigger assertion; the connection-posture
        // warnings; and PR-17's staged RLS posture assertion. A refusal exits
        // 1 with its reason, before anything is spawned or served.
        let allows_software = passkey_config
            .as_ref()
            .is_some_and(epigraph_passkey::PasskeyConfig::allows_software_attestation);
        if let Err(refusal) = epigraph_api::boot::check_db_posture(
            scoped.inner(),
            epigraph_api::boot::DbPostureOptions {
                unit: "epigraph-api",
                allows_software_attestation: allows_software,
            },
        )
        .await
        {
            eprintln!("ERROR: {refusal}");
            std::process::exit(1);
        }
        // And for as long as it serves: the deploy order starts this unit
        // before the database is armed, so the boot check alone would let a
        // privileged DSN keep serving once it is (review R2-OQ-COR-1). The
        // watch re-reads the posture and exits the process on that state. ONE
        // watch, with the software-attestation flag's rule ahead of OQ-7's
        // (a second watch would race OQ-7's to name the reason).
        epigraph_db::operator_binding::spawn_posture_watch(
            scoped.inner().clone(),
            "epigraph-api",
            epigraph_api::passkey_boot::running_stop(allows_software),
        );
        // The API's own edge signing key (ruling R-50): unset = unsigned edges,
        // logged once; set but unusable = refuse to start. And while it
        // serves: a key the verifier stops admitting (revoked, rotated out,
        // window closed) stops the process, as it would refuse the boot.
        // A borrowed key (another agent's, or not the named signer's) is
        // refused unless the operator overrides it (backlog d03c7e78). The
        // binary reads the variables; the library takes their values.
        let expected_signer = match epigraph_api::edge_signer::parse_expected_signer(
            // Lossy, so a value that is not UTF-8 fails the parse instead of
            // reading as unset.
            std::env::var_os(epigraph_api::edge_signer::ENV_SIGNER_AGENT_ID)
                .map(|v| v.to_string_lossy().into_owned())
                .as_deref(),
        ) {
            Ok(expected) => expected,
            Err(refusal) => {
                eprintln!("ERROR: refusing to start: {refusal}");
                std::process::exit(1);
            }
        };
        let edge_signer = epigraph_api::edge_signer::boot(
            scoped.inner(),
            std::env::var(epigraph_api::edge_signer::ENV_KEY_FILE)
                .ok()
                .as_deref(),
            expected_signer,
            epigraph_api::edge_signer::BorrowedSigner::from_env_value(
                std::env::var(epigraph_api::edge_signer::ENV_ALLOW_BORROWED_SIGNER)
                    .ok()
                    .as_deref(),
            ),
        )
        .await;
        if let Some(signer) = &edge_signer {
            epigraph_api::edge_signer::spawn_admission_watch(
                scoped.inner().clone(),
                std::sync::Arc::clone(signer),
                std::env::var(epigraph_api::edge_signer::ENV_RECHECK_SECS)
                    .ok()
                    .as_deref(),
            );
        }
        let state = AppState::with_scoped_pool(scoped, config)
            .with_embedding_service(embedding_service)
            .with_embedding_provider(provider_kind)
            .with_admin_cascade(false)
            .with_run_tokens(run_tokens_from_env())
            .with_run_token_models(epigraph_api::oauth::run_token::RunTokenModels::from_env())
            // The browser OAuth flow's legacy redirect fallback, read once
            // here rather than on every auth-url/exchange request.
            .with_legacy_redirect_uri(std::env::var("EPIGRAPH_REDIRECT_URI").ok())
            .with_token_exchange_audiences(token_exchange_audiences_from_env())
            .with_oauth_redirect_origins(oauth_redirect_origins_from_env())
            .with_assertion_v1(assertion_v1_from_env())
            // The analyze route's LLM provider, read once here rather than on
            // every request (backlog e8e14178). Only a `genai` build (which
            // implies `db`) asks it.
            .with_llm_provider(epigraph_api::llm_provider::LlmProviderSetting::from_env())
            .with_bp_apply(bp_apply_from_env())
            .with_bp_max_concurrent(bp_max_concurrent_from_env())
            .with_guest_reads(guest_reads)
            .with_explorer_base(env.explorer_base)
            .with_passkeys(passkeys)
            .with_edge_signer(edge_signer);

        // Prime the entity_types registry cache. `with_db` is sync and can't
        // SELECT, so the cache loads here — after migrations (054 seeds the
        // registry) and after the pool is live. A failure is fatal: an empty
        // cache would 400 every edge write at the validity gate.
        state
            .load_entity_type_cache()
            .await
            .expect("Failed to load entity_types registry cache");
        tracing::info!("entity_types registry cache loaded");

        // The PR-16 tenancy-trigger and PR-17 RLS posture assertions ran in
        // `boot::check_db_posture` above, on the same pool, before any watch
        // was spawned.

        state
    };

    #[cfg(not(feature = "db"))]
    let state = AppState::new(config)
        .with_embedding_service(embedding_service)
        .with_embedding_provider(provider_kind);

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
        // The existing .expect() turns that into a clean startup abort — no new
        // panic site is needed.
        let providers = epigraph_api::oauth::providers::build_registry(
            providers_path.as_path(),
            allow_all_identities,
            &epigraph_env,
        )
        .expect("failed to build providers registry");
        state.with_providers(providers)
    };

    // Install the limiter built at the top of `main` (or none when it is off).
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
    // The mapping itself lives in `epigraph_api::state::hydrate_webhook_store`
    // rather than here, so it is reachable from a test. A block inside `main`
    // can be reviewed but not executed, which is what
    // `D-PR-bin-server-boot-hydration-test` recorded.
    #[cfg(feature = "db")]
    {
        match epigraph_api::state::hydrate_webhook_store(&state.db_pool, &state.webhook_store).await
        {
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
    }

    let webhook_delivery_config = WebhookDeliveryConfig {
        secret_key: webhook_secret_key.clone(),
        ..WebhookDeliveryConfig::default()
    };

    // Start webhook dispatcher (subscribes to event bus for delivery)
    #[cfg(feature = "db")]
    let _webhook_sub = start_webhook_dispatcher(
        &state.event_bus,
        state.db_pool.clone(),
        state.webhook_store.clone(),
        webhook_delivery_config,
    );
    #[cfg(not(feature = "db"))]
    let _webhook_sub = start_webhook_dispatcher(
        &state.event_bus,
        state.webhook_store.clone(),
        webhook_delivery_config,
    );
    tracing::info!("Webhook dispatcher started");

    // Build router with all routes
    let metrics = Arc::new(Metrics::new());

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
    // the whole reason this lives in `bin/server.rs` and not in `metrics.rs`.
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
    #[cfg(feature = "db")]
    {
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
        // `epigraph_api::tenancy_gauge` and not a closure here: a pass that
        // writes only the rows its query returned can never take a series back
        // DOWN, and `undeclared_writes_today` filters on `current_date`, so the
        // day after an undeclared write the gauge would keep yesterday's value
        // for the life of the process. See that module for the whole argument.
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(interval_secs.max(1)));
            let mut sampler = epigraph_api::tenancy_gauge::TenancyGaugeSampler::new();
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
                // held for periodic work.
                if let Err(e) = sampler
                    .sample_reseal_required(&sampler_pool, &sampler_metrics)
                    .await
                {
                    tracing::warn!(
                        error = %e,
                        "groups reseal-required sampler failed; gauge will go stale"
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
    }

    // The request-id, trace and timeout layers wrap the whole router
    // (`epigraph_api::serving::apply_layers`).
    let router = create_router(state).layer(axum::Extension(metrics.clone()));
    // Absent when no key is configured; `register_webhook` reads it as an
    // `Option` and answers 503 without it.
    let router = match webhook_secret_key {
        Some(key) => router.layer(axum::Extension(key)),
        None => router,
    };
    let app = epigraph_api::serving::apply_layers(router, &serve);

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
    // SPAWNED HERE ON PURPOSE — before the `#[cfg(feature = "tls")]` block
    // below, which `return`s from `main` when TLS is configured. Spawning after
    // it would leave every TLS deployment with no metrics at all, and the
    // failure would be silent.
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
            let metrics_app = epigraph_api::metrics::metrics_router(metrics);
            tokio::spawn(async move {
                if let Err(e) = axum::serve(metrics_listener, metrics_app).await {
                    tracing::error!(error = %e, "Internal metrics listener stopped");
                }
            });
        }
        Err(e) => {
            tracing::error!(
                addr = %metrics_addr,
                error = %e,
                "Failed to bind the internal metrics listener; metrics will not \
                 be scrapeable. The API continues to serve."
            );
        }
    }

    // Bind to address. EPIGRAPH_PORT env var allows side-by-side test runs;
    // EPIGRAPH_BIND_ADDR picks the interface (default 0.0.0.0, as before).
    let port: u16 = std::env::var("EPIGRAPH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let addr = std::net::SocketAddr::new(serve.bind_ip, port);

    // Check for TLS configuration via environment variables.
    // EPIGRAPH_TLS_CERT and EPIGRAPH_TLS_KEY must both be set to enable TLS.
    // In production, Caddy terminates TLS; this path is for direct-access scenarios.
    let tls_cert = std::env::var("EPIGRAPH_TLS_CERT").ok();
    let tls_key = std::env::var("EPIGRAPH_TLS_KEY").ok();

    #[cfg(feature = "tls")]
    if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        use epigraph_api::tls::TlsConfig;

        tracing::info!(
            "TLS enabled — Starting EpiGraph API server (HTTPS) on {}",
            addr
        );
        tracing::info!("Health check available at https://{}/health", addr);

        let tls_config = TlsConfig {
            cert_path: cert.into(),
            key_path: key.into(),
        };
        let rustls_config = tls_config
            .into_rustls_config()
            .await
            .expect("Failed to load TLS certificate/key");

        // SIGTERM or SIGINT stops accepting and drains in-flight requests
        // for at most the shutdown grace, as on the plain listener below.
        let handle = axum_server::Handle::new();
        // The bound address, logged with the plain listener's line: with
        // EPIGRAPH_PORT=0 the kernel picks the port, and this line is how a
        // caller (the TLS boot test, an operator) learns it.
        {
            let handle = handle.clone();
            tokio::spawn(async move {
                if let Some(bound) = handle.listening().await {
                    tracing::info!("Server listening on {}", bound);
                }
            });
        }
        {
            let handle = handle.clone();
            let grace = serve.shutdown_grace;
            tokio::spawn(async move {
                epigraph_api::serving::shutdown_signal().await;
                handle.graceful_shutdown(Some(grace));
            });
        }

        // With connect info: the rate limiter keys an anonymous request on
        // its TCP peer, and without it every such request shares one bucket.
        axum_server::bind_rustls(addr, rustls_config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .expect("TLS server error");
        tracing::info!("server stopped");
        return;
    }

    #[cfg(not(feature = "tls"))]
    {
        // Suppress unused variable warnings when TLS feature is disabled
        let _ = tls_cert;
        let _ = tls_key;
    }

    tracing::info!("Starting EpiGraph API server on {}", addr);
    tracing::info!("Health check available at http://{}/health", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind to address");

    // The bound address, not the requested one: with EPIGRAPH_PORT=0 the
    // kernel picks the port, and this line is how a caller learns it.
    let bound = listener.local_addr().unwrap_or(addr);
    tracing::info!("Server listening on {}", bound);

    // Serves with connect info (the rate limiter keys an anonymous request on
    // its TCP peer) until SIGTERM or SIGINT, then drains in-flight requests
    // for at most EPIGRAPH_SHUTDOWN_GRACE_SECS and returns, so `main` exits 0
    // instead of dying mid-response on the signal.
    epigraph_api::serving::serve_until_signal(listener, app, serve.shutdown_grace)
        .await
        .expect("Server error");
}

/// `EPIGRAPH_BP_APPLY`, as the belief modes read it at boot: whether
/// `POST /api/v1/bp/propagate` may write its results
/// (`epigraph_api::state::BpApply`). BP apply is retired and OFF by default; a
/// value that is neither `on` nor `off` is reported with the other belief-mode
/// typos at boot, and ON is logged, so a journal shows which processes were
/// armed.
#[cfg(feature = "db")]
fn bp_apply_from_env() -> epigraph_api::state::BpApply {
    use epigraph_api::state::BpApply;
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
#[cfg(feature = "db")]
fn bp_max_concurrent_from_env() -> usize {
    use epigraph_api::state::{
        parse_bp_max_concurrent, BP_MAX_CONCURRENT_DEFAULT, BP_MAX_CONCURRENT_ENV,
    };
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
/// reads under `/api/v1/guest/` answer (`epigraph_api::state::GuestReads`).
/// OFF unless the value is exactly `on`; logged either way, so a journal
/// shows whether the public graph is open to signed-out callers.
#[cfg(feature = "db")]
fn guest_reads_from_env() -> epigraph_api::state::GuestReads {
    use epigraph_api::state::{GuestReads, GUEST_READS_ENV};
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
#[cfg(feature = "db")]
fn token_exchange_audiences_from_env() -> epigraph_api::oauth::token_exchange::TokenExchangeAudiences
{
    let audiences = epigraph_api::oauth::token_exchange::TokenExchangeAudiences::from_env();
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
#[cfg(feature = "db")]
fn oauth_redirect_origins_from_env() -> epigraph_api::oauth::redirect::RedirectOrigins {
    let origins = epigraph_api::oauth::redirect::RedirectOrigins::from_env()
        .unwrap_or_else(|e| panic!("refusing to start: {e}"));
    if !origins.to_strings().is_empty() {
        tracing::warn!(
            origins = ?origins.to_strings(),
            "extra OAuth redirect origins configured: dynamic client registration accepts \
             redirect URIs on these origins"
        );
    }
    origins
}

/// `EPIGRAPH_ASSERTION_V1`, read once at boot: whether a version-1 agent
/// assertion (bound to no issuer) is still accepted. Unset is `accept`; a
/// value that is neither `accept` nor `refuse` REFUSES the boot, so a typo
/// never silently changes which assertions authenticate. Logged when `refuse`.
#[cfg(feature = "db")]
fn assertion_v1_from_env() -> epigraph_api::oauth::assertion::AssertionV1Policy {
    let policy = epigraph_api::oauth::assertion::AssertionV1Policy::from_env()
        .unwrap_or_else(|e| panic!("refusing to start: {e}"));
    tracing::info!(
        policy = policy.as_str(),
        "version-1 agent assertions (bound to no issuer): {}",
        policy.as_str()
    );
    policy
}

/// `EPIGRAPH_RUN_TOKENS`, read once at boot: whether this process admits a
/// delegated run token (`epigraph_db::RunTokens`). Logged when ON, so a
/// journal shows which processes were armed.
#[cfg(feature = "db")]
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
