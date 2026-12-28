//! The EpiGraph API server: command-line flags, logging, the listener. The
//! startup itself is [`epigraph_api::boot::boot`].

use epigraph_api::boot::BootRefusal;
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

    // The start's own verdict on the JWT keys, before a restart: no gate, no
    // connection, and never a key or a part of one.
    if args.iter().any(|arg| arg == "--check-jwt-keys") {
        match epigraph_api::boot::check_jwt_keys(
            std::env::var_os(epigraph_auth::JWT_SIGNING_KEY_VAR),
            std::env::var_os("EPIGRAPH_JWT_SECRET"),
        ) {
            Ok(()) => println!("ok"),
            Err(reason) => {
                eprintln!("ERROR: --check-jwt-keys: {reason}");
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

    // Everything between logging and the listener, refusals included, is the
    // library's (`epigraph_api::boot::boot`), so a program that embeds the API
    // starts under the same gates. This binary adds no extension routes.
    let (app, handles) = match epigraph_api::boot::boot(Vec::new()).await {
        Ok(booted) => booted,
        // Logged, not printed, as it always was.
        Err(BootRefusal::ResourceMetadataUrl { url, error }) => {
            tracing::error!(
                url = %url,
                error = %error,
                "EPIGRAPH_RESOURCE_METADATA_URL is unusable; refusing to start"
            );
            std::process::exit(1);
        }
        // A startup step that failed, not a gate that refused: a panic (exit
        // status 101), as it always was.
        Err(BootRefusal::Startup(failure)) => panic!("{failure}"),
        Err(refusal) => {
            eprintln!("{}", refusal.line());
            std::process::exit(1);
        }
    };
    let serve = handles.serve;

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
