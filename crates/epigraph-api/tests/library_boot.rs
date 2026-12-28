#![cfg(feature = "db")]
//! `epigraph_api::boot::boot` as an embedding program calls it: every refusal
//! comes back as a value, in the server's order, and a successful boot returns
//! a router that serves the program's own extension beside the kernel's routes.
//!
//! One database test on purpose: `boot` reads the process environment, and a
//! second test in this binary that booted would race it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::Router;
use epigraph_api::boot::{boot, BootHandles, BootRefusal};
use epigraph_api::RouterExtension;
use epigraph_auth::AccessTokenBinding;
use epigraph_crypto::AgentSigner;
use sqlx::PgPool;
use tower::ServiceExt as _;
use uuid::Uuid;

/// The URL of the per-test database `pool` is on.
async fn url_of(pool: &PgPool) -> String {
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .expect("database name");
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let (head, _) = base.rsplit_once('/').expect("a database in the URL");
    format!("{head}/{name}")
}

fn extensions() -> Vec<RouterExtension> {
    vec![RouterExtension::new(
        "embedder",
        Router::new().route("/ping", get(|| async { "pong" })),
    )
    .expect("a valid extension name")]
}

fn live_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// The number of live tasks once it has held still for half a second.
async fn settled_tasks() -> usize {
    let (mut last, mut still) = (live_tasks(), 0);
    while still < 10 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = live_tasks();
        still = if now == last { still + 1 } else { 0 };
        last = now;
    }
    last
}

/// Boot with `var` set for this call only, and return the refusal. Whatever
/// the reason, a refused boot leaves no task running.
async fn refused_with(var: &str, value: impl AsRef<OsStr>) -> BootRefusal {
    refused(extensions(), var, value.as_ref()).await
}

async fn refused(extensions: Vec<RouterExtension>, var: &str, value: &OsStr) -> BootRefusal {
    let tasks_before = settled_tasks().await;
    let before = std::env::var(var).ok();
    std::env::set_var(var, value);
    let outcome = boot(extensions).await;
    match before {
        Some(v) => std::env::set_var(var, v),
        None => std::env::remove_var(var),
    }
    let refusal = match outcome {
        Ok(_) => panic!("{var}={value:?} must refuse the boot"),
        Err(refusal) => refusal,
    };
    // The refused boot's own pool winds down; a watch would never end.
    let tasks_after = settled_tasks().await;
    assert!(
        tasks_after <= tasks_before,
        "{var}={value:?}: {tasks_before} tasks before the refused boot, {tasks_after} after"
    );
    refusal
}

/// The file of a fresh key that is an active signing key of its signer agent.
async fn admitted_key_file(pool: &PgPool) -> std::path::PathBuf {
    let key = AgentSigner::generate();
    let signer_id = epigraph_api::edge_signer::resolve_signer_agent(pool, &key)
        .await
        .expect("a signer agent for the key");
    sqlx::query(
        "INSERT INTO agent_keys (id, agent_id, public_key, key_type, status, valid_from) \
         VALUES ($1, $2, $3, 'signing', 'active', now() - interval '1 minute')",
    )
    .bind(Uuid::new_v4())
    .bind(signer_id)
    .bind(key.public_key().as_slice())
    .execute(pool)
    .await
    .expect("register the key");
    let path = std::env::temp_dir().join(format!("library-boot-{}.hex", Uuid::new_v4()));
    std::fs::write(&path, hex::encode(key.secret_key())).expect("key file");
    path
}

async fn get_ping(router: &Router, bearer: Option<&str>) -> (StatusCode, String) {
    let mut req = Request::builder().uri("/api/v1/ext/embedder/ping");
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let resp = router
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_embedder_gets_the_servers_refusals_and_a_router_with_its_extension(pool: PgPool) {
    let providers = std::env::temp_dir().join(format!(
        "library-boot-providers-{}.toml",
        std::process::id()
    ));
    std::fs::write(&providers, "# no external identity providers\n").expect("providers file");
    for unset in [
        "MAINTENANCE_DATABASE_URL",
        "EPIGRAPH_JWT_SECRET",
        "EPIGRAPH_JWT_SIGNING_KEY",
        "EPIGRAPH_MIGRATE_ON_BOOT",
        "EPIGRAPH_WEBHOOK_SECRET_KEY",
        "EPIGRAPH_WEBHOOK_SECRET_KEY_ID",
        "OPENAI_API_KEY",
        "JINA_API_KEY",
    ] {
        std::env::remove_var(unset);
    }
    let url = url_of(&pool).await;
    std::env::set_var("DATABASE_URL", &url);
    std::env::set_var("EPIGRAPH_ENV", "test");
    std::env::set_var("EPIGRAPH_ALLOW_INSECURE_SECRET", "1");
    std::env::set_var("EPIGRAPH_METRICS_ADDR", "127.0.0.1:0");
    std::env::set_var("EPIGRAPH_PROVIDERS_CONFIG", &providers);

    // Two extensions of one name: refused before the first environment gate.
    let twice = extensions().into_iter().chain(extensions()).collect();
    let r = refused(
        twice,
        "MAINTENANCE_DATABASE_URL",
        OsStr::new("postgres://m@db/x"),
    )
    .await;
    assert!(
        matches!(&r, BootRefusal::DuplicateExtension(name) if name == "embedder"),
        "{r:?}"
    );

    // The environment gates, before any connection.
    let r = refused_with("MAINTENANCE_DATABASE_URL", "postgres://m@db/x").await;
    assert!(matches!(r, BootRefusal::MaintenanceDsn(_)), "{r:?}");
    let r = refused_with("EPIGRAPH_ALLOW_INSECURE_SECRET", "0").await;
    assert!(matches!(r, BootRefusal::JwtKeys(_)), "{r:?}");
    let r = refused_with("EPIGRAPH_WEBHOOK_SECRET_KEY_ID", "k1").await;
    assert!(matches!(r, BootRefusal::WebhookSecretKey(_)), "{r:?}");
    assert!(
        r.line()
            .starts_with("ERROR: the webhook secret key (EPIGRAPH_WEBHOOK_SECRET_KEY / "),
        "{}",
        r.line()
    );

    // A key that is set but is not Unicode is refused by name, without its
    // value. Read as unset it would start the server without the key.
    for var in ["EPIGRAPH_JWT_SECRET", "EPIGRAPH_JWT_SIGNING_KEY"] {
        let r = refused_with(var, OsStr::from_bytes(b"MARKER\xff")).await;
        assert!(
            matches!(&r, BootRefusal::NotUnicode(v) if v == var),
            "{r:?}"
        );
        assert!(!r.line().contains("MARKER"), "{}", r.line());
    }
    for var in [
        "EPIGRAPH_WEBHOOK_SECRET_KEY",
        "EPIGRAPH_WEBHOOK_SECRET_KEY_ID",
    ] {
        let r = refused_with(var, OsStr::from_bytes(b"MARKER\xff")).await;
        assert!(matches!(r, BootRefusal::WebhookSecretKey(_)), "{r:?}");
        assert!(
            r.line().contains(&format!("{var} is not valid Unicode")),
            "{}",
            r.line()
        );
        assert!(!r.line().contains("MARKER"), "{}", r.line());
    }

    // A database URL that is not UTF-8 is refused without its text.
    let r = refused_with(
        "DATABASE_URL",
        OsStr::from_bytes(b"postgres://u:MARKER-pw@db/\xff"),
    )
    .await;
    assert!(matches!(r, BootRefusal::Startup(_)), "{r:?}");
    for shown in [r.to_string(), r.line(), format!("{r:?}")] {
        assert!(shown.contains("DATABASE_URL is not valid UTF-8"), "{shown}");
        assert!(!shown.contains("MARKER"), "{shown}");
    }

    // The session-GUC probe. New connections resolve `set_config` to a function
    // that forgets the value with the statement's transaction, which is what
    // a transaction-mode pooler does to it.
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .expect("database name");
    sqlx::raw_sql(&format!(
        "CREATE SCHEMA pooler; \
         CREATE FUNCTION pooler.set_config(text, text, boolean) RETURNS text LANGUAGE sql \
             AS 'SELECT pg_catalog.set_config($1, $2, true)'; \
         ALTER DATABASE \"{name}\" SET search_path = pooler, public, pg_catalog"
    ))
    .execute(&pool)
    .await
    .expect("shadow set_config");
    let r = refused_with("EPIGRAPH_ENV", "test").await;
    assert!(
        r.to_string()
            .starts_with("FATAL: session GUCs do not survive between statements"),
        "{r}"
    );
    sqlx::raw_sql(&format!(
        "ALTER DATABASE \"{name}\" RESET search_path; DROP SCHEMA pooler CASCADE"
    ))
    .execute(&pool)
    .await
    .expect("restore set_config");

    // The database posture.
    sqlx::query("ALTER TABLE public.claims DISABLE TRIGGER claims_require_tenancy")
        .execute(&pool)
        .await
        .expect("disable the trigger");
    let r = refused_with("EPIGRAPH_ENV", "test").await;
    assert!(matches!(r, BootRefusal::TenancyTriggers(_)), "{r:?}");
    sqlx::query("ALTER TABLE public.claims ENABLE TRIGGER claims_require_tenancy")
        .execute(&pool)
        .await
        .expect("enable the trigger");

    // What follows the posture gates.
    let r = refused_with("EPIGRAPH_API_SIGNER_AGENT_ID", "not-a-uuid").await;
    assert!(matches!(r, BootRefusal::EdgeSigner(_)), "{r:?}");
    assert!(
        r.line().starts_with("ERROR: refusing to start: "),
        "{}",
        r.line()
    );
    let r = refused_with("EPIGRAPH_API_SIGNING_KEY_FILE", "/nonexistent/key").await;
    assert!(matches!(r, BootRefusal::EdgeSigner(_)), "{r:?}");
    for var in [
        "EPIGRAPH_API_SIGNING_KEY_FILE",
        "OPENAI_API_KEY",
        "JINA_API_KEY",
    ] {
        let r = refused_with(var, OsStr::from_bytes(b"/MARKER\xff")).await;
        assert!(
            matches!(&r, BootRefusal::NotUnicode(v) if v == var),
            "{r:?}"
        );
        assert!(!r.line().contains("MARKER"), "{}", r.line());
    }
    let r = refused_with("EPIGRAPH_ASSERTION_V1", "maybe").await;
    assert!(matches!(r, BootRefusal::Startup(_)), "{r:?}");
    sqlx::query("ALTER TABLE public.entity_types RENAME TO entity_types_away")
        .execute(&pool)
        .await
        .expect("hide the registry");
    let r = refused_with("EPIGRAPH_ENV", "test").await;
    assert!(
        r.to_string()
            .starts_with("Failed to load entity_types registry cache: "),
        "{r}"
    );
    sqlx::query("ALTER TABLE public.entity_types_away RENAME TO entity_types")
        .execute(&pool)
        .await
        .expect("restore the registry");

    // The last step that can refuse, under an admitted signing key, so both
    // watches would be left behind had they started before it.
    let key_file = admitted_key_file(&pool).await;
    std::env::set_var("EPIGRAPH_API_SIGNING_KEY_FILE", &key_file);
    let r = refused_with("EPIGRAPH_PROVIDERS_CONFIG", "/nonexistent/providers.toml").await;
    assert!(
        r.to_string()
            .starts_with("failed to build providers registry: "),
        "{r}"
    );

    // And a boot that passes them all, whose tasks the count above does see.
    let tasks_before = settled_tasks().await;
    let (router, handles): (Router, BootHandles) = match boot(extensions()).await {
        Ok(booted) => booted,
        Err(refusal) => panic!("the boot must succeed: {refusal}"),
    };
    assert!(
        settled_tasks().await >= tasks_before + 4,
        "two watches, the sampler and the metrics listener"
    );
    assert!(handles.state.edge_signer.is_some(), "signs its edges");
    std::fs::remove_file(&key_file).ok();
    assert_eq!(handles.serve.bind_ip.to_string(), "0.0.0.0");
    assert!(handles.metrics_listener.is_some(), "metrics are served");
    assert!(!handles.tenancy_sampler.is_finished());

    let health = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    assert_eq!(get_ping(&router, None).await.0, StatusCode::UNAUTHORIZED);
    // `handles.state` is the state the router serves with: its key admits.
    let (token, _) = handles
        .state
        .jwt_config
        .issue_access_token(
            Uuid::new_v4(),
            vec!["claims:read".to_string()],
            "agent",
            None,
            Some(Uuid::new_v4()),
            chrono::Duration::minutes(5),
            AccessTokenBinding::NONE,
        )
        .expect("mint");
    assert_eq!(
        get_ping(&router, Some(&token)).await,
        (StatusCode::OK, "pong".to_string())
    );
}

/// The server starts through the library, so the two cannot drift apart: its
/// `main` calls `boot` once and builds no state, pool or gate of its own.
#[test]
fn the_server_binary_starts_through_the_library_boot() {
    let src = include_str!("../src/bin/server.rs");
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        code.matches("epigraph_api::boot::boot(Vec::new())").count(),
        1
    );
    for own in ["check_env_gates", "AppState", "ScopedPool", "create_router"] {
        assert!(!code.contains(own), "bin/server.rs uses `{own}` itself");
    }
}
