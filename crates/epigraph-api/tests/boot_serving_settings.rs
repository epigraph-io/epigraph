//! The `server` binary's serving envelope (backlog ebd7952c), driven through
//! the compiled binary so the wiring in `main` is what is tested:
//!
//! - a malformed `EPIGRAPH_BIND_ADDR`, `EPIGRAPH_REQUEST_TIMEOUT_SECS`,
//!   `EPIGRAPH_SHUTDOWN_GRACE_SECS` or `EPIGRAPH_MAX_REQUEST_BYTES` refuses to
//!   start, before any connection;
//! - the listener binds `EPIGRAPH_BIND_ADDR`;
//! - every response carries an `x-request-id`;
//! - the anonymous routers hold a body to 64 KiB (413 above it);
//! - a malformed `EPIGRAPH_DB_MAX_CONNECTIONS` or
//!   `EPIGRAPH_DB_STATEMENT_TIMEOUT_MS` refuses to start, and well-formed
//!   ones size the request pool and set its statement timeout;
//! - SIGTERM drains and exits 0 instead of killing the process: a request in
//!   flight at the signal is answered, and one still in flight when the grace
//!   ends is abandoned so the process exits anyway.
//!
//! The parsing rules and the timeout's 408 are unit-tested next to them in
//! `src/serving.rs`.
//!
//! Verified to fail on the parent commit: the bad values boot and fail later on
//! the database; the listener reports `0.0.0.0`; `/health` has no request id;
//! a 100 KiB `/oauth/token` body is parsed (400), not refused; and SIGTERM
//! ends the process by signal (`status.code() == None`).

#[path = "common/served.rs"]
mod served;

#[cfg(feature = "db")]
#[path = "viewer_fixture.rs"]
mod fixture;

use std::process::Command;
use std::time::{Duration, Instant};

const MISCONFIGURED: &str = "serving is misconfigured";

fn unreachable_boot(extra: &[(&str, &str)]) -> (Option<i32>, String, Duration) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_server"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")
        .env("EPIGRAPH_ENV", "test")
        .env("EPIGRAPH_PORT", "0")
        .env("RUST_LOG", "warn")
        .env(
            "DATABASE_URL",
            "postgres://nobody:nothing@127.0.0.1:1/unreachable",
        )
        .current_dir(std::env::temp_dir());
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let started = Instant::now();
    let out = cmd.output().expect("run the server binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        started.elapsed(),
    )
}

#[test]
fn a_malformed_serving_setting_refuses_to_start_before_any_connection() {
    for (var, value) in [
        ("EPIGRAPH_BIND_ADDR", "localhost"),
        ("EPIGRAPH_BIND_ADDR", "0.0.0.0:8080"),
        ("EPIGRAPH_REQUEST_TIMEOUT_SECS", "5m"),
        ("EPIGRAPH_SHUTDOWN_GRACE_SECS", "soon"),
        ("EPIGRAPH_MAX_REQUEST_BYTES", "0"),
    ] {
        let (code, stderr, took) = unreachable_boot(&[(var, value)]);
        assert_eq!(code, Some(1), "{var}={value:?}: {stderr}");
        assert!(
            stderr.contains(MISCONFIGURED) && stderr.contains(var),
            "{var}={value:?} must be refused by name: {stderr}"
        );
        assert!(
            took < Duration::from_secs(10),
            "{var}={value:?}: refused after {took:?}, so after a connection attempt"
        );
    }
}

/// The control: well-formed values get past the check and fail later, on the
/// unreachable database. So the refusals above are the values.
#[test]
fn well_formed_serving_settings_get_past_the_check() {
    let (code, stderr, _) = unreachable_boot(&[
        ("EPIGRAPH_BIND_ADDR", "127.0.0.1"),
        ("EPIGRAPH_REQUEST_TIMEOUT_SECS", "0"),
        ("EPIGRAPH_SHUTDOWN_GRACE_SECS", "5"),
        ("EPIGRAPH_MAX_REQUEST_BYTES", "1048576"),
    ]);
    assert_ne!(code, Some(0), "it cannot serve an unreachable database");
    assert!(!stderr.contains(MISCONFIGURED), "{stderr}");
}

const POOL_MISCONFIGURED: &str = "the request pool is misconfigured";

/// Backlog b4c4337f: a malformed request-pool setting refuses to start by
/// name, before any connection. On the parent commit the variables were not
/// read: the boot went on to the unreachable database and failed there.
#[test]
fn a_malformed_request_pool_setting_refuses_to_start_before_any_connection() {
    for (var, value) in [
        ("EPIGRAPH_DB_MAX_CONNECTIONS", "0"),
        ("EPIGRAPH_DB_MAX_CONNECTIONS", "ten"),
        ("EPIGRAPH_DB_STATEMENT_TIMEOUT_MS", "30s"),
    ] {
        let (code, stderr, took) = unreachable_boot(&[(var, value)]);
        assert_eq!(code, Some(1), "{var}={value:?}: {stderr}");
        assert!(
            stderr.contains(POOL_MISCONFIGURED) && stderr.contains(var),
            "{var}={value:?} must be refused by name: {stderr}"
        );
        assert!(
            took < Duration::from_secs(10),
            "{var}={value:?}: refused after {took:?}, so after a connection attempt"
        );
    }
    // The control: well-formed values get past the check and fail later, on
    // the unreachable database.
    let (code, stderr, _) = unreachable_boot(&[
        ("EPIGRAPH_DB_MAX_CONNECTIONS", "25"),
        ("EPIGRAPH_DB_STATEMENT_TIMEOUT_MS", "0"),
    ]);
    assert_ne!(code, Some(0), "it cannot serve an unreachable database");
    assert!(!stderr.contains(POOL_MISCONFIGURED), "{stderr}");
}

#[cfg(feature = "db")]
mod served_binary {
    use super::{fixture, served};
    use sqlx::PgPool;
    use std::time::Duration;

    async fn start(
        pool: &PgPool,
        extra: &'static [(&'static str, &'static str)],
    ) -> served::Server {
        let db_url = fixture::database_url_for(pool).await;
        tokio::task::spawn_blocking(move || {
            let mut cmd = served::base_command(&db_url);
            for (k, v) in extra {
                cmd.env(k, v);
            }
            served::boot(cmd).serving()
        })
        .await
        .expect("join")
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn it_binds_the_configured_address_and_ids_every_response(pool: PgPool) {
        let server = start(&pool, &[("EPIGRAPH_BIND_ADDR", "127.0.0.1")]).await;
        assert!(
            server
                .boot_log
                .contains(&format!("{}127.0.0.1:{}", served::SERVING, server.port)),
            "the listener must bind EPIGRAPH_BIND_ADDR, not 0.0.0.0:\n{}",
            server.boot_log
        );

        let health = served::request(server.port, "GET", "/health", "text/plain", b"").await;
        assert_eq!(health.status, 200, "{}", health.body);
        let id = health
            .header("x-request-id")
            .unwrap_or_else(|| panic!("no x-request-id on /health: {:?}", health.headers));
        assert!(uuid::Uuid::parse_str(id).is_ok(), "not a minted UUID: {id}");
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn an_anonymous_body_over_64_kib_is_refused_413(pool: PgPool) {
        let server = start(&pool, &[]).await;
        let form = "application/x-www-form-urlencoded";

        // CALIBRATION: a small malformed grant reaches the handler and is
        // answered there (not 413), so the 413 below is the size alone.
        let small = served::request(server.port, "POST", "/oauth/token", form, &[b'a'; 1024]).await;
        assert_ne!(small.status, 413, "a 1 KiB body must reach the handler");
        assert!(
            small.status >= 400,
            "a junk grant is refused: {}",
            small.status
        );

        let big = served::request(
            server.port,
            "POST",
            "/oauth/token",
            form,
            &vec![b'a'; 100 * 1024],
        )
        .await;
        assert_eq!(
            big.status, 413,
            "a 100 KiB anonymous body must be refused by the 64 KiB limit, not read: {}",
            big.body
        );
    }

    /// Open a `POST /oauth/token` and send its head plus only the first half
    /// of its body, so the request is in flight (its handler is reading the
    /// body) until the rest is written.
    async fn half_sent_request(port: u16) -> (tokio::net::TcpStream, &'static [u8]) {
        use tokio::io::AsyncWriteExt;
        const BODY: &[u8] = b"grant_type=client_credentials&client_id=b33-drain-probe";
        let (first, rest) = BODY.split_at(BODY.len() / 2);
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let head = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            BODY.len()
        );
        stream.write_all(head.as_bytes()).await.expect("write head");
        stream.write_all(first).await.expect("write half the body");
        stream.flush().await.expect("flush");
        // Let the server read the head and enter the handler.
        tokio::time::sleep(Duration::from_millis(500)).await;
        // CALIBRATION: nothing has been answered yet, so the request really is
        // waiting on its body (a handler that answered early would make the
        // drain tests below vacuous).
        let mut probe = [0u8; 64];
        match stream.try_read(&mut probe) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("answered or closed before the body was complete: {other:?}"),
        }
        (stream, rest)
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn a_request_in_flight_at_sigterm_is_answered_before_exit(pool: PgPool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut server = start(&pool, &[("EPIGRAPH_SHUTDOWN_GRACE_SECS", "20")]).await;
        let (mut stream, rest) = half_sent_request(server.port).await;

        let terminated =
            tokio::task::spawn_blocking(move || server.terminate(Duration::from_secs(40)));
        // The signal is handled and the drain has begun; the request is
        // still open. Finish it: a server that stopped on the signal without
        // draining has closed this connection, and there is no response.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = stream.write_all(rest).await;
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut raw)).await;
        let text = String::from_utf8_lossy(&raw).into_owned();

        let (status, log) = terminated.await.expect("join");
        assert!(
            text.starts_with("HTTP/1.1 "),
            "the in-flight request got no response after SIGTERM: {text:?}\n{log}"
        );
        let status = status.unwrap_or_else(|| panic!("still running 40s after SIGTERM:\n{log}"));
        assert_eq!(status.code(), Some(0), "{status}:\n{log}");
        assert!(log.contains("SIGTERM received"), "{log}");
        assert!(
            log.contains("every in-flight request finished"),
            "the drain must end because the request finished, not the grace:\n{log}"
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn a_request_still_in_flight_when_the_grace_ends_does_not_hold_the_exit(pool: PgPool) {
        let mut server = start(&pool, &[("EPIGRAPH_SHUTDOWN_GRACE_SECS", "2")]).await;
        // Never finished: without the grace bound the drain waits for it
        // until the 300 s request timeout.
        let (_stream, _rest) = half_sent_request(server.port).await;

        let started = std::time::Instant::now();
        let (status, log) =
            tokio::task::spawn_blocking(move || server.terminate(Duration::from_secs(20)))
                .await
                .expect("join");
        let took = started.elapsed();
        let status = status.unwrap_or_else(|| {
            panic!(
                "still running 20s after SIGTERM with a 2s grace: the drain is unbounded:\n{log}"
            )
        });
        assert_eq!(status.code(), Some(0), "{status}:\n{log}");
        assert!(
            took >= Duration::from_secs(2),
            "exited {took:?} after SIGTERM, before the 2s grace: it did not drain:\n{log}"
        );
        assert!(
            log.contains("shutdown grace elapsed"),
            "the abandoned request must be said:\n{log}"
        );
    }

    /// Backlog b4c4337f: the served binary builds its request pool from
    /// EPIGRAPH_DB_MAX_CONNECTIONS and EPIGRAPH_DB_STATEMENT_TIMEOUT_MS (the
    /// pool constructor logs what it was given). On the parent commit it
    /// logged `max_connections=10` and no timeout, whatever was set.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_request_pool_is_built_from_its_settings(pool: PgPool) {
        let server = start(
            &pool,
            &[
                ("EPIGRAPH_DB_MAX_CONNECTIONS", "7"),
                ("EPIGRAPH_DB_STATEMENT_TIMEOUT_MS", "4321"),
            ],
        )
        .await;
        let created: Vec<&str> = server
            .boot_log
            .lines()
            .filter(|l| l.contains("ScopedPool created"))
            .collect();
        assert_eq!(
            created.len(),
            1,
            "one request pool is built:\n{}",
            server.boot_log
        );
        assert!(
            created[0].contains("max_connections=7")
                && created[0].contains("statement_timeout_ms=4321"),
            "the request pool must be built with the configured size and timeout: {}",
            created[0]
        );
    }

    /// The options the settings describe put the timeout on every connection
    /// of the pool (the session `SET` in the pool's after-connect hook) and
    /// size it.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_request_pool_timeout_is_on_its_connections(pool: PgPool) {
        let url = fixture::database_url_for(&pool).await;
        let settings = epigraph_api::serving::RequestPoolSettings::parse(Some("3"), Some("4321"))
            .expect("valid settings");
        let scoped = epigraph_db::ScopedPool::connect_with_options(
            &url,
            epigraph_db::SessionGucMode::from_env(""),
            settings.pool_options(),
        )
        .await
        .expect("connect");
        assert_eq!(scoped.inner().options().get_max_connections(), 3);
        let mut conns = Vec::new();
        for _ in 0..2 {
            let mut conn = scoped.inner().acquire().await.expect("acquire");
            let shown: String = sqlx::query_scalar("SHOW statement_timeout")
                .fetch_one(&mut *conn)
                .await
                .expect("show");
            assert_eq!(shown, "4321ms", "every connection carries the timeout");
            conns.push(conn);
        }
    }

    /// Backlog 8ec97b71: a statement past the timeout is cancelled and its
    /// connection still serves, and with nothing configured the pool carries
    /// the five-minute default.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_slow_statement_on_the_request_pool_is_cancelled(pool: PgPool) {
        let url = fixture::database_url_for(&pool).await;
        let connect = |timeout: Option<&'static str>| {
            epigraph_db::ScopedPool::connect_with_options(
                &url,
                epigraph_db::SessionGucMode::from_env(""),
                epigraph_api::serving::RequestPoolSettings::parse(None, timeout)
                    .expect("valid settings")
                    .pool_options(),
            )
        };
        let scoped = connect(Some("300")).await.expect("connect");
        let mut conn = scoped.inner().acquire().await.expect("acquire");
        let started = std::time::Instant::now();
        let err = sqlx::query("SELECT pg_sleep(20)")
            .execute(&mut *conn)
            .await
            .expect_err("a statement past the timeout must be cancelled");
        assert!(started.elapsed() < Duration::from_secs(10));
        let code = err
            .as_database_error()
            .and_then(|e| e.code().map(|c| c.into_owned()));
        assert_eq!(code.as_deref(), Some("57014"), "{err}");
        sqlx::query("SELECT 1")
            .execute(&mut *conn)
            .await
            .expect("the connection still serves");

        let default = connect(None).await.expect("connect");
        let shown: String = sqlx::query_scalar("SHOW statement_timeout")
            .fetch_one(default.inner())
            .await
            .expect("show");
        assert_eq!(shown, "5min");
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn sigterm_drains_and_exits_zero(pool: PgPool) {
        let mut server = start(&pool, &[("EPIGRAPH_SHUTDOWN_GRACE_SECS", "5")]).await;
        // It is serving before the signal.
        let health = served::request(server.port, "GET", "/health", "text/plain", b"").await;
        assert_eq!(health.status, 200);

        let (status, log) =
            tokio::task::spawn_blocking(move || server.terminate(Duration::from_secs(20)))
                .await
                .expect("join");
        let status = status.unwrap_or_else(|| panic!("still running 20s after SIGTERM:\n{log}"));
        assert_eq!(
            status.code(),
            Some(0),
            "SIGTERM must end in a clean exit, not death by signal ({status}):\n{log}"
        );
        assert!(log.contains("SIGTERM received"), "{log}");
        assert!(
            log.contains("server stopped"),
            "the drain must finish and say so:\n{log}"
        );
    }
}
