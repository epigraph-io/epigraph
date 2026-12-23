//! The MCP server's pool carries a statement timeout (backlog 8ec97b71): on by
//! default, set by `EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS`, refused by name
//! when malformed.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::process::Command;
use std::time::{Duration, Instant};

use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::pool_settings::pool_options;
use sqlx::PgPool;

async fn pool_with(pool: &PgPool, raw: Option<&str>) -> ScopedPool {
    ScopedPool::connect_with_options(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        pool_options(raw).expect("valid"),
    )
    .await
    .expect("connect")
}

async fn shown(pool: &ScopedPool) -> String {
    sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(pool.inner())
        .await
        .expect("show")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_slow_statement_is_cancelled_and_its_connection_survives(pool: PgPool) {
    let scoped = pool_with(&pool, Some("300")).await;
    let mut conn = scoped.inner().acquire().await.expect("acquire");
    let started = Instant::now();
    let err = sqlx::query("SELECT pg_sleep(20)")
        .execute(&mut *conn)
        .await
        .expect_err("a statement past the timeout must be cancelled");
    assert!(started.elapsed() < Duration::from_secs(10));
    let code = err
        .as_database_error()
        .and_then(|e| e.code().map(|c| c.into_owned()));
    assert_eq!(code.as_deref(), Some("57014"), "{err}");
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *conn)
        .await
        .expect("the connection still serves");
    assert_eq!(one, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_default_is_on_every_connection_and_zero_leaves_the_databases(pool: PgPool) {
    assert_eq!(shown(&pool_with(&pool, None).await).await, "5min");
    let databases: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(&pool)
        .await
        .expect("show");
    assert_eq!(shown(&pool_with(&pool, Some("0")).await).await, databases);
}

/// Through the compiled binary: `main` reads the variable and refuses before
/// it connects (nothing listens on the DSN's port). The control value gets
/// past the check and fails on the connection instead.
#[test]
fn main_refuses_a_malformed_timeout_before_connecting() {
    let boot = |value: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_epigraph-mcp-full"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RUST_LOG", "warn")
            .env("EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS", value)
            .args([
                "--database-url",
                "postgres://nobody:nothing@127.0.0.1:1/unreachable",
            ])
            .current_dir(std::env::temp_dir())
            .output()
            .expect("run epigraph-mcp-full");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let named = "ERROR: EPIGRAPH_MCP_DB_STATEMENT_TIMEOUT_MS=";
    let (code, stderr) = boot("30s");
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains(named), "{stderr}");
    let (code, stderr) = boot("1500");
    assert_ne!(code, Some(0), "it cannot serve an unreachable database");
    assert!(!stderr.contains(named), "{stderr}");
}
