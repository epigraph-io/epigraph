//! `reembed` writes mock vectors only when it is told to, on a test database.
//!
//! It selects rows whose `embedding_3072` is NULL, so a mock vector it stored
//! was never replaced. Without `OPENAI_API_KEY` it stored them unasked and
//! exited 0.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::process::Command;

use sqlx::PgPool;

struct Run {
    code: Option<i32>,
    all: String,
}

async fn reembed(pool: &PgPool, args: &[&str], envs: &[(&str, &str)]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_reembed"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", fixture::database_url_for(pool).await)
        .envs(envs.iter().copied())
        .current_dir(std::env::temp_dir())
        .args(["--target", "claims"])
        .args(args)
        .output()
        .expect("run reembed");
    Run {
        code: out.status.code(),
        all: format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

async fn vectors(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE embedding_3072 IS NOT NULL")
        .fetch_one(pool)
        .await
        .expect("count the vectors")
}

async fn seed(pool: &PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "reembed-provider").await;
    fixture::seed_public_claim(pool, agent, "reembed provider").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn without_a_key_nothing_is_written(pool: PgPool) {
    seed(&pool).await;
    for envs in [&[][..], &[("OPENAI_API_KEY", "")][..]] {
        let r = reembed(&pool, &[], envs).await;
        assert_eq!(vectors(&pool).await, 0, "{}", r.all);
        assert_eq!(r.code, Some(1), "{}", r.all);
        assert!(r.all.contains("OPENAI_API_KEY is required"), "{}", r.all);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn mock_vectors_need_the_flag_and_a_test_database(pool: PgPool) {
    seed(&pool).await;
    // This database's name does not end in `_test`.
    let r = reembed(&pool, &["--allow-mock"], &[]).await;
    assert_eq!(vectors(&pool).await, 0, "{}", r.all);
    assert_eq!(r.code, Some(1), "{}", r.all);
    assert!(r.all.contains("--allow-mock refused"), "{}", r.all);

    let r = reembed(&pool, &["--allow-mock"], &[("EPIGRAPH_ENV", "test")]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert_eq!(vectors(&pool).await, 1, "{}", r.all);
}

/// A batch of none selects no row, so it reported a finished run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_of_zero_is_refused(pool: PgPool) {
    seed(&pool).await;
    let r = reembed(&pool, &["--batch", "0"], &[("EPIGRAPH_ENV", "test")]).await;
    assert_eq!(r.code, Some(2), "{}", r.all);
}
