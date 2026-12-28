//! A clustering run reports the `temp_file_limit` of the login it ran on, and
//! says when there is none (`docs/runbooks/atlas-nightly.md`, "The first
//! clustering run").

use std::sync::Arc;

use epigraph_jobs::cluster_graph::ClusterGraphHandler;
use epigraph_jobs::{EpiGraphJob, JobHandler};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

/// Collects what a `tracing` subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run one job on `pool`: the limit in its output, and whether it warned.
async fn run_on(pool: &PgPool) -> (serde_json::Value, bool) {
    let job = EpiGraphJob::ClusterGraph {
        resolution: 1.0,
        retain_runs: 3,
    }
    .into_job()
    .unwrap();
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let result = ClusterGraphHandler::new(Arc::new(pool.clone()))
        .handle(&job)
        .await
        .expect("the job runs");
    drop(guard);
    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    (
        result.output["temp_file_limit"].clone(),
        log.contains("no temp_file_limit"),
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_run_reports_its_logins_temp_file_limit(pool: PgPool) {
    let role = format!("clustering_{}", Uuid::new_v4().simple());
    // The login the job runs on is a member of `epigraph_maintenance`.
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER PASSWORD 'probe-only' IN ROLE epigraph_maintenance"
    ))
    .execute(&pool)
    .await
    .expect("create the login");
    let options = (*pool.connect_options())
        .clone()
        .username(&role)
        .password("probe-only");
    let connect = || {
        PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.clone())
    };

    let unlimited = connect().await.expect("connect");
    assert_eq!(run_on(&unlimited).await, ("-1".into(), true));
    unlimited.close().await;

    sqlx::query(&format!("ALTER ROLE {role} SET temp_file_limit = '64MB'"))
        .execute(&pool)
        .await
        .expect("a superuser sets the limit");
    let limited = connect().await.expect("connect");
    assert_eq!(run_on(&limited).await, ("64MB".into(), false));
    limited.close().await;
}
