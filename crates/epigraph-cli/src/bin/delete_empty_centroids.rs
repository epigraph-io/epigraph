//! Delete the stored cluster centroids that have no member.
//!
//! ```text
//! delete_empty_centroids [--apply --reason TEXT]
//! ```
//!
//! DRY RUN BY DEFAULT: without `--apply` nothing is written, and the summary
//! lists the rows an `--apply` would delete. See
//! [`epigraph_cli::empty_centroids`] for what counts as empty and what is kept.
//! A deleted centroid does not come back: it is no longer the mean of anything.
//!
//! stdout is one JSON object: `{"applied", "count", "centroids":
//! [{"cluster_run_id", "cluster_id", "claim_count"}], "kept"}` (`kept`: the
//! newest run's memberless centroids that stay, each with its `why`). Do not
//! apply while a clustering script runs.
//!
//! # Authority
//!
//! `MAINTENANCE_DATABASE_URL` must be SET and its login must bypass row
//! security. `--apply` needs migration 560's grant. Exit 0: done (a dry run
//! included). Exit 1: a refusal or a database error. Exit 2: an argument error.

use anyhow::{anyhow, bail, Context};
use clap::Parser;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "delete_empty_centroids",
    about = "Delete the stored cluster centroids that have no member (dry run unless --apply), \
             on the maintenance connection"
)]
struct Cli {
    /// PostgreSQL connection URL of the application database (names the
    /// database; the work runs on MAINTENANCE_DATABASE_URL, which must be set).
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Delete. Without it nothing is written and the summary says what would be.
    #[arg(long, requires = "reason")]
    apply: bool,

    /// Why, recorded in the audit row. Needed with --apply.
    #[arg(long)]
    reason: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    let maint =
        epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "delete_empty_centroids")
            .await
            .map_err(|e| anyhow!("{e}"))?;
    if maint.dsn_source() != epigraph_db::MaintenanceDsnSource::Configured {
        bail!(
            "delete_empty_centroids counts every team's cluster members, so it runs only on an \
             explicitly configured MAINTENANCE_DATABASE_URL; it is unset, and the application DSN \
             is never used for this"
        );
    }
    let mut session = maint
        .viewer(epigraph_db::visibility::SystemReason::ThemeClustering)
        .await
        .context("acquire the maintenance session")?;
    session
        .assert_privileged()
        .await
        .context("the maintenance connection cannot bypass row security")?;
    let (conn, _viewer) = session.split();

    let reason = cli.apply.then(|| cli.reason.unwrap_or_default());
    let found = epigraph_cli::empty_centroids::run(conn, reason.as_deref()).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "applied": cli.apply,
            "count": found.deleted.len(),
            "centroids": found.deleted,
            "kept": found.kept,
        }))
        .context("serialize the summary")?
    );
    Ok(())
}
