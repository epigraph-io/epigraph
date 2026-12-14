//! `hypothesis_fold_census`: the read-only dry run before any recompute for
//! backlog 4146768d. See `epigraph_cli::hypothesis_fold_census` for the
//! categories and what each one means.
//!
//! Every read runs in ONE `REPEATABLE READ READ ONLY` transaction on the
//! maintenance connection, which is rolled back at the end: any write inside
//! it would fail with SQLSTATE 25006. It recomputes nothing and moves
//! nothing.
//!
//! Output: the summary (JSON) on stdout, and one JSON line per hypothesis in
//! any category in `--out`, which must not exist yet (it is removed again
//! when the run fails). The file names claim ids: write it to the operator's
//! private results directory, never into a repository.
//!
//! Usage:
//!     hypothesis_fold_census --out <findings.jsonl> [--limit N] [--sample N]
//!         [--page-size N] [--statement-timeout-ms N]
//!
//! # Authority
//!
//! `MAINTENANCE_DATABASE_URL` must be SET (the fallback to `DATABASE_URL` is
//! refused) and its login must bypass row security: on an application
//! session row security would hide most rows and the counts would be low
//! without saying so.

use anyhow::{anyhow, bail, Context};
use clap::Parser;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use epigraph_cli::hypothesis_fold_census::{
    run_read_only, Options, Report, DEFAULT_PAGE, MAX_PAGE,
};

#[derive(Parser, Debug)]
#[command(
    name = "hypothesis_fold_census",
    about = "Read-only census of hypotheses whose belief is not one fold on their status frame \
             (binary_truth inputs, rows stranded by a promotion, promotion collisions, caches \
             off the frame, status reads that differ from the fold); writes nothing to the \
             database"
)]
struct Cli {
    /// PostgreSQL connection URL of the application database (names the
    /// database; the census runs on MAINTENANCE_DATABASE_URL, which must be set).
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Where to write one JSON line per finding (refused if the file exists).
    #[arg(long, value_name = "PATH")]
    out: PathBuf,

    /// Stop after this many hypotheses; the summary says whether it finished.
    #[arg(long)]
    limit: Option<u64>,

    /// How many ids each category lists in the summary.
    #[arg(long, default_value_t = 10)]
    sample: usize,

    /// Rows per keyset page.
    #[arg(long, default_value_t = DEFAULT_PAGE)]
    page_size: i64,

    /// `SET LOCAL statement_timeout` in the census's transaction, in milliseconds.
    #[arg(long)]
    statement_timeout_ms: Option<u64>,
}

/// The refusal when MAINTENANCE_DATABASE_URL is unset.
const UNSET_MAINTENANCE_DSN: &str = "hypothesis_fold_census reads BBAs across every owner, so \
     it runs only on an explicitly configured MAINTENANCE_DATABASE_URL; it is unset, and the \
     application DSN is never used for this";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    if !(1..=MAX_PAGE).contains(&cli.page_size) {
        bail!("--page-size must be between 1 and {MAX_PAGE}");
    }
    // Refused before the file is created or a connection is opened.
    let (_, dsn_source) =
        epigraph_db::maintenance_database_url(&cli.database_url).map_err(|e| anyhow!("{e}"))?;
    if dsn_source != epigraph_db::MaintenanceDsnSource::Configured {
        bail!(UNSET_MAINTENANCE_DSN);
    }
    // New (an existing file is refused) and owner-only (0600, whatever the
    // umask): every line names private claim ids and beliefs, read across
    // every owner under bypass (as `decomposes_to_factor_sweep`'s manifests).
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&cli.out)
        .with_context(|| format!("create {}", cli.out.display()))?;
    let result = census(&cli, file).await;
    if result.is_err() {
        let _ = std::fs::remove_file(&cli.out);
    }
    let report = result?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).context("serialize the report")?
    );
    Ok(())
}

async fn census(cli: &Cli, file: std::fs::File) -> anyhow::Result<Report> {
    let maint =
        epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "hypothesis_fold_census")
            .await
            .map_err(|e| anyhow!("{e}"))?;
    if maint.dsn_source() != epigraph_db::MaintenanceDsnSource::Configured {
        bail!(UNSET_MAINTENANCE_DSN);
    }
    let mut session = maint
        .viewer(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .context("acquire the maintenance session")?;
    session
        .assert_privileged()
        .await
        .context("the maintenance connection cannot bypass row security")?;
    let (conn, viewer) = session.split();
    let opts = Options {
        page_size: cli.page_size,
        limit: cli.limit,
        sample: cli.sample,
        statement_timeout_ms: cli.statement_timeout_ms,
    };
    let mut sink = std::io::BufWriter::new(file);
    let report = run_read_only(conn, viewer, &opts, &mut sink)
        .await
        .map_err(|e| anyhow!("the census failed: {e}"))?;
    let file = sink
        .into_inner()
        .map_err(|e| anyhow!("flush {}: {e}", cli.out.display()))?;
    file.sync_all()
        .with_context(|| format!("sync {}", cli.out.display()))?;
    if !report.transaction_read_only {
        bail!("the census's transaction was not READ ONLY; its findings are not trusted");
    }
    Ok(report)
}
