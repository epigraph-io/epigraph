//! `model_dependence_census`: which models the agent assessments on each claim
//! come from, and a dry run of folding one model family's assessments as
//! dependent (backlog c308b118). See `epigraph_cli::model_dependence_census`
//! for what is counted and how the candidates differ.
//!
//! Every read runs in ONE `REPEATABLE READ READ ONLY` transaction on the
//! maintenance connection, which is rolled back at the end: any write inside
//! it would fail with SQLSTATE 25006. It recomputes no cache and changes no
//! belief.
//!
//! Output: the summary (JSON) on stdout, and in `--out`, which must not exist
//! yet, one JSON line per claim whose belief a candidate would change (the
//! file is removed again when the run fails). The file names claim ids: write
//! it to the operator's private results directory, never into a repository.
//! STDERR NAMES CLAIM IDS TOO, in the warnings and errors about single claims
//! (never a claim's text): keep a captured log with the findings. Stdout names
//! no claim, but it prints the model names agents declare about themselves.
//! Exit 1 when any claim's served fold differs from the engine's own
//! (`baseline_mismatches`): the summary is printed, but its deltas are void.
//!
//! Usage:
//!     model_dependence_census --out <findings.jsonl> [--limit N]
//!         [--attested-only] [--statement-timeout-ms N]
//!
//! Each statement is stopped after 5 minutes unless `--statement-timeout-ms`
//! says otherwise. That does not bound the run: the transaction stays open, and
//! holds back vacuum, until the last claim is folded. `--limit 0` prints the
//! number of candidate claims first.
//!
//! Run it with the calibration the servers fold under; the summary names the
//! one it loaded and its profile hash.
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

use epigraph_cli::model_dependence_census::{run_read_only, ModelSource, Options, Report};

#[derive(Parser, Debug)]
#[command(
    name = "model_dependence_census",
    about = "Read-only census of agent assessments by model, with a dry-run refold under a \
             model-family grouping; writes nothing to the database"
)]
struct Cli {
    /// PostgreSQL connection URL of the application database (names the
    /// database; the census runs on MAINTENANCE_DATABASE_URL, which must be set).
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Where to write one JSON line per finding (refused if the file exists).
    #[arg(long, value_name = "PATH")]
    out: PathBuf,

    /// Fold at most this many claims; the counts always cover every claim.
    #[arg(long)]
    limit: Option<usize>,

    /// Use only attested models: a model an agent merely declares on its own
    /// profile counts as unknown.
    #[arg(long)]
    attested_only: bool,

    /// The time each statement may take, in milliseconds; 0 sets no limit. A
    /// statement over it ends the run without findings.
    #[arg(long, default_value_t = 300_000)]
    statement_timeout_ms: u64,
}

/// The refusal when MAINTENANCE_DATABASE_URL is unset.
const UNSET_MAINTENANCE_DSN: &str = "model_dependence_census reads BBAs across every owner, so \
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
    if report.dry_run.baseline_mismatches > 0 {
        bail!(
            "{} claims fold differently here than in the engine: the deltas are void",
            report.dry_run.baseline_mismatches
        );
    }
    Ok(())
}

async fn census(cli: &Cli, file: std::fs::File) -> anyhow::Result<Report> {
    let maint =
        epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "model_dependence_census")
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
        limit: cli.limit,
        model_source: if cli.attested_only {
            ModelSource::AttestedOnly
        } else {
            ModelSource::default()
        },
        statement_timeout_ms: Some(cli.statement_timeout_ms),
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
