//! `atom_faithfulness_audit`: sample the atoms whose paragraph edge was
//! written within the window, ask the NLI service whether the paragraph
//! entails each, report the failure rate, and label the atoms no visible
//! paragraph entails `atom-unfaithful` (backlog `8c0cae6f`). See
//! `epigraph_cli::atom_faithfulness` for the population and the verdict.
//!
//! DRY RUN by default: prints the counts and the rate and writes nothing.
//! `--apply` writes the labels. Runs on the maintenance connection
//! (`MAINTENANCE_DATABASE_URL`, falling back to `DATABASE_URL` only when it is
//! privileged), because the sample must see every group's atoms.
//!
//! Needs `NLI_SERVICE_URL` (the `POST /nli` endpoint of `services/nli`);
//! without it the run refuses rather than report a rate it did not measure.
//! Run it against the real model, not a `NLI_STUB=1` service: the stub is a
//! token-overlap heuristic and its verdicts mean nothing here.
//!
//! # Telemetry
//!
//! The run ends with one `atom_faithfulness_audit:` summary line on stdout and
//! the same numbers as a `tracing` event on the `epigraph::telemetry` target
//! (`metric = "atom_faithfulness_failure_rate"`). `--json <path>` also writes
//! the full report, every sampled atom's verdict included. The process exits
//! non-zero when atoms were sampled but every one errored, so a timer whose
//! NLI service is down fails instead of reporting an empty run.
//!
//! Runs daily from `epigraph-atom-faithfulness-audit.timer` (a template ships
//! in `deploy/systemd/`, as a dry run; add `--apply` once calibrated).
//!
//! Usage:
//!     atom_faithfulness_audit                        # dry run, last day, 200 atoms
//!     atom_faithfulness_audit --window 7d --sample 500
//!     atom_faithfulness_audit --apply --json report.json

use clap::Parser;

use epigraph_cli::atom_faithfulness::{audit, AuditConfig, DEFAULT_SAMPLE, MAX_SAMPLE};
use epigraph_cli::cross_source_recent::parse_window;
use epigraph_cli::enrichment::nli_client::NliClient;

#[derive(Parser, Debug)]
#[command(
    name = "atom_faithfulness_audit",
    about = "Sample recently extracted atoms, check each against its paragraph with the NLI \
             service, report the failure rate, and label the unfaithful ones `atom-unfaithful` \
             (dry run unless --apply)"
)]
struct Args {
    /// Write the labels. Without it nothing is written.
    #[arg(long)]
    apply: bool,

    /// Sample atoms whose paragraph edge was written within this window:
    /// <N>d, <N>h or <N>m.
    #[arg(long, default_value = "1d", value_parser = parse_window)]
    window: std::time::Duration,

    /// Most atoms to sample.
    #[arg(long, default_value_t = DEFAULT_SAMPLE,
          value_parser = clap::value_parser!(i64).range(1..=MAX_SAMPLE))]
    sample: i64,

    /// The draw's seed (default: today's UTC date, so a re-run on the same
    /// day samples the same atoms).
    #[arg(long)]
    seed: Option<String>,

    /// Also write the full report as JSON to this path (mode 0600).
    #[arg(long)]
    json: Option<std::path::PathBuf>,

    /// Print every labelled and unlabelled id, not only the counts.
    #[arg(long)]
    list: bool,
}

/// Write the report owner-only (0600, whatever the umask), also when it
/// replaces a file: it lists atom ids read across every owner under bypass.
fn write_report(path: &std::path::Path, json: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` applies to a new file only.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(json)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let nli = NliClient::from_env().ok_or(
        "NLI_SERVICE_URL is not set: the audit needs the NLI service and measures nothing \
         without it",
    )?;
    let cfg = AuditConfig {
        window: args.window,
        sample: args.sample,
        seed: args
            .seed
            .unwrap_or_else(|| chrono::Utc::now().format("%Y-%m-%d").to_string()),
        apply: args.apply,
    };

    let maint = epigraph_cli::MaintenancePool::connect("atom_faithfulness_audit").await?;
    let session = maint
        .viewer(epigraph_db::visibility::SystemReason::DedupSweep)
        .await?;
    let report = audit(maint.pool(), session.viewer(), &nli, &cfg).await?;

    let rate = report
        .failure_rate
        .map_or_else(|| "n/a".to_string(), |r| format!("{r:.4}"));
    println!(
        "atom_faithfulness_audit: applied={} window_secs={} seed={} sampled={} judged={} \
         faithful={} unfaithful={} contradicted={} unsupported={} errored={} skipped={} \
         nli_calls={} nli_errors={} failure_rate={rate} labelled={} unlabelled={}",
        report.applied,
        report.window_secs,
        report.seed,
        report.sampled,
        report.judged,
        report.faithful,
        report.unfaithful,
        report.contradicted,
        report.unsupported,
        report.errored,
        report.skipped,
        report.nli_calls,
        report.nli_errors,
        report.labelled.len(),
        report.unlabelled.len(),
    );
    tracing::info!(
        target: "epigraph::telemetry",
        metric = "atom_faithfulness_failure_rate",
        failure_rate = report.failure_rate,
        sampled = report.sampled,
        judged = report.judged,
        unfaithful = report.unfaithful,
        contradicted = report.contradicted,
        unsupported = report.unsupported,
        errored = report.errored,
        skipped = report.skipped,
        applied = report.applied,
        "atom faithfulness audit"
    );
    if let Some(path) = &args.json {
        write_report(path, &serde_json::to_vec_pretty(&report)?)?;
    }
    if args.list {
        for id in &report.labelled {
            println!("label {id}");
        }
        for id in &report.unlabelled {
            println!("unlabel {id}");
        }
    }
    if !args.apply {
        println!("dry run: nothing was written (pass --apply)");
    }
    if report.errored > 0 && report.judged == 0 {
        return Err(format!(
            "every judgeable atom errored ({} of {} sampled): is the NLI service up?",
            report.errored, report.sampled
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    #[test]
    fn the_report_file_is_owner_only_new_or_replaced() {
        let path = std::env::temp_dir().join(format!("atom_audit_{}.json", uuid::Uuid::new_v4()));
        super::write_report(&path, b"first, longer").expect("new file");
        assert_eq!(mode(&path), 0o600, "a new report");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        super::write_report(&path, b"second").expect("replace");
        assert_eq!(mode(&path), 0o600, "a report replaced in place");
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        std::fs::remove_file(&path).expect("clean up");
    }
}
