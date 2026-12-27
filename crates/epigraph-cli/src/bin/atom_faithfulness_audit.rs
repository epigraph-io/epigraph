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

use std::path::{Path, PathBuf};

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

    /// Also write the full report as JSON to this path, mode 0600. A file
    /// already there is replaced once the new report is complete. A symlink is
    /// refused, not followed, and so is anything else that is not a regular
    /// file (/dev/stdout included), before any label is written.
    #[arg(long)]
    json: Option<PathBuf>,

    /// Print every labelled and unlabelled id, not only the counts.
    #[arg(long)]
    list: bool,
}

/// The `--json` report: a new owner-only (0600) file beside the path, renamed
/// over it once written and synced. It is opened before the audit, so a path
/// that cannot take the report is refused before any label is written, and the
/// report already there stays whole until the new one replaces it. The mode is
/// 0600 because the report lists atom ids read across every owner under bypass.
struct ReportFile {
    path: PathBuf,
    /// The new file, removed on drop unless it has taken its name or is the
    /// only copy of a finished report.
    temp: Option<PathBuf>,
    file: std::fs::File,
}

impl ReportFile {
    /// # Errors
    /// When `path` exists and is not a regular file (a symlink is not
    /// followed), names no file, or its directory cannot take a new one.
    fn open(path: &Path) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;

        let refuse = |why: String| format!("--json {}: {why}", path.display());
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_symlink() => {
                return Err(refuse("is a symlink; name the file itself".into()));
            }
            Ok(m) if !m.is_file() => return Err(refuse("is not a regular file".into())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(refuse(e.to_string())),
        }
        let name = path
            .file_name()
            .ok_or_else(|| refuse("names no file".into()))?;
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
        let temp = path.with_file_name(temp_name);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|e| refuse(format!("cannot create a file beside it: {e}")))?;
        Ok(Self {
            path: path.to_path_buf(),
            temp: Some(temp),
            file,
        })
    }

    /// Write `json`, sync it and give it the report's name.
    ///
    /// # Errors
    /// When a step fails. A report that was written but could not take its
    /// name is kept, and the error says where.
    fn save(mut self, json: &[u8]) -> Result<(), String> {
        use std::io::Write;

        let shown = self.path.display().to_string();
        self.file
            .write_all(json)
            .and_then(|()| self.file.sync_all())
            .map_err(|e| format!("--json {shown}: the report was not written: {e}"))?;
        let Some(temp) = self.temp.take() else {
            return Ok(());
        };
        std::fs::rename(&temp, &self.path).map_err(|e| {
            format!(
                "--json {shown}: could not be replaced: {e}; the report is in {}",
                temp.display()
            )
        })
    }
}

impl Drop for ReportFile {
    fn drop(&mut self) {
        if let Some(temp) = &self.temp {
            let _ = std::fs::remove_file(temp);
        }
    }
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

    // Before the audit: with --apply it writes labels, and only the report says
    // why each was given.
    let report_file = args.json.as_deref().map(ReportFile::open).transpose()?;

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
    let json = serde_json::to_vec_pretty(&report)?;
    let saved = report_file.map_or(Ok(()), |f| f.save(&json));
    // A report that was not saved must not take the ids it labelled with it.
    if args.list || saved.is_err() {
        for id in &report.labelled {
            println!("label {id}");
        }
        for id in &report.unlabelled {
            println!("unlabel {id}");
        }
    }
    saved?;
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
    use super::ReportFile;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("atom_audit_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).expect("scratch dir");
        dir
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    fn names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
            .collect()
    }

    #[test]
    fn the_report_is_owner_only_and_replaces_the_old_one_whole() {
        let dir = scratch();
        let path = dir.join("report.json");
        ReportFile::open(&path)
            .and_then(|f| f.save(b"first, longer"))
            .expect("new");
        assert_eq!(mode(&path), 0o600, "a new report");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let mut old = std::fs::File::open(&path).expect("a reader of the old report");
        let next = ReportFile::open(&path).expect("open");
        assert_eq!(std::fs::read(&path).expect("read"), b"first, longer");
        next.save(b"second").expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        assert_eq!(mode(&path), 0o600, "a report replaced");
        let mut seen = String::new();
        old.read_to_string(&mut seen).expect("read the old report");
        assert_eq!(seen, "first, longer", "the old file is never written to");
        assert_eq!(names(&dir), ["report.json"], "no other file is left");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_run_that_never_saves_leaves_the_old_report_and_no_other_file() {
        let dir = scratch();
        let path = dir.join("report.json");
        std::fs::write(&path, "old").expect("old report");
        drop(ReportFile::open(&path).expect("open"));
        assert_eq!(std::fs::read(&path).expect("read"), b"old");
        assert_eq!(names(&dir), ["report.json"]);
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_report_that_cannot_take_its_name_is_kept_and_named() {
        let dir = scratch();
        let path = dir.join("report.json");
        let file = ReportFile::open(&path).expect("open");
        // The path became a directory while the audit ran.
        std::fs::create_dir(&path).expect("directory in the way");
        let err = file.save(b"verdicts").expect_err("rename refused");
        let kept = err.rsplit("the report is in ").next().expect("a path");
        assert_eq!(std::fs::read(kept).expect("the kept report"), b"verdicts");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
