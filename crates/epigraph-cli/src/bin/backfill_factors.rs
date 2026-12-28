//! Tier A factor backfill.
//!
//! Phase 1 (evidence): for each factorless claim that has eligible evidence
//! rows, calls `auto_wire_ds_update` with `confidence = 1.0` so only the
//! evidence-type weight shapes the BBA. Filters out:
//!   - untyped telemetry observations (epiclaw scheduled-task traces)
//!   - hierarchical-tree internals (level_0..2, plus malformed extraction_target
//!     strings that look like chapter-path values)
//!
//! Phase 2 (edges): for each factorless target with an incoming epistemic
//! edge (supports / corroborates / contradicts / refutes / refines / informs /
//! elaborates / specializes / generalizes / supersedes / frame_validates),
//! materializes a BBA via the existing `RestrictionKind` + `restrict_epistemic_*`
//! framework keyed by `edge.id`. Skips edges whose source is itself factorless.
//!
//! Run order matters: evidence-phase first so edge-phase sees fresh source
//! intervals.
//!
//! Both phases select claims that hold no BBA, so they work claim by claim:
//! `--limit` and `--offset` count claims, a page holds every eligible row of
//! each of its claims, and a claim's rows are wired and folded in one
//! transaction. A row that fails rolls its claim back, so the claim is still
//! selected by the next run. A claim left without a BBA (failed, or with
//! nothing to wire) stays selected too, so advance `--offset` to the printed
//! `next --offset`, not by `--limit`. Each phase has its own next offset:
//! `--offset` needs one `--phase`.
//!
//! The exit code is 1 when any row or edge of any phase failed; the summary
//! lines are printed either way.
//!
//! Phase 3 (`--phase rewire-edges`, never part of `all`): re-derives every
//! ALREADY-wired edge-factor BBA from its source's current interval, so rows
//! written under an older BBA shape (before #401's open-world discount) are
//! rewritten. A full refresh of every edge factor it selects; see
//! `epigraph_cli::backfill_factors` for the selection rules and the paging
//! idiom (fixed `--written-before`, `--limit N`, `--offset` advanced by the
//! printed `next --offset`, done when a page selects fewer than `--limit`
//! rows, which it prints as the last page).
//!
//! Targeted rewire (`--phase rewire-edges --sources-from-waves <wave files>`,
//! R-176(2) / R-177(4) class E): only the edges sourced at the claims the
//! waves moved, then at the targets those moved, pass after pass, each under
//! the guards in `epigraph_cli::backfill_factors` (a held edge is never
//! deleted or rewritten). With `--dry-run` it PREDICTS (one READ ONLY
//! transaction; `--predict-json` writes the per-edge and per-target report).
//! The predict records its options (`epsilon`, `max_passes`, `only_changed`,
//! the accepted list's size, the wave files): the apply must reuse exactly
//! them. A real targeted run needs the accepted list (`--edges-from`) and both
//! snapshot files (`--snapshot`, `--edge-rows`). Before its first write the
//! apply requires every wave claim to still hold its wave `written` value
//! (the value the predict worked from); a claim rewritten since the predict,
//! or put back to its `before`, refuses the run with nothing written (re-run
//! the predict). The fixed-point verify after
//! an apply is a predict over the L1 wave files AND the apply's `--snapshot`
//! file (an L1 claim the rewire refolded holds neither L1 value; the E
//! records chain onto the L1 ones), and must report nothing to rewrite.
//! Targeted mode leaves a row a fresh wire would write identically alone by
//! default (`--only-changed`, kept as an explicit spelling of the default):
//! a rewrite of an unchanged row bumps its `created_at` and refolds its
//! target for nothing, and the verify would count it as a rewrite.
//! `--rewrite-unchanged` opts out, for predict and apply alike.
//!
//! Listed links (`--phase missing-factors --edges-from <list>`, never part of
//! `all`): give each listed link the factor and the belief entry it misses,
//! and touch no other link. It is a DRY RUN unless `--apply` is given: the
//! same work in one transaction, printed link by link and rolled back.
//! `--apply` needs `--undo-record <new file>` and writes there what
//! `--phase undo-missing-factors --undo-record <file>` takes back, a dry run
//! as well unless `--apply` is given (docs/runbooks/factor-audit.md). The
//! repair refuses (exit 2) when the calibration file did not load. A link that repeats one
//! which holds the entry gets none. Take the list from a `factor-audit` manifest's header (`uncoupled_edge_ids`,
//! `edge_entry_missing_ids`); see `epigraph_cli::missing_factors`.
//!
//! A flag that would do nothing in the chosen mode is refused (exit 2) rather
//! than ignored: `--limit`, `--offset` and `--written-before` on a targeted
//! run, `--max-passes` without `--until-fixed` (one pass), `--snapshot` and
//! `--edge-rows` on a predict, `--predict-json` on an apply, the targeted
//! switches on the un-targeted phases, `--written-before` outside
//! `rewire-edges`.
//!
//! There is no built-in batching (accepted lists of a few hundred edges,
//! canary edges first, a gate between batches): the gate is an operator
//! check, not something this binary can decide. To split an accepted list
//! across runs, give each run its own `--edges-from` slice and pass
//! `--sources-from-waves` the L1 wave files PLUS every earlier run's
//! `--snapshot` file: a claim an earlier run refolded holds neither of its
//! L1 values, and its E records chain onto the L1 ones. On a cycle, a finite `--epsilon` leaves each row
//! within about epsilon of a fresh wire, so there the verify is bounded (no
//! hold, every |d_edge| below the run's tolerance) rather than empty. Undo an
//! apply with `restore_edge_factors --edge-rows` and then
//! `restore_belief_cache --from <the --snapshot file>`.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter};
use std::path::{Path, PathBuf};

use clap::{Parser, ValueEnum};
use epigraph_cli::backfill_factors::{run_rewire_phase, RewireOptions, EDGE_QUERY};
use epigraph_cli::belief_mode_check::{enforce_build_fold_or_exit, enforce_or_exit, RunIntent};
use epigraph_cli::edge_rewire::{
    predict_targeted_rewire, require_wave_claims_written, run_targeted_rewire,
    running_binary_sha256, seed_from_waves, TargetedRunOptions, DEFAULT_EPSILON,
    DEFAULT_MAX_PASSES,
};
use epigraph_cli::missing_factors::run_missing_factors;
use epigraph_cli::missing_factors_undo::undo_missing_factors;
use epigraph_db::visibility::Viewer;
use epigraph_service::ds_auto::{self, EdgeFactorOutcome};
use sqlx::{Acquire, PgPool};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "backfill_factors", about = "Tier A factor backfill")]
struct Cli {
    /// Which phase to run
    #[arg(long, value_enum, default_value_t = Phase::All)]
    phase: Phase,
    /// Process at most N claims in each phase, or N edges in rewire-edges
    /// (0, the default, = unlimited). Not in targeted mode, which takes its
    /// edges from the waves.
    #[arg(long)]
    limit: Option<usize>,
    /// Skip the first N claims, or edges in rewire-edges (paginate with the
    /// printed `next --offset`; default 0). Not with `--phase all`, whose
    /// phases page separately, and not in targeted mode.
    #[arg(long)]
    offset: Option<usize>,
    /// Log what would be written without persisting (the default of
    /// missing-factors and undo-missing-factors)
    #[arg(long)]
    dry_run: bool,
    /// missing-factors and undo-missing-factors only: write. Without it these
    /// phases are a dry run. Needs `--undo-record`
    #[arg(long, conflicts_with = "dry_run")]
    apply: bool,
    /// missing-factors with --apply: write the rows this run changes here
    /// (must not exist). undo-missing-factors: the file to take back
    #[arg(long, value_name = "FILE")]
    undo_record: Option<PathBuf>,
    /// rewire-edges only: rewrite only edge-factor rows last written before
    /// this RFC 3339 instant (e.g. the deploy time of the new BBA shape)
    #[arg(long)]
    written_before: Option<chrono::DateTime<chrono::Utc>>,
    /// Proceed with a writing run although this process's belief modes differ
    /// from the API's `/health` report (or cannot be read). For tests and a
    /// deliberate, recorded override only.
    #[arg(long, hide = true)]
    allow_mode_skew: bool,
    /// rewire-edges, targeted: the wave files (`recompute_claim_belief
    /// --snapshot` output) whose moved claims are pass 1's sources and whose
    /// `before` values are the row-class baseline. Enables targeted mode.
    #[arg(long, num_args = 1.., value_name = "WAVE_FILE")]
    sources_from_waves: Vec<PathBuf>,
    /// rewire-edges, targeted: the accepted edge list (one edge id per line;
    /// blank and `#` lines ignored). Required for a real targeted run, and
    /// for missing-factors, where it is the links to repair.
    #[arg(long)]
    edges_from: Option<PathBuf>,
    /// rewire-edges, targeted, --dry-run: write the predict report here
    /// (must not exist).
    #[arg(long)]
    predict_json: Option<PathBuf>,
    /// rewire-edges, targeted, with --until-fixed: stop after this many
    /// passes (default 10). Without --until-fixed the run is one pass, so
    /// the flag is refused there rather than ignored.
    #[arg(long)]
    max_passes: Option<usize>,
    /// rewire-edges, targeted: a target moved when bel or pl changed by more
    /// (default 1e-9).
    #[arg(long, value_parser = epigraph_cli::float_args::non_negative)]
    epsilon: Option<f64>,
    /// rewire-edges, targeted: leave a row alone when a fresh wire equals it.
    /// The default; accepted as its explicit spelling.
    #[arg(long, conflicts_with = "rewrite_unchanged")]
    only_changed: bool,
    /// rewire-edges, targeted: rewrite every reached row, also one a fresh
    /// wire would write identically (bumps its `created_at`).
    #[arg(long)]
    rewrite_unchanged: bool,
    /// rewire-edges, targeted: run passes until one moves nothing (else one
    /// pass).
    #[arg(long)]
    until_fixed: bool,
    /// rewire-edges, targeted, real run: append the target caches' wave
    /// records here (must not exist).
    #[arg(long)]
    snapshot: Option<PathBuf>,
    /// rewire-edges, targeted, real run: append the rewritten rows' records
    /// here (must not exist).
    #[arg(long)]
    edge_rows: Option<PathBuf>,
}

/// Why an invocation is refused before it touches the database, if it is.
///
/// A flag that would do nothing in the chosen mode is refused rather than
/// silently ignored: an operator who passes `--max-passes 10` without
/// `--until-fixed`, or `--limit` to a targeted run, believes the run is
/// bounded in a way it is not. And a real targeted run is always an
/// accepted list, with both snapshot files.
fn argv_problem(cli: &Cli) -> Option<String> {
    fn named(flags: &[(bool, &'static str)]) -> Vec<&'static str> {
        flags
            .iter()
            .filter(|(set, _)| *set)
            .map(|(_, f)| *f)
            .collect()
    }
    let refuse = |flags: Vec<&str>, why: &str| -> Option<String> {
        (!flags.is_empty())
            .then(|| format!("{} {why}; refused rather than ignored", flags.join(", ")))
    };
    let undo = cli.phase == Phase::UndoMissingFactors;
    if cli.phase != Phase::MissingFactors && !undo {
        if let Some(p) = refuse(
            named(&[
                (cli.apply, "--apply"),
                (cli.undo_record.is_some(), "--undo-record"),
            ]),
            "applies only to --phase missing-factors and undo-missing-factors (the other phases \
             write unless --dry-run)",
        ) {
            return Some(p);
        }
    }
    if undo {
        if cli.undo_record.is_none() {
            return Some("--phase undo-missing-factors needs --undo-record".into());
        }
        if let Some(p) = refuse(
            named(&[
                (cli.limit.is_some(), "--limit"),
                (cli.offset.is_some(), "--offset"),
            ]),
            "page the phases that select for themselves (a run is undone whole)",
        ) {
            return Some(p);
        }
    }
    if cli.sources_from_waves.is_empty() {
        let listed = cli.phase == Phase::MissingFactors;
        let targeted_only = named(&[
            (cli.edges_from.is_some() && !listed, "--edges-from"),
            (cli.predict_json.is_some(), "--predict-json"),
            (cli.snapshot.is_some(), "--snapshot"),
            (cli.edge_rows.is_some(), "--edge-rows"),
            (cli.only_changed, "--only-changed"),
            (cli.rewrite_unchanged, "--rewrite-unchanged"),
            (cli.until_fixed, "--until-fixed"),
            (cli.max_passes.is_some(), "--max-passes"),
            (cli.epsilon.is_some(), "--epsilon"),
        ]);
        if let Some(p) = refuse(targeted_only, "need targeted mode (--sources-from-waves)") {
            return Some(p);
        }
        if listed {
            if cli.edges_from.is_none() {
                return Some("--phase missing-factors needs --edges-from".into());
            }
            if cli.apply && cli.undo_record.is_none() {
                return Some("--phase missing-factors --apply needs --undo-record".into());
            }
            if let Some(p) = refuse(
                named(&[(cli.undo_record.is_some() && !cli.apply, "--undo-record")]),
                "records what --apply writes (a dry run writes nothing)",
            ) {
                return Some(p);
            }
            if let Some(p) = refuse(
                named(&[
                    (cli.limit.is_some(), "--limit"),
                    (cli.offset.is_some(), "--offset"),
                ]),
                "page the phases that select for themselves (missing-factors takes its list whole)",
            ) {
                return Some(p);
            }
        }
        if let Some(p) = refuse(
            named(&[(
                cli.offset.unwrap_or(0) > 0 && cli.phase == Phase::All,
                "--offset",
            )]),
            "needs one --phase (each phase has its own next offset)",
        ) {
            return Some(p);
        }
        return refuse(
            named(&[(
                cli.written_before.is_some() && cli.phase != Phase::RewireEdges,
                "--written-before",
            )]),
            "applies only to --phase rewire-edges",
        );
    }
    if cli.phase != Phase::RewireEdges {
        return Some("--sources-from-waves needs --phase rewire-edges".into());
    }
    if let Some(p) = refuse(
        named(&[
            (cli.limit.is_some(), "--limit"),
            (cli.offset.is_some(), "--offset"),
            (cli.written_before.is_some(), "--written-before"),
        ]),
        "page the un-targeted phase only (a targeted run takes its edges from the waves \
         and --edges-from)",
    ) {
        return Some(p);
    }
    if let Some(p) = refuse(
        named(&[(cli.max_passes.is_some() && !cli.until_fixed, "--max-passes")]),
        "needs --until-fixed (without it a targeted run is one pass)",
    ) {
        return Some(p);
    }
    if cli.dry_run {
        return refuse(
            named(&[
                (cli.snapshot.is_some(), "--snapshot"),
                (cli.edge_rows.is_some(), "--edge-rows"),
            ]),
            "record a real run's writes (a --dry-run predict writes none)",
        );
    }
    if let Some(p) = refuse(
        named(&[(cli.predict_json.is_some(), "--predict-json")]),
        "is the --dry-run predict's report (a real run writes none)",
    ) {
        return Some(p);
    }
    let mut missing = Vec::new();
    if cli.edges_from.is_none() {
        missing.push("--edges-from");
    }
    if cli.snapshot.is_none() {
        missing.push("--snapshot");
    }
    if cli.edge_rows.is_none() {
        missing.push("--edge-rows");
    }
    (!missing.is_empty()).then(|| {
        format!(
            "a real targeted rewire needs {} (an apply is always an accepted list, recorded)",
            missing.join(", ")
        )
    })
}

#[derive(ValueEnum, Clone, Copy, PartialEq)]
enum Phase {
    All,
    Evidence,
    Edges,
    /// Rewrite already-wired edge-factor BBAs (not part of `all`)
    RewireEdges,
    /// Give the links of `--edges-from` the factor and the belief entry they
    /// miss (not part of `all`; a dry run unless `--apply`)
    MissingFactors,
    /// Take back the missing-factors run recorded in `--undo-record` (not part
    /// of `all`; a dry run unless `--apply`)
    UndoMissingFactors,
}

impl Cli {
    /// Whether this run commits nothing.
    fn writes_nothing(&self) -> bool {
        if matches!(
            self.phase,
            Phase::MissingFactors | Phase::UndoMissingFactors
        ) {
            !self.apply
        } else {
            self.dry_run
        }
    }
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();
    if let Some(problem) = argv_problem(&cli) {
        eprintln!("backfill_factors: {problem}");
        std::process::exit(2);
    }
    // Which calibration this run weighs by, before anything else can fail, so
    // every run is auditable (backlog 26a12f41), plus any shipped evidence type
    // a CALIBRATION_PATH override does not resolve.
    tracing::info!(
        calibration = %epigraph_engine::calibration::CalibrationConfig::cached_source(),
        "calibration loaded at startup"
    );
    for warning in epigraph_engine::calibration::CalibrationConfig::startup_warnings() {
        tracing::warn!("calibration: {warning}");
    }
    let refused_run = if !cli.sources_from_waves.is_empty() {
        Some("a targeted rewire")
    } else if cli.phase == Phase::MissingFactors && cli.apply {
        Some("--phase missing-factors --apply")
    } else {
        None
    };
    if let Some(run) = refused_run {
        // A calibration that did not load would weight every row under the
        // wrong vocabulary (backlog d83b998a): these runs refuse.
        let problems = epigraph_engine::calibration::CalibrationConfig::startup_problems();
        if !problems.is_empty() {
            eprintln!("backfill_factors: refusing {run}: {}", problems.join("; "));
            std::process::exit(2);
        }
    }

    // Before the database: a writing run must show its belief modes match the
    // API's (SPEC §10.2). A dry run writes nothing and is exempt.
    let intent = if cli.writes_nothing() {
        RunIntent::WritesNothing
    } else {
        RunIntent::Writes
    };
    enforce_or_exit("backfill_factors", intent, cli.allow_mode_skew).await;
    // Agreement on the flag is not enough: this build's cache writers fold only
    // the legacy way, so a writing run under another fold refuses.
    enforce_build_fold_or_exit("backfill_factors", intent);

    // CLI maintenance bin: the operator is the authority and the work is
    // corpus-wide. See `epigraph_cli::MaintenancePool` for why that earns a
    // bypass and a request handler does not.
    //
    // Built AFTER clap has parsed: an argv error must be reported as an argv
    // error, not as a connection failure. And `_maint_conn` is held for the
    // whole run — the lease attests to THAT connection, and the pre-PR-15
    // template dropped it while the viewer lived on.
    let maint = epigraph_cli::MaintenancePool::connect("backfill_factors")
        .await
        .expect("maintenance pool");
    let session = maint
        .viewer(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance viewer");
    let viewer = session.viewer();
    match run(cli, maint.pool().clone(), viewer).await {
        Ok(0) => {}
        Ok(failed) => {
            eprintln!("backfill_factors: {failed} failed; see the warnings above");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

/// Run the chosen phases; returns how many rows or edges failed.
async fn run(
    cli: Cli,
    pool: sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut failed = 0;
    let (limit, offset) = (cli.limit.unwrap_or(0), cli.offset.unwrap_or(0));
    if matches!(cli.phase, Phase::All | Phase::Evidence) {
        let summary = run_evidence_phase(&pool, viewer, limit, offset, cli.dry_run).await?;
        println!("evidence phase: {summary}");
        summary.print_paging("evidence", limit, offset, cli.dry_run);
        failed += summary.failed;
    }
    if matches!(cli.phase, Phase::All | Phase::Edges) {
        let summary = run_edge_phase(&pool, viewer, limit, offset, cli.dry_run).await?;
        println!("edge phase: {summary}");
        summary.print_paging("edge", limit, offset, cli.dry_run);
        failed += summary.failed;
    }
    if let (Phase::MissingFactors, Some(list)) = (cli.phase, &cli.edges_from) {
        let apply = cli.undo_record.as_deref().filter(|_| cli.apply);
        let report = run_missing_factors(&pool, viewer, &read_edge_list(list)?, apply)
            .await
            .map_err(|e| format!("missing-factors: {e:#}"))?;
        println!("{report}");
        return Ok(0);
    }
    if let (Phase::UndoMissingFactors, Some(record)) = (cli.phase, &cli.undo_record) {
        let report = undo_missing_factors(&pool, viewer, record, cli.apply)
            .await
            .map_err(|e| format!("undo-missing-factors: {e:#}"))?;
        println!("{report}");
        return Ok(0);
    }
    if cli.phase == Phase::RewireEdges && !cli.sources_from_waves.is_empty() {
        return run_targeted(&cli, &pool, viewer).await;
    }
    if cli.phase == Phase::RewireEdges {
        let opts = RewireOptions {
            limit,
            offset,
            dry_run: cli.dry_run,
            written_before: cli.written_before,
        };
        let summary = run_rewire_phase(&pool, viewer, &opts).await?;
        println!("rewire-edges phase: {summary}");
        failed += summary.failed;
        if !cli.dry_run && summary.is_last_page(limit) {
            println!("rewire-edges paging: last page (fewer than --limit rows selected)");
        } else if !cli.dry_run && summary.eligible > 0 {
            // Skipped-non-epistemic, unchanged and failed rows stay selected; the next
            // page must step past them or it reselects them forever.
            println!(
                "rewire-edges paging: next --offset {} (same --written-before)",
                offset + summary.persisting()
            );
            if !summary.made_progress() {
                eprintln!(
                    "rewire-edges: this page rewrote or removed nothing ({} persisting rows); \
                     do not repeat it at the same --offset",
                    summary.persisting()
                );
            }
        }
    }
    Ok(failed)
}

fn create_new(path: &Path) -> Result<BufWriter<File>, Box<dyn std::error::Error>> {
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(BufWriter::new(f))
}

fn read_edge_list(path: &Path) -> Result<BTreeSet<Uuid>, Box<dyn std::error::Error>> {
    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = BTreeSet::new();
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        out.insert(
            Uuid::parse_str(t)
                .map_err(|e| format!("{} line {}: not an edge id: {e}", path.display(), i + 1))?,
        );
    }
    Ok(out)
}

/// `--phase rewire-edges --sources-from-waves ...`: predict (`--dry-run`) or
/// apply the targeted rewire. Returns how many edges failed.
async fn run_targeted(
    cli: &Cli,
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut records = Vec::new();
    for p in &cli.sources_from_waves {
        let f = File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
        records.extend(
            epigraph_cli::belief_cache::read_wave(BufReader::new(f))
                .map_err(|e| format!("{}: {e}", p.display()))?,
        );
    }
    // Stamped on both a predict and an apply, so the apply can be checked to
    // be the binary that predicted (design: the same binary sha as the predict).
    let binary_sha256 = running_binary_sha256();
    println!("backfill_factors binary sha256: {binary_sha256}");
    let epsilon = cli.epsilon.unwrap_or(DEFAULT_EPSILON);
    let seed = seed_from_waves(&records, epsilon);
    let opts = TargetedRunOptions {
        edges: cli.edges_from.as_deref().map(read_edge_list).transpose()?,
        max_passes: if cli.until_fixed {
            cli.max_passes.unwrap_or(DEFAULT_MAX_PASSES)
        } else {
            1
        },
        epsilon,
        only_changed: !cli.rewrite_unchanged,
        ..TargetedRunOptions::default()
    };
    println!(
        "targeted rewire: {} wave record(s), {} moved source(s), accepted list: {}, \
         only_changed={}",
        records.len(),
        seed.moved.len(),
        opts.edges
            .as_ref()
            .map_or_else(|| "none".to_string(), |e| e.len().to_string()),
        opts.only_changed
    );
    if cli.dry_run {
        let mut report = predict_targeted_rewire(pool, viewer, &seed, &opts).await?;
        report.binary_sha256 = binary_sha256;
        report.run.wave_files = cli
            .sources_from_waves
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        println!(
            "PREDICT ({}): would_rewrite={} unchanged={} held={:?} would_remove={} \
             would_vacate={} cycle_unconverged={} not_selectable={} scc_sizes={:?} \
             mass_unreadable={} converged={} passes={}",
            report.seed_mode,
            report.totals.would_rewrite,
            report.totals.unchanged,
            report.totals.held,
            report.totals.would_remove,
            report.totals.would_vacate,
            report.totals.cycle_unconverged,
            report.totals.not_selectable,
            report.totals.scc_sizes,
            report.totals.mass_unreadable,
            report.converged,
            report.passes.len()
        );
        if let Some(path) = &cli.predict_json {
            let mut w = create_new(path)?;
            serde_json::to_writer_pretty(&mut w, &report)?;
            std::io::Write::flush(&mut w)?;
            println!("predict report: {}", path.display());
        }
        return Ok(0);
    }
    let (Some(snapshot), Some(edge_rows)) = (&cli.snapshot, &cli.edge_rows) else {
        return Err("a real targeted rewire needs --snapshot and --edge-rows".into());
    };
    // Refuse a wave-claim state the predict did not work from BEFORE the
    // snapshot files exist, so a refused run leaves none behind to block the
    // re-run under the same names (backlog ed2f99a8). The library re-checks.
    require_wave_claims_written(pool, &seed).await?;
    let mut wave_w = create_new(snapshot)?;
    let mut rows_w = create_new(edge_rows)?;
    let report = run_targeted_rewire(pool, viewer, &seed, &opts, &mut wave_w, &mut rows_w).await?;
    for p in &report.passes {
        println!(
            "pass {}: selected={} rewired={} unchanged={} held={:?} chain_boundary_held={} \
             skipped_stale={} failed={} moved_targets={} not_selectable={}",
            p.pass,
            p.selected,
            p.rewired,
            p.unchanged,
            p.held,
            p.chain_boundary_held,
            p.skipped_stale,
            p.failed,
            p.moved_targets,
            p.not_selectable
        );
    }
    println!(
        "targeted rewire: rewired={} converged={} unconverged_edges={} not_selectable={}",
        report.rewired(),
        report.converged,
        report.unconverged_edges.len(),
        report.not_selectable
    );
    Ok(report.passes.iter().map(|p| p.failed).sum())
}

/// What the evidence or the edge phase did. The counters are rows (evidence
/// rows or edges) except `claims` and `claims_unwired`.
#[derive(Default)]
struct PhaseSummary {
    /// The claims of this page.
    claims: usize,
    /// Of `claims`, those this run stored no BBA for: still selected, so the
    /// next page starts after them.
    claims_unwired: usize,
    eligible: usize,
    wired: usize,
    skipped_source_factorless: usize,
    skipped_non_epistemic: usize,
    skipped_vacuous: usize,
    skipped_candidate: usize,
    /// Retracted between the selection and the edge's turn.
    skipped_not_in_force: usize,
    /// Every row of a claim whose transaction did not commit.
    failed: usize,
}

impl PhaseSummary {
    fn of_page<R>(claims: &[(Uuid, Vec<R>)]) -> Self {
        Self {
            claims: claims.len(),
            eligible: claims.iter().map(|(_, rows)| rows.len()).sum(),
            ..Self::default()
        }
    }

    /// Add one claim's result: `Err` holds the number of its rows.
    fn add_claim(&mut self, result: Result<Self, usize>) {
        let done = result.unwrap_or_else(|failed| Self {
            failed,
            ..Self::default()
        });
        self.claims_unwired += usize::from(done.wired == 0);
        self.wired += done.wired;
        self.skipped_source_factorless += done.skipped_source_factorless;
        self.skipped_non_epistemic += done.skipped_non_epistemic;
        self.skipped_vacuous += done.skipped_vacuous;
        self.skipped_candidate += done.skipped_candidate;
        self.skipped_not_in_force += done.skipped_not_in_force;
        self.failed += done.failed;
    }

    /// Where a `--limit` run goes on.
    fn print_paging(&self, phase: &str, limit: usize, offset: usize, dry_run: bool) {
        if limit == 0 || dry_run {
            return;
        }
        if self.claims < limit {
            println!("{phase} paging: last page (fewer than --limit claims selected)");
        } else {
            println!(
                "{phase} paging: next --offset {}",
                offset + self.claims_unwired
            );
        }
    }
}

impl std::fmt::Display for PhaseSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "claims={} claims_unwired={} eligible={} wired={} skipped_source_factorless={} skipped_non_epistemic={} skipped_vacuous={} skipped_candidate={} skipped_not_in_force={} failed={}",
            self.claims,
            self.claims_unwired,
            self.eligible,
            self.wired,
            self.skipped_source_factorless,
            self.skipped_non_epistemic,
            self.skipped_vacuous,
            self.skipped_candidate,
            self.skipped_not_in_force,
            self.failed
        )
    }
}

/// `rows`, which arrive ordered by claim, as one group per claim.
fn by_claim<R>(rows: Vec<R>, claim_of: impl Fn(&R) -> Uuid) -> Vec<(Uuid, Vec<R>)> {
    let mut out: Vec<(Uuid, Vec<R>)> = Vec::new();
    for row in rows {
        let claim = claim_of(&row);
        match out.last_mut() {
            Some((c, group)) if *c == claim => group.push(row),
            _ => out.push((claim, vec![row])),
        }
    }
    out
}

/// `(evidence, claim, signer, evidence_type, extraction_target)`.
type EvidenceRow = (Uuid, Uuid, Uuid, String, Option<String>);
/// `(edge, author, source, target, relationship)`: `author` is the source
/// claim's author (`EDGE_QUERY`, ruling R-49), never the edge's signer.
type EdgeRow = (Uuid, Uuid, Uuid, Uuid, String);

/// Evidence-phase eligibility: factorless claim, evidence row not telemetry,
/// not a textbook hierarchical-tree internal (L0/L1/L2, or a chapter path such
/// as "Introductory Business Statistics 2e > Ch 2 > ..." that older ingests
/// wrote as the extraction target), evidence has a signer.
///
/// `$1`/`$2` page by claim, never by row: a page holds every eligible row of
/// each of its claims, because wiring one of them takes the claim out of the
/// selection.
const EVIDENCE_QUERY: &str = r#"
WITH eligible AS (
  SELECT ev.id, ev.claim_id, ev.signer_id, ev.evidence_type::text AS evidence_type,
         ev.properties->>'extraction_target' AS extr_tgt, ev.created_at
  FROM evidence ev
  JOIN claims c ON c.id = ev.claim_id
  WHERE c.is_current
    AND NOT EXISTS (SELECT 1 FROM mass_functions mf WHERE mf.claim_id = c.id)
    AND ev.signer_id IS NOT NULL
    AND NOT (
      -- telemetry: untyped observation rows
      ev.evidence_type = 'observation'
      AND ev.properties->>'type' IS NULL
      AND ev.properties->>'extraction_target' IS NULL
    )
    AND COALESCE(ev.properties->>'extraction_target','') NOT IN ('level_0','level_1','level_2')
    AND (
      ev.properties->>'extraction_target' IS NULL
      OR ev.properties->>'extraction_target' IN ('level_3')
      OR ev.properties->>'extraction_target' !~ '^level_[0-9]'
    )
    AND COALESCE(ev.properties->>'extraction_target','') NOT LIKE '%>%'
), page AS (
  SELECT DISTINCT claim_id FROM eligible ORDER BY claim_id LIMIT $1 OFFSET $2
)
SELECT id, claim_id, signer_id, evidence_type, extr_tgt
FROM eligible JOIN page USING (claim_id)
ORDER BY claim_id, created_at, id
"#;

/// `limit` and `offset` as the queries bind them (0 = unlimited).
fn page_binds(limit: usize, offset: usize) -> (i64, i64) {
    let limit = if limit == 0 { usize::MAX } else { limit };
    (
        i64::try_from(limit).unwrap_or(i64::MAX),
        i64::try_from(offset).unwrap_or(i64::MAX),
    )
}

async fn run_evidence_phase(
    pool: &PgPool,
    viewer: &Viewer,
    limit: usize,
    offset: usize,
    dry_run: bool,
) -> Result<PhaseSummary, Box<dyn std::error::Error>> {
    let (lim, off) = page_binds(limit, offset);
    let rows: Vec<EvidenceRow> = sqlx::query_as(EVIDENCE_QUERY)
        .bind(lim)
        .bind(off)
        .fetch_all(pool)
        .await?;
    let claims = by_claim(rows, |r| r.1);
    let mut summary = PhaseSummary::of_page(&claims);
    if dry_run {
        println!(
            "DRY RUN: would wire {} evidence rows (showing first 5):",
            summary.eligible
        );
        for (eid, cid, sid, etype, extr) in claims.iter().flat_map(|(_, r)| r).take(5) {
            println!("  evidence={eid} claim={cid} signer={sid} type={etype} extr={extr:?}");
        }
        return Ok(summary);
    }
    for (claim, rows) in &claims {
        let result = wire_claim_evidence(pool, viewer, rows).await;
        summary.add_claim(result.map_err(|e| {
            tracing::warn!(%claim, "evidence wire failed, the claim is rolled back: {e}");
            rows.len()
        }));
    }
    Ok(summary)
}

/// Wire every evidence row of one claim in one transaction: all or none.
///
/// Each row runs under a savepoint, and a row that fails is tried again after
/// the others: a row that may not enter the claim's cache fails while it is
/// the claim's only input and succeeds once another row is stored.
async fn wire_claim_evidence(
    pool: &PgPool,
    viewer: &Viewer,
    rows: &[EvidenceRow],
) -> Result<PhaseSummary, String> {
    let mut tx = pool.begin().await.map_err(|e| format!("begin: {e}"))?;
    let mut pending: Vec<&EvidenceRow> = rows.iter().collect();
    while !pending.is_empty() {
        let before = pending.len();
        let mut again = Vec::new();
        let mut last_error = String::new();
        for row in pending {
            let mut sp = tx.begin().await.map_err(|e| format!("savepoint: {e}"))?;
            match wire_evidence_row(&mut sp, viewer, row).await {
                Ok(()) => sp.commit().await.map_err(|e| format!("release: {e}"))?,
                Err(e) => {
                    sp.rollback().await.map_err(|e| format!("rollback: {e}"))?;
                    last_error = format!("evidence {}: {e}", row.0);
                    again.push(row);
                }
            }
        }
        if again.len() == before {
            return Err(last_error);
        }
        pending = again;
    }
    tx.commit().await.map_err(|e| format!("commit: {e}"))?;
    Ok(PhaseSummary {
        wired: rows.len(),
        ..PhaseSummary::default()
    })
}

async fn wire_evidence_row(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    (evidence_id, claim_id, signer_id, evidence_type, _extr): &EvidenceRow,
) -> Result<(), String> {
    // The served calibration (`CALIBRATION_PATH`, else the compiled-in
    // copy), never a cwd file with a 0.7 fallback (backlog d83b998a).
    let weight = epigraph_engine::calibration::CalibrationConfig::cached()
        .get_evidence_type_weight(evidence_type);
    // A hypothesis's evidence goes on its status frame, as every other
    // evidence writer files it (backlog 4146768d).
    let file_on = epigraph_engine::promotion::hypothesis_filing_frame(conn, viewer, *claim_id)
        .await
        .map_err(|e| format!("filing frame: {e}"))?
        .map(|f| f.id);
    ds_auto::auto_wire_ds_update_filed_on(
        conn,
        viewer,
        *claim_id,
        *signer_id,
        1.0, // confidence: only evidence-type weight shapes the BBA
        weight,
        true, // existing ingest semantics: evidence supports its claim
        Some(evidence_type),
        ds_auto::EvidenceSource::Row(*evidence_id),
        // No truth_value seed: a factorless claim's truth_value may already
        // be derived from the very evidence this backfills, so seeding it
        // would count that evidence twice (drain U026, operator Q3).
        false,
        file_on,
    )
    .await
    .map(|_| ())
}

async fn run_edge_phase(
    pool: &PgPool,
    viewer: &Viewer,
    limit: usize,
    offset: usize,
    dry_run: bool,
) -> Result<PhaseSummary, Box<dyn std::error::Error>> {
    let (lim, off) = page_binds(limit, offset);
    let rows: Vec<EdgeRow> = sqlx::query_as(EDGE_QUERY)
        .bind(lim)
        .bind(off)
        .fetch_all(pool)
        .await?;
    let claims = by_claim(rows, |r| r.3);
    let mut summary = PhaseSummary::of_page(&claims);
    if dry_run {
        println!(
            "DRY RUN: would attempt {} edge factors (showing first 5):",
            summary.eligible
        );
        for (eid, author, src, tgt, rel) in claims.iter().flat_map(|(_, r)| r).take(5) {
            println!("  edge={eid} author={author} {src} —[{rel}]→ {tgt}");
        }
        return Ok(summary);
    }
    for (target, rows) in &claims {
        let result = wire_claim_edges(pool, viewer, rows).await;
        summary.add_claim(result.map_err(|e| {
            tracing::warn!(%target, "edge wire failed, the target is rolled back: {e}");
            rows.len()
        }));
    }
    Ok(summary)
}

/// Wire every edge into one target in one transaction: all or none.
async fn wire_claim_edges(
    pool: &PgPool,
    viewer: &Viewer,
    rows: &[EdgeRow],
) -> Result<PhaseSummary, String> {
    let mut done = PhaseSummary::default();
    let mut tx = pool.begin().await.map_err(|e| format!("begin: {e}"))?;
    for (edge_id, author, source_id, target_id, relationship) in rows {
        let outcome = ds_auto::auto_wire_ds_for_edge(
            &mut tx,
            viewer,
            *edge_id,
            *author,
            *source_id,
            *target_id,
            relationship,
        )
        .await
        .map_err(|e| format!("edge {edge_id}: {e}"))?;
        *match outcome {
            EdgeFactorOutcome::Wired => &mut done.wired,
            EdgeFactorOutcome::SourceFactorless => &mut done.skipped_source_factorless,
            EdgeFactorOutcome::NonEpistemic => &mut done.skipped_non_epistemic,
            EdgeFactorOutcome::Vacuous => &mut done.skipped_vacuous,
            EdgeFactorOutcome::Candidate => &mut done.skipped_candidate,
            EdgeFactorOutcome::NotInForce => &mut done.skipped_not_in_force,
        } += 1;
    }
    tx.commit().await.map_err(|e| format!("commit: {e}"))?;
    Ok(done)
}
