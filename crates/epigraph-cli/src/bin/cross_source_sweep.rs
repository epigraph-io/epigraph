//! Batch driver for the cross-source matcher (spec §Tasks 18).
//!
//! Picks a window of recently-touched claims that haven't been scanned in 7+
//! days, runs the matching pipeline against them, optionally applies the
//! promotions, and stamps `claims.last_match_scan_at` so the next sweep
//! advances. Output is a single JSON line on stdout, easy to feed into
//! scheduled-job logs. It exits 0, 1 when the run failed (a run in which the
//! model gave no usable verdict on any pair included), [`NEEDS_ATTENTION`], or
//! [`RATE_LIMITED`].
//!
//! `--recent` (backlog efc1d318) switches the seed selection to the post-write
//! drain: current, never-scanned, embedded, non-status claims created within
//! `--window` (default one day) that pass the matcher's eligibility gate,
//! oldest first, capped by `--limit` (alias `--cap`). The
//! matcher run and the stamp are the default sweep's own, see
//! `epigraph_cli::cross_source_recent`.

// The report is one `json!` with more keys than the default limit allows.
#![recursion_limit = "256"]

use async_trait::async_trait;
use clap::Parser;
use epigraph_cli::cross_source_recent::{
    parse_window, select_due_seeds, select_recent_seeds, sweep_seeds, SweepInputs,
    DEFAULT_MAX_MODEL_CALLS, DEFAULT_WINDOW,
};
use epigraph_cli::enrichment::rate_limit::{RateLimitBudget, DEFAULT_RATE_LIMIT_WAIT};
use epigraph_cli::matching_client::RerankBridgesClient;
use epigraph_engine::matching::calibration::MatcherConfig;
use epigraph_engine::matching::pipeline::{NoUsableVerdict, RunReport};
use epigraph_engine::matching::verifier::{Verdict, VerifierClient};
use std::num::NonZeroUsize;
use std::process::ExitCode;
use std::time::Duration;
use uuid::Uuid;

/// The exit status of a run that ended normally, stamped the seeds it finished,
/// and has something to report ([`RunReport::attention`]). Not 2, which is
/// clap's for a usage error.
const NEEDS_ATTENTION: u8 = 3;

/// The exit status of a run that stopped asking because of a rate limit it could
/// not wait out, and has nothing else to report. Its verdicts are stored and the
/// seeds it finished are stamped; the next run takes up the rest.
const RATE_LIMITED: u8 = 4;

const DEFAULT_RATE_LIMIT_WAIT_MINS: u64 = DEFAULT_RATE_LIMIT_WAIT.as_secs() / 60;

/// Stub verifier for `--count-only`: **no answer** for every pair, so the band
/// distribution can be measured without spending LLM tokens and without the
/// stub's silence being mistaken for a finding.
///
/// It used to return `relationship: "derives_from", strength: 0.0`, which
/// `map_relationship` sent (at the time — `derives_from` now maps to
/// `MatchVerdict::Overlapping`, see issue #388) to `MatchVerdict::Distinct` →
/// `PolicyAction::Reject`
/// → `Policy::patch_verdict("distinct")` — i.e. the *same* fabrication this
/// binary's real verifier was fixed for, reached by the same mechanism, from a
/// path where no model was asked anything at all. That wrote 12,006
/// `status='rejected'` rows carrying the rationale `"count-only run; verifier
/// skipped"` in prod (MEASURED, read-only, all from one 2026-05-23 run).
///
/// Returning `None` loses **no** band-distribution information: `run_pipeline`
/// increments `mid_band` *before* it inspects the slot, so every pair routed
/// here is still counted; the ones that used to be labelled `rejected` are now
/// reported honestly as `skipped_no_verdict`, and `rejected` narrows to the
/// low-band pairs that really were rejected on score. The only thing dropped is
/// the `match_candidates` write — and that write is the harm, on a run that
/// already forces `--dry-run` and already skips the `last_match_scan_at` stamp
/// because it is an analysis run, not a real sweep.
struct CountOnlyVerifier;

#[async_trait]
impl VerifierClient for CountOnlyVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        // One slot per input pair (the trait's alignment contract), every one
        // `None`. Nothing was asked, so there is nothing to report.
        Ok(pairs.iter().map(|_| None).collect())
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "cross_source_sweep",
    about = "Sweep claims for cross-source matches and (optionally) promote them"
)]
struct Args {
    /// Maximum number of seed claims to scan in this sweep (also the
    /// `--recent` cap).
    #[arg(long, alias = "cap", default_value_t = 200)]
    limit: i64,

    /// Post-write drain mode: scan only current claims that have never been
    /// scanned (`last_match_scan_at IS NULL`), were created within `--window`,
    /// have an embedding, carry no status label (`status` or `telemetry`) and
    /// pass the matcher's eligibility gate (`[matcher.eligibility]`), oldest
    /// first. After them, claims of any age with a pair whose verifier call
    /// failed, when that pair may be asked about again and the claim was not
    /// scanned for 7 days. Same matcher, verifier, policy and stamping as the
    /// default sweep.
    #[arg(long)]
    recent: bool,

    /// How far back `--recent` looks: `<N>d`, `<N>h` or `<N>m`. Ignored
    /// without `--recent`.
    #[arg(long, default_value = DEFAULT_WINDOW, value_parser = parse_window)]
    window: Duration,

    /// Start no further batch once the run has made this many verifier model
    /// calls (up to 10 pairs each; a call repeated after a rate limit counts
    /// and can take the run over, as can the control question that tells
    /// whether the model works). Pairs are taken seed by seed. The run
    /// then ends normally. The report says whether the calls reached the cap
    /// (`model_call_cap_reached`) and how many pairs were left (`unasked`, also
    /// on stderr); the seeds of those stay due for the next run.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_MODEL_CALLS)]
    max_model_calls: NonZeroUsize,

    /// Wait for rate limits this long in all, on top of the run's own time: as
    /// long as the provider states, or longer each time when it states nothing.
    /// When the next wait does not fit, the run asks nothing more, keeps its
    /// verdicts and exits 4, and the next run goes on with the pairs left. 0:
    /// do not wait.
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_RATE_LIMIT_WAIT_MINS,
        value_parser = clap::value_parser!(u64).range(..=24 * 60)
    )]
    rate_limit_wait_mins: u64,

    /// Run the pipeline without writing CORROBORATES edges. Match-candidate
    /// rows are still written so admins can review.
    #[arg(long)]
    dry_run: bool,

    /// Write CORROBORATES edges for high-band and verifier-approved mid-band
    /// candidates.
    #[arg(long)]
    apply: bool,

    /// Path to a calibration.toml whose `[matcher]` section to use. Defaults
    /// to the served calibration: the file `CALIBRATION_PATH` names, else the
    /// copy compiled into this binary (never a cwd-relative file; the
    /// separate `EPIGRAPH_CALIBRATION_PATH` variable is gone, backlog 26a12f41).
    #[arg(long)]
    calibration: Option<std::path::PathBuf>,

    /// Skip the LLM verifier — every mid-band pair is reported as "no answer"
    /// and skipped (counted in `skipped_no_verdict`, no candidate row written).
    /// Lets you measure band distribution against the calibration without
    /// verifier LLM calls. Forces --dry-run. It does NOT turn off the
    /// stance-probe stage: with `OPENAI_API_KEY` set, the run still makes paid
    /// embedding calls (up to 2 probe texts per seed) unless
    /// `--no-stance-probe` is also passed.
    #[arg(long)]
    count_only: bool,

    /// Skip the stance-seeking probe stage (a04248cf). By default, when
    /// `OPENAI_API_KEY` is set, each seed is rewritten into negated and
    /// direction-inverted probe texts, which are embedded with the model that
    /// produced `claims.embedding` and ANN-searched, so a contradicting claim
    /// outside the seed's own neighbourhood can still be retrieved. Without the
    /// key the stage is skipped. An embedding failure fails the run (nonzero
    /// exit, seeds not stamped); pass this flag to sweep without probes.
    #[arg(long)]
    no_stance_probe: bool,
}

/// The report to print, and the error the run ends with after that.
fn report_of(
    outcome: anyhow::Result<RunReport>,
) -> anyhow::Result<(RunReport, Option<NoUsableVerdict>)> {
    match outcome {
        Ok(report) => Ok((report, None)),
        Err(e) => {
            let none = e.downcast::<NoUsableVerdict>()?;
            Ok(((*none.report).clone(), Some(none)))
        }
    }
}

/// The verifier the command line asks for, and the budget it waits within.
fn verifier_of(args: &Args, pool: &sqlx::PgPool) -> (Box<dyn VerifierClient>, RateLimitBudget) {
    let rate_limit = RateLimitBudget::new(Duration::from_secs(args.rate_limit_wait_mins * 60));
    let verifier: Box<dyn VerifierClient> = if args.count_only {
        Box::new(CountOnlyVerifier)
    } else {
        Box::new(RerankBridgesClient::new(pool.clone()).with_rate_limit(rate_limit.clone()))
    };
    (verifier, rate_limit)
}

/// How the run ends, its report being printed. A failure goes before something
/// to report, and that before a rate limit, which the next run takes care of.
fn exit_of(report: &RunReport, failure: Option<NoUsableVerdict>) -> anyhow::Result<ExitCode> {
    match failure {
        Some(none) => Err(none.into()),
        None if !report.attention().is_empty() => Ok(ExitCode::from(NEEDS_ATTENTION)),
        None if report.rate_limited => Ok(ExitCode::from(RATE_LIMITED)),
        None => Ok(ExitCode::SUCCESS),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let args = Args::parse();

    // --count-only forces dry-run (no edges written) and a stub verifier.
    let dry_run = args.dry_run || args.count_only;
    let apply = args.apply && !args.count_only;
    match (dry_run, apply) {
        (true, false) | (false, true) => {}
        (true, true) => anyhow::bail!("--dry-run and --apply are mutually exclusive"),
        (false, false) => anyhow::bail!("must pass one of --dry-run or --apply"),
    }
    let auto_promote = apply;

    // Corpus-wide by construction: a cross-SOURCE match that only sees one
    // tenant's rows is the one match this sweep exists to find and would
    // silently not find. It also writes match_candidates.
    // See `epigraph_cli::MaintenancePool`.
    //
    // Constructed after the argv validation above, so `--dry-run`/`--apply`
    // misuse is still reported as misuse rather than as a connection error
    // (pinned by `tests/cross_source_sweep_smoke.rs`).
    let maint = epigraph_cli::MaintenancePool::connect("cross_source_sweep")
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let pool = maint.pool().clone();

    let cfg = match &args.calibration {
        Some(p) => {
            eprintln!(
                "cross_source_sweep: [matcher] from --calibration {}",
                p.display()
            );
            MatcherConfig::load_from(p)?
        }
        None => {
            eprintln!(
                "cross_source_sweep: [matcher] from the served calibration ({})",
                epigraph_engine::calibration::CalibrationConfig::cached_source()
            );
            MatcherConfig::load_default()?
        }
    };

    let seeds: Vec<Uuid> = if args.recent {
        // The post-write drain (efc1d318): never-scanned, embedded claims
        // from the window, status claims and claims the matcher's
        // eligibility gate would drop excluded. A claim that ages out of the
        // window unscanned keeps its NULL stamp, so the default sweep below
        // still reaches it.
        select_recent_seeds(&pool, args.window, args.limit, &cfg.eligibility).await?
    } else {
        // Embedded claims never scanned, or scanned more than 7 days ago,
        // newest first; never a structural claim (backlog 642a3c93).
        select_due_seeds(&pool, args.limit).await?
    };

    let seed_count = seeds.len();
    let (verifier, rate_limit) = verifier_of(&args, &pool);
    // Only the OpenAI provider: it is the model `claims.embedding` was
    // written with, and a probe embedded in any other space would retrieve
    // noise. `embedding_service()` returns None without a key, never a mock.
    let probe_embedder = if args.no_stance_probe {
        None
    } else {
        epigraph_cli::embedding_service()
    };
    eprintln!(
        "cross_source_sweep: stance-probe stage {}",
        match (&probe_embedder, args.no_stance_probe) {
            (Some(_), _) => "on",
            (None, true) => "off (--no-stance-probe)",
            (None, false) => "off (OPENAI_API_KEY unset)",
        }
    );
    // Stamp the seed window so the next sweep moves forward, regardless of
    // whether we applied. Skipping this on --dry-run would put the sweep in
    // a loop re-scanning the same seeds.
    // EXCEPT for --count-only: that's an analysis run, not a real sweep, and
    // stamping would skip the picked claims from the next legitimate sweep
    // for 7 days.
    // The blockers and the pair scorer read as a viewer (backlog c6a964f8).
    // The sweep is corpus-wide, so it gets the maintenance session's bypass, held for the
    // whole run. DedupSweep is reused rather than adding a reason
    // (viewer_ratchet.rs holds the set): cross-source matching is the sweep
    // that finds the same finding stated by two sources.
    let mut session = maint
        .viewer(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .map_err(|e| anyhow::anyhow!("maintenance viewer: {e}"))?;
    let outcome = sweep_seeds(
        &pool,
        &mut session,
        &seeds,
        SweepInputs {
            cfg,
            verifier,
            auto_promote,
            probe_embedder,
            stamp: !args.count_only,
            max_model_calls: args.max_model_calls.get(),
        },
    )
    .await;
    // A run without a usable verdict has a report too. It is printed, and the
    // run then fails.
    let (report, failure) = report_of(outcome)?;
    if report.rate_limited {
        eprintln!(
            "cross_source_sweep: rate limited, resume next run: stopped asking after waiting {}s \
             of at most {}s (--rate-limit-wait-mins); verdicts given so far are kept, {} pair(s) \
             not asked about, their seeds stay due",
            rate_limit.waited().as_secs(),
            rate_limit.total().as_secs(),
            report.unasked_pairs.len()
        );
    } else if !report.unasked_pairs.is_empty() {
        eprintln!(
            "cross_source_sweep: stopped at the cap of {} model calls (--max-model-calls); \
             {} pair(s) not asked about, their seeds stay due",
            args.max_model_calls,
            report.unasked_pairs.len()
        );
    }
    let attention = report.attention();
    if !attention.is_empty() {
        eprintln!(
            "cross_source_sweep: needs attention: {} ({} pair(s) whose call failed, {} of them \
             parked)",
            attention.join(", "),
            report.failed_pairs.len(),
            report.parked_pairs.len()
        );
    }

    println!(
        "{}",
        serde_json::json!({
            "run_id":        report.run_id,
            "seeds":         seed_count,
            // Recall stage: what the blockers retrieved and what the
            // eligibility and structural same-source filters dropped, so a
            // low yield reads as "few pairs retrieved" vs "retrieved, then
            // filtered" vs "scored and rejected" below.
            "retrieved_pairs":     report.retrieved_pairs,
            "ineligible_dropped":  report.ineligible_dropped,
            "same_source_dropped": report.same_source_dropped,
            // Stance-probe stage (a04248cf): what the probes retrieved, what
            // only they retrieved, and how much of that survived the filters
            // and the score band. probe_only_kept - probe_only_routed were
            // retrieved and then rejected on score.
            "stance_probe":          report.stance_probe_enabled,
            "probe_seeds":           report.stance_probe.seeds_probed,
            "probe_texts":           report.stance_probe.probe_texts,
            "probe_seeds_skipped":   report.stance_probe.seeds_skipped,
            "probe_retrieved_pairs": report.probe_retrieved_pairs,
            "probe_only_pairs":      report.probe_only_pairs,
            "probe_only_kept":       report.probe_only_kept,
            "probe_only_routed":     report.probe_only_routed,
            // Precision stage.
            "scanned_pairs": report.scanned_pairs,
            "promoted":      report.promoted,
            "mid_band":      report.mid_band,
            "rejected":      report.rejected,
            // Mid-band pairs a decision already covers: not sent to the
            // verifier, and nothing was written.
            "already_decided": report.already_decided,
            // Pairs whose stored verdict was used again: neither text has
            // changed since the same verifier gave it. Each is in the counter
            // of its outcome too.
            "verdicts_reused": report.verdicts_reused,
            // Nonzero = a pair was decided while this run was verifying it,
            // and the gate refused the rewrite. The nightly wrapper journals
            // this JSON, so a spike is visible with no extra plumbing.
            "verdict_writes_suppressed": report.verdict_writes_suppressed,
            // Pairs the verifier had no answer for and the pipeline skipped
            // without touching stored state. NOT an outage alarm: the
            // reranker's pre-LLM query drops pairs that already carry an edge
            // while the pipeline does not, so a re-run over an already-linked
            // corpus lands a large routine baseline here. The alarm is
            // `no_usable_verdict` below.
            "skipped_no_verdict": report.skipped_no_verdict,
            // Of those, the pairs the model left without a verdict in this
            // run; those of them that got no reply because their call failed; how
            // many are settled, the model being known to work; and the pairs an
            // earlier run settled that way, which were not asked about.
            "unanswered":      report.unanswered_pairs.len(),
            "failed_pairs":    report.failed_pairs,
            // Of the failed ones, those now parked for a week, and the pairs
            // earlier runs parked. They are not compared. Then the pairs not
            // asked about because their call failed within the last hour.
            "parked_pairs":    report.parked_pairs,
            "parked_before":   report.parked_before,
            "waiting":         report.waiting_pairs.len(),
            "given_up":        report.given_up_pairs.len(),
            "declined_before": report.declined_before,
            // Verdicts the model gave in this run, stored ones not included.
            "verdicts_given":  report.verdicts_given,
            // Verifier model calls, the cap on them, whether they reached it,
            // and the pairs the run did not get to. Those are in no counter
            // above, and their seeds are left unstamped.
            "model_calls":            report.model_calls,
            "max_model_calls":        args.max_model_calls,
            "model_call_cap_reached": report.model_call_cap_reached,
            "unasked":                report.unasked_pairs.len(),
            // Whether a rate limit outlasted the waiting time and ended the
            // asking, and how long the run waited for rate limits in all.
            "rate_limited":           report.rate_limited,
            "rate_limit_waited_secs": rate_limit.waited().as_secs(),
            "rate_limit_wait_mins":   args.rate_limit_wait_mins,
            // The model was asked and gave no usable verdict on any pair: the
            // run exits nonzero and stamped nothing. `control_answered` says
            // whether the model answered the control question (null: not asked).
            "no_usable_verdict": failure.is_some(),
            "control_answered":  report.control_answered,
            // Why a run that ended normally exits 3; empty for exit 0 and 4.
            "attention":         attention,
            "apply":         auto_promote,
            "count_only":    args.count_only,
            "recent":        args.recent,
            "window_secs":   args.recent.then_some(args.window.as_secs()),
        })
    );
    exit_of(&report, failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cap has a default, is stated in the help, and cannot be zero: such a
    /// run would never finish a seed.
    #[test]
    fn the_cap_on_model_calls_is_a_flag_with_a_default() {
        let cap = |argv: &[&str]| {
            Args::try_parse_from([&["cross_source_sweep"], argv].concat())
                .map(|a| a.max_model_calls.get())
        };
        assert_eq!(cap(&[]).unwrap(), 100);
        assert_eq!(cap(&["--max-model-calls", "7"]).unwrap(), 7);
        assert!(cap(&["--max-model-calls", "0"]).is_err());
        let help = <Args as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();
        assert!(help.contains("--max-model-calls <N>"), "{help}");
        assert!(help.contains("[default: 100]"), "{help}");
    }

    /// The exit status, which has no equality, of a run with this report.
    fn code(rate_limited: bool, model_stopped: bool) -> String {
        let report = RunReport {
            rate_limited,
            control_answered: model_stopped.then_some(false),
            ..RunReport::default()
        };
        format!("{:?}", exit_of(&report, None).unwrap())
    }

    /// A run that ended normally exits 3 when it has something to report, and 0
    /// when not. A failed one is an error, which exits 1.
    #[test]
    fn a_run_that_needs_attention_exits_three() {
        assert_eq!(code(false, false), format!("{:?}", ExitCode::from(0)));
        assert_eq!(code(false, true), format!("{:?}", ExitCode::from(3)));
    }

    /// A run that a rate limit ended exits 4, unless there is something to
    /// report, which the next run would not take care of.
    #[test]
    fn a_rate_limited_run_exits_four_unless_it_needs_attention() {
        assert_eq!(code(true, false), format!("{:?}", ExitCode::from(4)));
        assert_eq!(code(true, true), format!("{:?}", ExitCode::from(3)));
    }

    #[test]
    fn the_wait_for_rate_limits_is_a_flag_with_a_default() {
        let wait = |argv: &[&str]| {
            Args::try_parse_from([&["cross_source_sweep"], argv].concat())
                .map(|a| a.rate_limit_wait_mins)
        };
        assert_eq!(wait(&[]).unwrap(), 20);
        assert_eq!(wait(&["--rate-limit-wait-mins", "0"]).unwrap(), 0);
        assert!(wait(&["--rate-limit-wait-mins", "1441"]).is_err());
    }

    /// The option is minutes, and the budget it sets is the verifier's own.
    #[sqlx::test(migrations = false)]
    async fn the_verifier_waits_as_long_as_the_command_line_says(pool: sqlx::PgPool) {
        // The wait below then takes no time.
        tokio::time::pause();
        let of = |argv: &[&str]| {
            let args = Args::try_parse_from([&["cross_source_sweep"], argv].concat()).unwrap();
            verifier_of(&args, &pool)
        };
        assert_eq!(of(&[]).1.total(), Duration::from_secs(1_200));
        let (verifier, budget) = of(&["--rate-limit-wait-mins", "2"]);
        assert!(budget.wait(120).await && !verifier.rate_limited());
        assert!(!budget.wait(1).await && verifier.rate_limited());
    }

    /// Only a run without a usable verdict has a report beside its error.
    #[test]
    fn another_error_is_passed_on() {
        let err = report_of(Err(anyhow::anyhow!("no database"))).unwrap_err();
        assert_eq!(err.to_string(), "no database");
    }

    /// Link 1 of 2 for "`--count-only` writes no `match_candidates` row":
    /// the stub answers **nothing** for every pair it is handed.
    ///
    /// Link 2 is `epigraph-engine`'s
    /// `pipeline_end_to_end::verifier_no_answer_writes_nothing_and_is_counted_separately`,
    /// which asserts on persisted state that a `None` slot produces zero
    /// `match_candidates` rows and zero edges, and lands in `skipped_no_verdict`
    /// rather than `rejected`. Composed, the two pin the whole path without a
    /// live-DB run of the binary.
    ///
    /// The regression this guards: returning
    /// `Verdict { relationship: "derives_from", strength: 0.0 }` here mapped
    /// (as `derives_from` then did — since issue #388 it maps to
    /// `MatchVerdict::Overlapping`) to
    /// `MatchVerdict::Distinct` → `Reject` → `patch_verdict("distinct")`, so an
    /// analysis run that asked no model anything wrote 12,006 `rejected` rows.
    #[tokio::test]
    async fn count_only_verifier_answers_nothing_for_every_pair() {
        let pairs: Vec<(Uuid, Uuid)> = (0..3).map(|_| (Uuid::new_v4(), Uuid::new_v4())).collect();
        let out = CountOnlyVerifier.verify(&pairs).await.expect("verify");

        assert_eq!(
            out.len(),
            pairs.len(),
            "one slot per input pair — the pipeline bails if alignment breaks"
        );
        assert!(
            out.iter().all(|slot| slot.is_none()),
            "a run that asks no model anything has no verdict to report; \
             any Some(..) here is a fabricated finding, got {out:?}"
        );
    }
}
