//! The maintenance jobs' systemd units (`deploy/systemd/`, backlog 21be383b):
//! templates the operator copies and installs by hand, shipped as
//! `<unit>.example` like the explorer's service. Request processes refuse to
//! apply cascades or run jobs and name the timers that do
//! (`epigraph-cascade-replay.timer`, `epigraph-jobs-drain.timer`); a template
//! of each name must exist here.
//!
//! * `every_timer_the_code_names_ships`: every `<name>.timer` named anywhere
//!   under `crates/*/src` ships here, as `<name>.timer` (the Atlas nightly's)
//!   or `<name>.timer.example`, and so does its `Unit=` service. A refusal
//!   that names a unit nobody can find is the defect this closes.
//! * `the_maintenance_units_ship_as_examples`: the jobs' units ship only
//!   under the `.example` name, so none is mistaken for an installed unit.
//! * `the_units_keep_the_binaries_contracts`: each service runs its binary
//!   with the flags and exit-code handling the binary documents (the values
//!   are written here, not read from `docs/deploy.md`); each timer fires (a
//!   monotonic timer needs a first trigger too).
//! * `the_units_carry_only_placeholders`: the repository is public.
//! * `deploy_md_points_at_the_units`: the runbook names the directory and
//!   every timer's template, and no longer says no unit files ship.
//! * `the_operator_accepts_the_arguments_the_units_pass`: the built
//!   `epigraph-operator` parses them (`cross_source_sweep` needs the `genai`
//!   feature, so `cross_source_sweep_smoke.rs` does the same for its unit).
//! * The `backup_check_*` tests run the shipped backup status writer and
//!   checker: the checker refuses a missing, stale, unhealthy, future-dated,
//!   malformed or wrongly owned file, and the recompute's own disk gate
//!   refuses with it.
//! * The `sweep_lock_*` tests run the shipped lock script: a second sweep is
//!   skipped with exit 0 while the first runs, a missing lock file refuses,
//!   and the sweep's own exit status comes through.
//! * The `orphans_report_*` tests run the shipped screen script on a stub
//!   operator: identical bytes on an unchanged corpus, and a failed run
//!   leaves an earlier report alone.
//! * `systemd_analyze_verifies_the_units` (when `systemd-analyze` is on the
//!   host): every file, with `ExecStart=` pointed at `/bin/true`, passes
//!   `systemd-analyze verify` with no complaint about any of them.

use epigraph_cli::recompute_betp::DiskGate;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

type Unit = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// (unit stem, binary) for each maintenance job this file covers.
const JOBS: &[(&str, &str)] = &[
    ("epigraph-cascade-replay", "replay_deferred_cascades"),
    ("epigraph-jobs-drain", "drain_jobs"),
    ("epigraph-embed-backfill", "embed_backfill"),
    ("epigraph-prune-recall-events", "prune_recall_events"),
    (
        "epigraph-atom-faithfulness-audit",
        "atom_faithfulness_audit",
    ),
    // Migration 386: the belief recompute queue's drain.
    ("epigraph-recompute-belief", "recompute_claim_belief"),
    ("epigraph-verify-confirmations", "epigraph-operator"),
    ("epigraph-cross-source-recent", "cross_source_sweep"),
    // These two run a script that ships beside the units.
    (
        "epigraph-hallucination-orphans",
        "epigraph-hallucination-orphans",
    ),
    ("epigraph-backup-status", "epigraph-backup-status"),
];

/// The alert the units below start when a run fails.
const ALERT: &str = "epigraph-maintenance-alert@.service";

/// The script every scheduled sweep runs through, and the lock file it takes.
const SWEEP_LOCK: &str = "epigraph-sweep-lock";
const SWEEP_LOCK_FILE: &str = "/var/lib/epigraph-sweep/lock";

/// The script a nightly sweep runs through, behind the lock.
const RATE_LIMIT_NIGHTS: &str = "epigraph-rate-limit-nights";

/// The jobs whose failure must reach a person.
const ALERTED: &[&str] = &[
    "epigraph-recompute-belief",
    "epigraph-verify-confirmations",
    "epigraph-cross-source-recent",
    "epigraph-hallucination-orphans",
    "epigraph-backup-status",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn units_dir() -> PathBuf {
    repo_root().join("deploy/systemd")
}

/// `section -> key -> values` of a unit file (comments and blanks skipped).
fn parse(name: &str, text: &str) -> Unit {
    let mut out = Unit::new();
    let mut section = String::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_string();
            out.entry(section.clone()).or_default();
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("{name}: not a key=value line: {line:?}"));
        assert!(!section.is_empty(), "{name}: a key outside any section");
        out.entry(section.clone())
            .or_default()
            .entry(k.trim().to_string())
            .or_default()
            .push(v.trim().to_string());
    }
    out
}

/// Where the unit `name` ships: `deploy/systemd/<name>` or, for a template,
/// `deploy/systemd/<name>.example`.
fn shipped(name: &str) -> Option<PathBuf> {
    [name.to_string(), format!("{name}.example")]
        .into_iter()
        .map(|n| units_dir().join(n))
        .find(|p| p.is_file())
}

fn read(name: &str) -> String {
    let path =
        shipped(name).unwrap_or_else(|| panic!("deploy/systemd/{name}(.example) does not ship"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unit(name: &str) -> Unit {
    parse(name, &read(name))
}

fn get<'a>(unit: &'a Unit, section: &str, key: &str) -> Option<&'a str> {
    let v = unit.get(section)?.get(key)?;
    assert_eq!(v.len(), 1, "[{section}] {key}= is set {} times", v.len());
    Some(v[0].as_str())
}

fn one<'a>(unit: &'a Unit, name: &str, section: &str, key: &str) -> &'a str {
    get(unit, section, key).unwrap_or_else(|| panic!("{name}: [{section}] {key}= is missing"))
}

/// Every `<stem>.timer` token in a text: the run of `[a-z0-9-]` before `.timer`.
fn timer_names(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(i) = text[from..].find(".timer") {
        let end = from + i;
        let after = end + ".timer".len();
        from = after;
        if bytes
            .get(after)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            continue; // `.timers`, `.timer_x`: not a unit name
        }
        let mut start = end;
        while start > 0 && {
            let b = bytes[start - 1];
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
        } {
            start -= 1;
        }
        let stem = &text[start..end];
        if stem.contains('-') {
            out.insert(format!("{stem}.timer"));
        }
    }
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_timer_the_code_names_ships() {
    let mut files = Vec::new();
    for krate in std::fs::read_dir(repo_root().join("crates"))
        .unwrap()
        .flatten()
    {
        rust_sources(&krate.path().join("src"), &mut files);
    }
    let mut named = BTreeSet::new();
    for f in &files {
        timer_names(&std::fs::read_to_string(f).unwrap(), &mut named);
    }
    // Not vacuous: the two the request-path refusals name are found.
    for must in ["epigraph-cascade-replay.timer", "epigraph-jobs-drain.timer"] {
        assert!(
            named.contains(must),
            "the scan no longer finds {must}: {named:?}"
        );
    }
    let missing: Vec<&String> = named.iter().filter(|t| shipped(t).is_none()).collect();
    assert!(
        missing.is_empty(),
        "timers named under crates/*/src with no file in deploy/systemd/: {missing:?}"
    );
    for t in &named {
        let timer = unit(t);
        let service = one(&timer, t, "Timer", "Unit");
        assert!(
            shipped(service).is_some(),
            "{t}: Unit={service} does not ship"
        );
    }
}

#[test]
fn the_maintenance_units_ship_as_examples() {
    for (stem, _) in JOBS {
        for kind in ["service", "timer"] {
            let name = format!("{stem}.{kind}");
            assert!(
                units_dir().join(format!("{name}.example")).is_file(),
                "deploy/systemd/{name}.example does not ship"
            );
            assert!(
                !units_dir().join(&name).exists(),
                "deploy/systemd/{name} ships under its installed name; a template is {name}.example"
            );
        }
    }
}

/// The program and arguments of a service's single `ExecStart=`.
fn exec(service: &Unit, name: &str) -> (String, Vec<String>) {
    let line = one(service, name, "Service", "ExecStart");
    let mut words = line.split_whitespace().map(str::to_string);
    let program = words.next().unwrap();
    (program, words.collect())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter()
        .any(|a| a == flag || a.starts_with(&format!("{flag}=")))
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == flag)?;
    args.get(i + 1).map(String::as_str)
}

/// systemd time span in seconds: `90s`, `5min`, `1h`, `55min`, `1h 5min`.
fn span_secs(s: &str) -> u64 {
    let mut total = 0;
    for part in s.split_whitespace() {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        let n: u64 = digits.parse().unwrap_or_else(|_| panic!("span {s:?}"));
        total += n * match &part[digits.len()..] {
            "" | "s" | "sec" => 1,
            "m" | "min" => 60,
            "h" | "hr" => 3600,
            "d" => 86400,
            other => panic!("span unit {other:?} in {s:?}"),
        };
    }
    total
}

fn ok_codes(service: &Unit) -> Vec<String> {
    get(service, "Service", "SuccessExitStatus")
        .map(|v| v.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

#[test]
fn the_units_keep_the_binaries_contracts() {
    for (stem, binary) in JOBS {
        let sname = format!("{stem}.service");
        let tname = format!("{stem}.timer");
        let service = unit(&sname);
        let timer = unit(&tname);

        assert_eq!(
            one(&service, &sname, "Service", "Type"),
            "oneshot",
            "{sname}"
        );
        let (mut program, mut args) = exec(&service, &sname);
        if *binary == "cross_source_sweep" {
            // Under the shared lock, at its default path: --lock-file here
            // would lock out no other sweep.
            assert_eq!(program, format!("/usr/local/bin/{SWEEP_LOCK}"), "{sname}");
            program = args.remove(0);
        }
        assert!(
            program.ends_with(&format!("/{binary}")),
            "{sname}: ExecStart runs {program}, not {binary}"
        );
        let env = one(&service, &sname, "Service", "EnvironmentFile");
        assert!(
            env.starts_with("/etc/epigraph/"),
            "{sname}: EnvironmentFile={env}"
        );
        assert!(
            get(&service, "Service", "User").is_some(),
            "{sname}: no User="
        );
        assert!(
            get(&service, "Service", "TimeoutStartSec").is_some(),
            "{sname}: no TimeoutStartSec= (a hung run would hold its slot forever)"
        );

        assert_eq!(one(&timer, &tname, "Timer", "Unit"), sname, "{tname}");
        assert_eq!(one(&timer, &tname, "Install", "WantedBy"), "timers.target");
        let calendar = get(&timer, "Timer", "OnCalendar");
        let monotonic = get(&timer, "Timer", "OnUnitActiveSec")
            .or_else(|| get(&timer, "Timer", "OnUnitInactiveSec"));
        match (calendar, monotonic) {
            (Some(_), None) => assert_eq!(
                one(&timer, &tname, "Timer", "Persistent"),
                "true",
                "{tname}: a missed calendar run should catch up"
            ),
            // OnUnit*Sec= counts from the service's last run: without a first
            // trigger the timer never fires at all.
            (None, Some(_)) => assert!(
                get(&timer, "Timer", "OnBootSec").is_some()
                    || get(&timer, "Timer", "OnActiveSec").is_some(),
                "{tname}: a monotonic timer with no OnBootSec=/OnActiveSec= never fires"
            ),
            other => panic!("{tname}: want one OnCalendar= or one OnUnit*Sec=, got {other:?}"),
        }

        match *binary {
            "replay_deferred_cascades" => {
                assert_eq!(flag_value(&args, "--max-failures"), Some("20"), "{sname}");
                for f in ["--report-only", "--retire", "--sweep-withdrawn-edge-bbas"] {
                    assert!(!has_flag(&args, f), "{sname}: {f} is not for the timer");
                }
                // Exit 2 (a stuck cascade) must surface as a failed unit.
                assert!(!ok_codes(&service).contains(&"2".into()), "{sname}");
                let every = span_secs(monotonic.expect("the replay runs on an interval"));
                assert_eq!(every, 90, "{tname}: the binary documents every 90 s");
            }
            "drain_jobs" => {
                // 3 is out of time with work pending: success. 4 (pending
                // jobs no handler claims) and 5 (a stranded privatization
                // plan) are failures, as is 1.
                let codes = ok_codes(&service);
                assert!(codes.contains(&"3".into()), "{sname}: {codes:?}");
                for bad in ["1", "4", "5"] {
                    assert!(!codes.contains(&bad.into()), "{sname}: {bad} in {codes:?}");
                }
                assert!(!has_flag(&args, "--cancel-pending"), "{sname}");
                // The drain stops itself at --max-runtime (default 50 min):
                // the unit's timeout must leave it room to.
                let runtime = flag_value(&args, "--max-runtime").map_or(50 * 60, span_secs);
                let timeout = span_secs(one(&service, &sname, "Service", "TimeoutStartSec"));
                assert!(
                    timeout > runtime,
                    "{sname}: TimeoutStartSec {timeout}s <= --max-runtime {runtime}s"
                );
            }
            "embed_backfill" => {
                assert!(
                    !has_flag(&args, "--allow-mock"),
                    "{sname}: mock vectors in a real database"
                );
                assert!(!has_flag(&args, "--dry-run"), "{sname}");
            }
            "prune_recall_events" => {
                assert!(!has_flag(&args, "--dry-run"), "{sname}");
            }
            "atom_faithfulness_audit" => {
                // Shipped as a dry run: the operator calibrates on reports
                // before adding --apply to the installed copy.
                assert!(!has_flag(&args, "--apply"), "{sname}");
                // A daily timer samples the last day; a shorter window would
                // leave hours of ingest unsampled.
                let window = flag_value(&args, "--window").unwrap_or("1d");
                assert_eq!(window, "1d", "{sname}");
                assert_eq!(
                    one(&timer, &tname, "Timer", "OnCalendar"),
                    "*-*-* 05:20:00",
                    "{tname}: the service's --window 1d assumes a daily run"
                );
            }
            "recompute_claim_belief" => {
                // The queue drain, writing: never a dry run, never a fixed
                // list, never past the mode check.
                assert!(has_flag(&args, "--from-queue"), "{sname}");
                for f in ["--dry-run", "--input", "--stdin", "--allow-mode-skew"] {
                    assert!(!has_flag(&args, f), "{sname}: {f} is not for the timer");
                }
                // A writing run names its disk gate (clap refuses one without).
                assert!(has_flag(&args, "--disk-path"), "{sname}");
                // The check is the shipped reader of the root-written status
                // file, never the opt-out.
                assert_eq!(
                    flag_value(&args, "--disk-check-cmd"),
                    Some("/usr/local/bin/epigraph-backup-check"),
                    "{sname}"
                );
                assert!(!has_flag(&args, "--no-backup-check"), "{sname}");
                assert!(shipped("epigraph-backup-check").is_some());
                // Each run needs a NEW wave file: a fixed --snapshot path
                // holds a run's records and refuses the next run.
                assert!(!has_flag(&args, "--snapshot"), "{sname}");
                assert!(has_flag(&args, "--snapshot-dir"), "{sname}");
                // 2 (a claim failed), 3 (the mode check refused or a wave
                // record failed) and 4 (the disk gate) are failures.
                let codes = ok_codes(&service);
                for bad in ["2", "3", "4"] {
                    assert!(!codes.contains(&bad.into()), "{sname}: {bad} in {codes:?}");
                }
                assert_eq!(
                    one(&timer, &tname, "Timer", "OnCalendar"),
                    "*:0/5",
                    "{tname}: the queue drains every five minutes"
                );
            }
            "epigraph-operator" => {
                // The whole history on every run: --since would hide an old
                // finding and a challenge repeated across the cut.
                assert_eq!(args, ["verify-confirmations"], "{sname}");
                // 2 (a finding) and 1 (could not check) must raise the alert.
                assert!(ok_codes(&service).is_empty(), "{sname}");
                assert_eq!(
                    one(&timer, &tname, "Timer", "OnCalendar"),
                    "*-*-* *:07:00",
                    "{tname}: hourly"
                );
            }
            "cross_source_sweep" => {
                assert!(has_flag(&args, "--recent"), "{sname}");
                assert!(has_flag(&args, "--apply"), "{sname}");
                assert_eq!(flag_value(&args, "--limit"), Some("25"), "{sname}");
                assert_eq!(
                    flag_value(&args, "--max-model-calls"),
                    Some("50"),
                    "{sname}"
                );
                // Short: a waiting run holds the lock of every other sweep.
                assert_eq!(
                    flag_value(&args, "--rate-limit-wait-mins"),
                    Some("5"),
                    "{sname}"
                );
                // The same thresholds as every other sweep, from the
                // environment file. `${}` passes one argument even when the
                // variable is unset, which the binary refuses.
                assert_eq!(
                    flag_value(&args, "--calibration"),
                    Some("${CALIBRATION_PATH}"),
                    "{sname}"
                );
                let lock = read(SWEEP_LOCK);
                assert!(
                    lock.lines().any(|l| l == format!("lock={SWEEP_LOCK_FILE}")),
                    "{SWEEP_LOCK} does not default to {SWEEP_LOCK_FILE}"
                );
                // A dry run stamps its seeds, which hides them from every
                // applying sweep for seven days.
                for f in ["--dry-run", "--count-only"] {
                    assert!(!has_flag(&args, f), "{sname}: {f} is not for the timer");
                }
                assert!(ok_codes(&service).is_empty(), "{sname}");
                let every = span_secs(one(&timer, &tname, "Timer", "OnUnitInactiveSec"));
                assert_eq!(every, 300, "{tname}");
            }
            "epigraph-hallucination-orphans" => {
                assert!(shipped(binary).is_some(), "{binary} does not ship");
                assert!(ok_codes(&service).is_empty(), "{sname}");
                assert_eq!(
                    one(&timer, &tname, "Timer", "OnCalendar"),
                    "Mon *-*-* 05:40:00",
                    "{tname}: weekly"
                );
                // The default folder is the unit's own, closed to others.
                let state = one(&service, &sname, "Service", "StateDirectory");
                assert_eq!(
                    one(&service, &sname, "Service", "StateDirectoryMode"),
                    "0700"
                );
                let dir = format!("EPIGRAPH_SCREEN_OUTPUT_DIR=/var/lib/{state}");
                assert!(
                    service["Service"]["Environment"].contains(&dir),
                    "{sname}: no {dir}"
                );
            }
            "epigraph-backup-status" => {
                assert!(shipped(binary).is_some(), "{binary} does not ship");
                assert_eq!(one(&service, &sname, "Service", "User"), "root");
                assert!(ok_codes(&service).is_empty(), "{sname}");
                // systemd removes a RuntimeDirectory= when the oneshot ends.
                assert!(get(&service, "Service", "RuntimeDirectory").is_none());
                let state = one(&service, &sname, "Service", "StateDirectory");
                assert_eq!(
                    one(&service, &sname, "Service", "StateDirectoryMode"),
                    "0755",
                    "{sname}: the readers are other users"
                );
                let path = format!("/var/lib/{state}/status");
                for script in [*binary, "epigraph-backup-check"] {
                    assert!(read(script).contains(&path), "{script} does not use {path}");
                }
                // The writer's own limit (300 s) must end first, so a check
                // that hangs is recorded as unhealthy.
                let timeout = span_secs(one(&service, &sname, "Service", "TimeoutStartSec"));
                assert!(timeout > 300 + 10, "{sname}: {timeout}s");
                // `backup_check_accepts_only_a_recent_healthy_root_status`
                // pins the checker's limit against this interval and timeout.
                assert_eq!(
                    one(&timer, &tname, "Timer", "OnCalendar"),
                    "*:0/15",
                    "{tname}"
                );
            }
            other => panic!("no checks for {other}"),
        }
    }
}

#[test]
fn a_failed_run_starts_the_alert_unit() {
    for stem in ALERTED {
        let name = format!("{stem}.service");
        assert_eq!(
            one(&unit(&name), &name, "Unit", "OnFailure"),
            "epigraph-maintenance-alert@%n.service",
            "{name}"
        );
    }
    let alert = unit(ALERT);
    assert_eq!(one(&alert, ALERT, "Service", "Type"), "oneshot");
    let (_, args) = exec(&alert, ALERT);
    assert_eq!(args, ["%i"], "the alert names the unit that failed");
}

/// Run a service's own arguments through the built binary with no
/// configuration at all: it must get past argument parsing (clap's exit 2)
/// and stop at the missing configuration.
#[test]
fn the_operator_accepts_the_arguments_the_units_pass() {
    let operator = env!("CARGO_BIN_EXE_epigraph-operator");
    let name = "epigraph-verify-confirmations.service";
    let (_, args) = exec(&unit(name), name);
    let out = Command::new(operator)
        .args(&args)
        .env_clear()
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("EPIGRAPH_WEBAUTHN_RP_ID"), "{err}");

    let dir = scratch("operator-args");
    let out = run_orphans(&dir, Path::new(operator), VIEWER);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("EPIGRAPH_OPERATOR_MAINTENANCE_DSN"), "{err}");
    assert!(
        reports(&dir).is_empty(),
        "a failed screen wrote {:?}",
        reports(&dir)
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A new folder for one test, closed to group and others.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("maintenance-units-{name}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    chmod(&dir, 0o700);
    dir
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn script(name: &str) -> PathBuf {
    shipped(name).unwrap_or_else(|| panic!("deploy/systemd/{name}.example does not ship"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const VIEWER: &str = "00000000-0000-4000-8000-000000000001";

fn run_orphans(dir: &Path, operator: &Path, viewer: &str) -> Output {
    Command::new("sh")
        .arg(script("epigraph-hallucination-orphans"))
        .env_remove("EPIGRAPH_OPERATOR_MAINTENANCE_DSN")
        .env("EPIGRAPH_SCREEN_VIEWER", viewer)
        .env("EPIGRAPH_SCREEN_OUTPUT_DIR", dir)
        .env("EPIGRAPH_OPERATOR_BIN", operator)
        .output()
        .unwrap()
}

/// Every file in `dir` but the stub operator, hidden ones included.
fn reports(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n != "operator")
        .collect();
    names.sort();
    names
}

/// A stand-in operator that prints its own arguments and then runs `then`.
fn stub_operator(dir: &Path, then: &str) -> PathBuf {
    let path = dir.join("operator");
    std::fs::write(&path, format!("#!/bin/sh\necho \"$*\"\n{then}\n")).unwrap();
    chmod(&path, 0o755);
    path
}

/// Run the shipped lock script on `lock` with a shell command as the sweep.
fn sweep_lock(lock: &Path, sweep: &str) -> Command {
    let mut run = Command::new("sh");
    run.arg(script(SWEEP_LOCK))
        .arg("--lock-file")
        .arg(lock)
        .args(["sh", "-c", sweep]);
    run
}

#[test]
fn sweep_lock_skips_a_run_while_another_sweep_holds_it() {
    use std::io::{BufRead, BufReader};
    let dir = scratch("sweep-lock");
    let lock = dir.join("lock");
    std::fs::write(&lock, "").unwrap();
    let ran = dir.join("ran");
    let second = format!("touch '{}'", ran.display());

    // Holds the lock until its stdin closes.
    let mut first = sweep_lock(&lock, "echo started; read -r _")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(first.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "started\n");

    let out = sweep_lock(&lock, &second).output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout).to_string();
    let second_ran = ran.exists();
    drop(first.stdin.take());
    first.wait().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(said.contains("this run was skipped"), "{out:?}");
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(!second_ran, "two sweeps ran at once");

    // The first run's end frees the lock.
    let out = sweep_lock(&lock, &second).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(ran.exists(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn sweep_lock_reports_failures() {
    let dir = scratch("sweep-lock-fail");
    let lock = dir.join("lock");
    let ran = dir.join("ran");
    // No lock file: refused, and none is made.
    let out = sweep_lock(&lock, &format!("touch '{}'", ran.display()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));
    assert!(!ran.exists() && !lock.exists());
    // A failed sweep fails the unit, 75 (the script's own conflict code)
    // included.
    std::fs::write(&lock, "").unwrap();
    for code in [1, 75] {
        let out = sweep_lock(&lock, &format!("exit {code}")).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Run the shipped count script on `state` with a sweep that exits `code`.
fn nights(state: &Path, code: i32) -> Output {
    Command::new("sh")
        .arg(script(RATE_LIMIT_NIGHTS))
        .arg("--state-file")
        .arg(state)
        .args(["sh", "-c", &format!("exit {code}")])
        .output()
        .unwrap()
}

/// Move the last counted run a day into the past, as if a night had gone by.
fn a_day_passes(state: &Path) {
    let line = std::fs::read_to_string(state).unwrap();
    let (count, last) = line.trim().split_once(' ').unwrap();
    let last: u64 = last.parse().unwrap();
    std::fs::write(state, format!("{count} {}\n", last - 86_400)).unwrap();
}

#[test]
fn a_rate_limited_night_alerts_from_the_third_in_a_row() {
    let dir = scratch("nights");
    let state = dir.join("nights");
    for want in [0, 0, 4, 4] {
        let out = nights(&state, 4);
        assert_eq!(out.status.code(), Some(want), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(said.contains("rate limited"), "{said}");
        a_day_passes(&state);
    }
    // Any other end starts the count again and is passed on as it is.
    for code in [0, 1, 3, 75] {
        let out = nights(&state, code);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        assert!(!state.exists(), "exit {code} kept the count");
        for want in [0, 0] {
            assert_eq!(nights(&state, 4).status.code(), Some(want));
            a_day_passes(&state);
        }
    }
    assert_eq!(nights(&state, 4).status.code(), Some(4));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn repeats_within_one_night_count_once() {
    let dir = scratch("nights-repeat");
    let state = dir.join("nights");
    for _ in 0..5 {
        assert_eq!(nights(&state, 4).status.code(), Some(0));
    }
    assert!(std::fs::read_to_string(&state).unwrap().starts_with("1 "));
    std::fs::remove_dir_all(&dir).ok();
}

/// A count that cannot be read or kept must not hide the limit.
#[test]
fn a_lost_count_passes_exit_4_on() {
    let dir = scratch("nights-lost");
    // No such folder, so nothing can be kept.
    let out = nights(&dir.join("absent/nights"), 4);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    // A folder where the file should be cannot be read (root reads any file,
    // so a mode would not show it).
    let folder = dir.join("folder");
    std::fs::create_dir(&folder).unwrap();
    assert_eq!(nights(&folder, 4).status.code(), Some(4));

    let state = dir.join("nights");
    for bad in [
        "",
        "2",
        "two 5",
        "2 5 7",
        "-1 5",
        "08 5",
        "2 99999999999999999999",
        "2 5\n3 6",
    ] {
        std::fs::write(&state, bad).unwrap();
        let out = nights(&state, 4);
        assert_eq!(out.status.code(), Some(4), "{bad:?}: {out:?}");
        assert!(
            std::fs::read_to_string(&state).unwrap().starts_with("1 "),
            "{bad:?} was not replaced"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_night_count_refuses_to_run_without_its_file() {
    let dir = scratch("nights-args");
    let ran = dir.join("ran");
    let touch = format!("touch '{}'", ran.display());
    for args in [
        vec!["sh", "-c", touch.as_str()],
        vec!["--state-file", "", "sh", "-c", touch.as_str()],
        vec!["--state-file"],
        vec!["--state-file", "x"],
    ] {
        let out = Command::new("sh")
            .arg(script(RATE_LIMIT_NIGHTS))
            .args(&args)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
    }
    assert!(!ran.exists());
    std::fs::remove_dir_all(&dir).ok();
}

/// A run the lock script skips is not a night without a limit: in the
/// documented order the count is not touched.
#[test]
fn a_skipped_run_keeps_the_count() {
    use std::io::{BufRead, BufReader};
    let dir = scratch("nights-lock");
    let (lock, state) = (dir.join("lock"), dir.join("nights"));
    std::fs::write(&lock, "").unwrap();
    std::fs::write(&state, "2 1000\n").unwrap();
    let behind_the_lock = |code: i32| {
        Command::new("sh")
            .arg(script(SWEEP_LOCK))
            .arg("--lock-file")
            .arg(&lock)
            .arg("sh")
            .arg(script(RATE_LIMIT_NIGHTS))
            .arg("--state-file")
            .arg(&state)
            .args(["sh", "-c", &format!("exit {code}")])
            .output()
            .unwrap()
    };
    let mut holder = sweep_lock(&lock, "echo started; read -r _")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(holder.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let skipped = behind_the_lock(0);
    drop(holder.stdin.take());
    holder.wait().unwrap();
    assert_eq!(skipped.status.code(), Some(0), "{skipped:?}");
    assert_eq!(std::fs::read_to_string(&state).unwrap(), "2 1000\n");
    assert_eq!(behind_the_lock(4).status.code(), Some(4));

    let doc = std::fs::read_to_string(repo_root().join("docs/deploy.md")).unwrap();
    assert!(
        doc.contains(
            "/usr/local/bin/epigraph-sweep-lock /usr/local/bin/epigraph-rate-limit-nights --state-file"
        ),
        "docs/deploy.md does not put the lock first"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The real screen labels its report with today's date unless told otherwise,
/// so two weekly runs match only if the script passes one fixed label. The
/// stub prints the arguments, which shows the label.
#[test]
fn orphans_report_is_labelled_the_same_every_week() {
    let dir = scratch("orphans-label");
    let out = run_orphans(&dir, &stub_operator(&dir, ""), VIEWER);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let names = reports(&dir);
    assert_eq!(names.len(), 1, "{names:?}");
    let date = names[0]
        .strip_prefix("orphans-")
        .and_then(|n| n.strip_suffix(".json"))
        .unwrap_or_else(|| panic!("{names:?}"));
    chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").expect("the run's date is in the name");
    let report = dir.join(&names[0]);
    assert_eq!(
        std::fs::read_to_string(&report).unwrap(),
        format!("hallucination-screen orphans --viewer {VIEWER} --run-date 1970-01-01\n")
    );
    let mode = std::fs::metadata(&report).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600, "the report is private: {mode:o}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn orphans_report_survives_a_failed_run() {
    let dir = scratch("orphans-failed");
    assert!(run_orphans(&dir, &stub_operator(&dir, ""), VIEWER)
        .status
        .success());
    let names = reports(&dir);
    let before = std::fs::read(dir.join(&names[0])).unwrap();
    // Partial output, then a failure.
    let out = run_orphans(&dir, &stub_operator(&dir, "exit 1"), "another-viewer");
    assert!(!out.status.success(), "a failed screen must fail the unit");
    assert_eq!(reports(&dir), names, "a partial file was left");
    assert_eq!(std::fs::read(dir.join(&names[0])).unwrap(), before);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn orphans_report_needs_a_private_folder_and_a_viewer() {
    let dir = scratch("orphans-folder");
    let operator = stub_operator(&dir, "");
    let out = run_orphans(&dir, &operator, "");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("EPIGRAPH_SCREEN_VIEWER"));
    for mode in [0o750, 0o705] {
        chmod(&dir, mode);
        let out = run_orphans(&dir, &operator, VIEWER);
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(!out.status.success(), "mode {mode:o} was accepted");
        assert!(err.contains("open to group or others"), "{err}");
    }
    chmod(&dir, 0o700);
    let out = run_orphans(&dir.join("absent"), &operator, VIEWER);
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not exist"));
    assert!(reports(&dir).is_empty(), "{:?}", reports(&dir));
    std::fs::remove_dir_all(&dir).ok();
}

/// Run the shipped writer with `cmd` as the health check.
fn write_status(file: &Path, cmd: Option<&str>) -> Output {
    let mut run = Command::new("sh");
    run.arg(script("epigraph-backup-status"))
        .env("EPIGRAPH_BACKUP_STATUS_FILE", file)
        .env("EPIGRAPH_BACKUP_HEALTH_TIMEOUT", "1")
        .env_remove("EPIGRAPH_BACKUP_HEALTH_CMD");
    if let Some(cmd) = cmd {
        run.env("EPIGRAPH_BACKUP_HEALTH_CMD", cmd);
    }
    run.output().unwrap()
}

/// The shipped checker as the recompute's gate runs it, through `sh -c`,
/// believing files owned by `owner`.
fn gate(file: &Path, owner: u32) -> DiskGate {
    DiskGate {
        path: std::env::temp_dir(),
        min_free_bytes: 0,
        projected_bytes_per_claim: 0,
        check_cmd: Some(format!(
            "sh '{}' --status-file '{}' --owner-uid {owner}",
            script("epigraph-backup-check").display(),
            file.display()
        )),
    }
}

/// The checker's refusal, or `None` when it passes. The recompute's gate must
/// agree with it.
fn refusal(file: &Path, owner: u32) -> Option<String> {
    let gate = gate(file, owner);
    let out = Command::new("sh")
        .arg("-c")
        .arg(gate.check_cmd.as_ref().unwrap())
        .output()
        .unwrap();
    assert_eq!(
        gate.check(1).is_ok(),
        out.status.success(),
        "the recompute's disk gate and the checker disagree"
    );
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        assert!(err.is_empty(), "{err}");
        return None;
    }
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("REFUSED: "), "not a refusal: {err}");
    Some(err)
}

/// Write a status file by hand, as the writer would.
fn status(file: &Path, state: &str, checked_at: u64) {
    let text = format!("epigraph-backup-status 1\nstate={state}\nchecked_at={checked_at}\n");
    std::fs::write(file, text).unwrap();
    chmod(file, 0o644);
}

#[track_caller]
fn refuses(file: &Path, owner: u32, why: &str) {
    let got = refusal(file, owner).unwrap_or_else(|| panic!("accepted; want: {why}"));
    assert!(got.contains(why), "want {why:?}, got {got:?}");
}

#[test]
fn backup_check_follows_the_writer() {
    let dir = scratch("backup-writer");
    let file = dir.join("status");
    let me = std::fs::metadata(&dir).unwrap().uid();

    refuses(&file, me, "missing");

    let out = write_status(&file, Some("echo a-private-detail; exit 0"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(refusal(&file, me), None);
    // Readable by the maintenance user, whatever the unit's umask, and
    // nothing the command printed is in it.
    let mode = std::fs::metadata(&file).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o644, "{mode:o}");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains("a-private-detail"), "{text}");

    // A failing check, one that hangs past its limit, and none configured:
    // each replaces the healthy verdict and fails the unit (its alert).
    for cmd in [Some("exit 3"), Some("exec sleep 30"), None] {
        assert!(write_status(&file, Some("true")).status.success());
        assert_eq!(refusal(&file, me), None);
        let out = write_status(&file, cmd);
        assert_eq!(out.status.code(), Some(1), "{cmd:?}");
        refuses(&file, me, "unhealthy");
    }
    assert_eq!(reports(&dir), ["status"], "a temporary file was left");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backup_check_accepts_only_a_recent_healthy_root_status() {
    let dir = scratch("backup-check");
    let file = dir.join("status");
    let me = std::fs::metadata(&dir).unwrap().uid();

    // The timer's interval plus the service's time limit is inside the
    // checker's default limit; an hour is not.
    let service = unit("epigraph-backup-status.service");
    let limit = span_secs(one(
        &service,
        "epigraph-backup-status.service",
        "Service",
        "TimeoutStartSec",
    ));
    status(&file, "healthy", now() - (15 * 60 + limit));
    assert_eq!(refusal(&file, me), None);
    status(&file, "healthy", now() - 3600);
    refuses(&file, me, "stale");
    status(&file, "healthy", now() + 3600);
    refuses(&file, me, "future");
    status(&file, "unhealthy", now());
    refuses(&file, me, "unhealthy");

    // Only the expected owner is believed, and by default that is root.
    status(&file, "healthy", now());
    refuses(&file, me + 1, "not owned by");
    if me != 0 {
        let out = Command::new("sh")
            .arg(script("epigraph-backup-check"))
            .arg("--status-file")
            .arg(&file)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("not owned by uid 0"), "{err}");
    }
    for mode in [0o664, 0o646] {
        chmod(&file, mode);
        refuses(&file, me, "writable by group or others");
    }
    chmod(&file, 0o644);
    assert_eq!(refusal(&file, me), None);

    let link = dir.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    refuses(&link, me, "missing");
    refuses(&dir, me, "missing");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backup_check_refuses_a_malformed_status() {
    let dir = scratch("backup-malformed");
    let file = dir.join("status");
    let me = std::fs::metadata(&dir).unwrap().uid();
    let t = now();
    let good = format!("epigraph-backup-status 1\nstate=healthy\nchecked_at={t}\n");
    std::fs::write(&file, &good).unwrap();
    chmod(&file, 0o644);
    assert_eq!(refusal(&file, me), None, "the baseline must pass");
    for bad in [
        String::new(),
        "state=healthy\n".to_string(),
        good.replace("status 1", "status 2"),
        good.replace("healthy", "HEALTHY"),
        good.replace("healthy", ""),
        good.replace("checked_at=", ""),
        good.replace(&t.to_string(), ""),
        good.replace(&t.to_string(), "$(date +%s)"),
        good.replace(&t.to_string(), &format!("0{t}")),
        good.replace(&t.to_string(), "99999999999999999999"),
        good.trim_end().to_string(),
        format!("{good}state=unhealthy\n"),
    ] {
        std::fs::write(&file, &bad).unwrap();
        refuses(&file, me, "malformed");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// A dotted quad not inside a longer dotted run (a version string).
fn has_ipv4(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|tok| {
            let parts: Vec<&str> = tok.split('.').collect();
            parts.len() == 4
                && parts.iter().all(|p| {
                    !p.is_empty() && p.len() <= 3 && p.parse::<u16>().is_ok_and(|n| n < 256)
                })
        })
}

#[test]
fn the_units_carry_only_placeholders() {
    let mut seen = 0;
    for entry in std::fs::read_dir(units_dir()).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let text = std::fs::read_to_string(entry.path()).unwrap();
        seen += 1;
        for bad in [
            "/home/",
            "/Users/",
            "/root/",
            "epiclaw",
            "postgres://",
            "postgresql://",
        ] {
            assert!(!text.contains(bad), "{name} contains {bad:?}");
        }
        assert!(!has_ipv4(&text), "{name} contains an IPv4 address");
        for line in text.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("Environment=") {
                let lower = v.to_ascii_lowercase();
                for secret in ["password", "secret", "token", "api_key", "database_url"] {
                    assert!(
                        !lower.contains(secret),
                        "{name}: {secret} belongs in the EnvironmentFile, not the unit"
                    );
                }
            }
        }
    }
    assert!(
        seen >= 2 * JOBS.len(),
        "deploy/systemd/ holds only {seen} files"
    );
}

#[test]
fn deploy_md_points_at_the_units() {
    let doc = std::fs::read_to_string(repo_root().join("docs/deploy.md")).unwrap();
    let flat = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains("No unit files"),
        "docs/deploy.md still says no unit files ship"
    );
    assert!(
        flat.contains("deploy/systemd/"),
        "docs/deploy.md never names deploy/systemd/"
    );
    for (stem, _) in JOBS {
        assert!(
            flat.contains(&format!("{stem}.timer.example")),
            "docs/deploy.md never names the template {stem}.timer.example"
        );
    }
    for name in [
        ALERT,
        "epigraph-hallucination-orphans",
        "epigraph-backup-status",
        "epigraph-backup-check",
        SWEEP_LOCK,
        RATE_LIMIT_NIGHTS,
    ] {
        assert!(
            flat.contains(&format!("`{name}.example`")),
            "docs/deploy.md never names the template {name}.example"
        );
    }
    // The script refuses without this file, so the runbook must create it.
    assert!(
        flat.contains(&format!("/dev/null {SWEEP_LOCK_FILE} ```")),
        "docs/deploy.md does not create {SWEEP_LOCK_FILE}"
    );
}

#[test]
fn systemd_analyze_verifies_the_units() {
    let Ok(probe) = Command::new("systemd-analyze").arg("--version").output() else {
        eprintln!("systemd-analyze is not on this host; the syntax tests still ran");
        return;
    };
    if !probe.status.success() {
        eprintln!("systemd-analyze does not run here; the syntax tests still ran");
        return;
    }
    let dir = std::env::temp_dir().join(format!("maintenance-units-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut paths = Vec::new();
    // The alert goes in the folder, where OnFailure= finds it, but not on the
    // command line: a template has no instance to verify by itself.
    let jobs = JOBS
        .iter()
        .flat_map(|(stem, _)| [format!("{stem}.service"), format!("{stem}.timer")]);
    for name in jobs.chain([ALERT.to_string()]) {
        let text: String = read(&name)
            .lines()
            .map(|l| match l.strip_prefix("ExecStart=") {
                Some(rest) => {
                    let program = rest.split_whitespace().next().unwrap();
                    format!("ExecStart={}\n", rest.replacen(program, "/bin/true", 1))
                }
                None => format!("{l}\n"),
            })
            .collect();
        std::fs::write(dir.join(&name), text).unwrap();
        if name != ALERT {
            paths.push(dir.join(&name));
        }
    }
    let out = Command::new("systemd-analyze")
        .arg("verify")
        .args(&paths)
        .current_dir(&dir)
        .output()
        .expect("run systemd-analyze");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The host's own units can be unreadable to a test user; only a line
    // about one of these files counts.
    let ours: Vec<&str> = text
        .lines()
        .filter(|l| JOBS.iter().any(|(stem, _)| l.contains(stem)))
        .collect();
    std::fs::remove_dir_all(&dir).ok();
    assert!(ours.is_empty(), "systemd-analyze verify: {ours:#?}");
}
