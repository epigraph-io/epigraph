//! The operator commands' floors, thresholds, radii and expected values refuse
//! NaN and the infinities on the command line, before anything is connected to.
//! A new number flag gets a row in `flags`.
//!
//! Each case runs the real binary, with a cleared environment and at the root
//! directory, away from any `.env`, so nothing names a database for it to reach.
#![cfg(feature = "db")]

use std::process::Command;

const ID: &str = "00000000-0000-0000-0000-000000000001";

fn stderr_of(exe: &str, args: &[&str], flag: &str, value: &str) -> String {
    let out = Command::new(exe)
        .args(args)
        .arg(flag)
        .arg(value)
        .env_clear()
        .current_dir("/")
        .output()
        .expect("run the binary");
    assert!(!out.status.success(), "{exe} {flag} {value} succeeded");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `(executable, arguments before the flag, flag)`
fn flags() -> Vec<(&'static str, Vec<&'static str>, &'static str)> {
    let mut flags = vec![
        (
            env!("CARGO_BIN_EXE_recompute_claim_belief"),
            vec![],
            "--min-free-gb",
        ),
        (
            env!("CARGO_BIN_EXE_recompute_betp"),
            vec!["--dry-run"],
            "--min-free-gb",
        ),
        (env!("CARGO_BIN_EXE_backfill_factors"), vec![], "--epsilon"),
        (
            env!("CARGO_BIN_EXE_belief_shadow_report"),
            vec![],
            "--conflict-min-k",
        ),
        (
            env!("CARGO_BIN_EXE_belief_shadow_report"),
            vec![],
            "--sheaf-threshold",
        ),
        (
            env!("CARGO_BIN_EXE_sweep_semantic_duplicates"),
            vec![],
            "--similarity-threshold",
        ),
        (
            env!("CARGO_BIN_EXE_hypothesis"),
            vec!["create", "a statement", "--public"],
            "--search-radius",
        ),
        (
            env!("CARGO_BIN_EXE_experiment"),
            vec!["analyze", ID, "--direction", "supports", "--agent-id", ID],
            "--expected-value",
        ),
    ];
    if cfg!(feature = "genai") {
        flags.extend(bridges());
    }
    flags
}

#[cfg(feature = "genai")]
fn bridges() -> Vec<(&'static str, Vec<&'static str>, &'static str)> {
    vec![
        (
            env!("CARGO_BIN_EXE_bridge_component"),
            vec![],
            "--min-similarity",
        ),
        (
            env!("CARGO_BIN_EXE_bridge_sweep"),
            vec![],
            "--min-similarity",
        ),
    ]
}
#[cfg(not(feature = "genai"))]
fn bridges() -> Vec<(&'static str, Vec<&'static str>, &'static str)> {
    vec![]
}

#[test]
fn a_number_flag_refuses_what_is_no_finite_number() {
    let mut wrong = Vec::new();
    for (exe, args, flag) in flags() {
        for value in ["nan", "NaN", "inf", "1e999"] {
            let err = stderr_of(exe, &args, flag, value);
            if !(err.contains(flag) && err.contains("finite number")) {
                wrong.push(format!("{exe} {flag} {value}: {err}"));
            }
        }
        // CONTROL: a number passes this check; the run then stops for another
        // reason (no database is named).
        let err = stderr_of(exe, &args, flag, "0.5");
        if err.contains("finite number") {
            wrong.push(format!("{exe} {flag} 0.5: {err}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
