//! The `server` binary's mapping of the environment gates' refusals
//! (`boot::check_env_gates`, backlog b2017136) onto what it reports, driven
//! through the compiled binary so the `match` in `main` is what is tested.
//!
//! Every refusal but one prints `BootRefusal::line` to stderr and exits 1;
//! the unusable resource-metadata URL is LOGGED through `tracing` (stdout,
//! the fmt layer's default) as it was before the gates moved into the
//! library. The gates' order and exact lines are unit-tested in
//! `src/boot.rs::env_gate_tests`; the D9, JWT, rate-limit, serving and
//! request-pool refusals through the binary in `d9_boot_refusal`,
//! `boot_secret_gate_test`, `boot_rate_limit_test` and
//! `boot_serving_settings`. This file covers the two arms no binary test
//! reached: the logged metadata refusal and a passkey refusal.
//!
//! Verified to fail with the `ResourceMetadataUrl` arm deleted from `main`
//! (the refusal then goes to stderr as `ERROR: …` and stdout is empty).

use std::process::Command;
use std::time::{Duration, Instant};

const METADATA_REFUSAL: &str = "EPIGRAPH_RESOURCE_METADATA_URL is unusable; refusing to start";

struct Boot {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    took: Duration,
}

fn unreachable_boot(extra: &[(&str, &str)]) -> Boot {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_server"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")
        .env("EPIGRAPH_ENV", "test")
        .env("EPIGRAPH_PORT", "0")
        .env("RUST_LOG", "warn")
        .env("NO_COLOR", "1")
        .env(
            "DATABASE_URL",
            "postgres://nobody:nothing@127.0.0.1:1/unreachable",
        )
        .current_dir(std::env::temp_dir());
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let started = Instant::now();
    let out = cmd.output().expect("run the server binary");
    Boot {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        took: started.elapsed(),
    }
}

#[test]
fn an_unusable_resource_metadata_url_is_logged_not_printed_and_exits_1() {
    for value in ["", "/.well-known/oauth-protected-resource"] {
        let b = unreachable_boot(&[("EPIGRAPH_RESOURCE_METADATA_URL", value)]);
        assert_eq!(
            b.code,
            Some(1),
            "{value:?}: stdout {} stderr {}",
            b.stdout,
            b.stderr
        );
        assert!(
            b.stdout.contains(METADATA_REFUSAL) && b.stdout.contains("ERROR"),
            "{value:?}: the refusal must be an ERROR event in the log (stdout): stdout {} \
             stderr {}",
            b.stdout,
            b.stderr
        );
        assert!(
            !b.stderr.contains(METADATA_REFUSAL),
            "{value:?}: the refusal was printed as a line instead of logged: {}",
            b.stderr
        );
        assert!(
            b.took < Duration::from_secs(10),
            "{value:?}: refused after {:?}, so after a connection attempt",
            b.took
        );
    }
}

#[test]
fn a_partial_passkey_config_prints_its_error_line_and_exits_1() {
    let b = unreachable_boot(&[("EPIGRAPH_WEBAUTHN_RP_ID", "example.com")]);
    assert_eq!(b.code, Some(1), "stdout {} stderr {}", b.stdout, b.stderr);
    assert!(
        b.stderr
            .lines()
            .any(|l| l.starts_with("ERROR: passkeys are partially configured")),
        "the passkey refusal is not its `ERROR: ` line on stderr: {}",
        b.stderr
    );
    assert!(
        b.took < Duration::from_secs(10),
        "refused after {:?}, so after a connection attempt",
        b.took
    );
}

/// The control: a well-formed URL gets past the gates and the process fails
/// later, on the unreachable database, without either refusal.
#[test]
fn a_well_formed_resource_metadata_url_gets_past_the_gates() {
    let b = unreachable_boot(&[(
        "EPIGRAPH_RESOURCE_METADATA_URL",
        "https://api.test.invalid/.well-known/oauth-protected-resource",
    )]);
    assert_ne!(b.code, Some(0), "it cannot serve an unreachable database");
    assert!(
        !b.stdout.contains(METADATA_REFUSAL) && !b.stderr.contains(METADATA_REFUSAL),
        "refused a well-formed URL: stdout {} stderr {}",
        b.stdout,
        b.stderr
    );
}

/// A startup step that fails, as opposed to a gate that refuses, is a panic:
/// exit status 101 and the step's text, not an `ERROR: ` line and status 1.
#[test]
fn a_failed_startup_step_panics_with_its_text() {
    let b = unreachable_boot(&[("DATABASE_URL", "not-a-url")]);
    assert_eq!(b.code, Some(101), "stdout {} stderr {}", b.stdout, b.stderr);
    assert!(
        b.stderr.contains("panicked at")
            && b.stderr.contains("Failed to connect to PostgreSQL: ")
            && !b.stderr.contains("ERROR: "),
        "{}",
        b.stderr
    );
}
