//! Boot gate for the webhook secret key (migration 378): a MISCONFIGURED key
//! refuses the boot, both variables unset does not, and the refusal never
//! echoes the key.
//!
//! Drives the compiled `server` binary as a subprocess (the
//! `boot_secret_gate_test.rs` pattern), so it exercises the real `main`. The
//! key is read before any connection, so the dummy `DATABASE_URL` below is
//! never reached by the refusing cases; the accepting cases go on to fail on
//! that database, which is not this gate.
//!
//! Why a refusal and not a logged warning: a key that is set but unusable
//! (one variable without the other, a hex or URL-safe base64 key, the wrong
//! length) would otherwise boot a healthy-looking server on which
//! registration answers 503 and every stored subscription silently stops
//! being delivered to. The sibling key variables (`EPIGRAPH_JWT_SIGNING_KEY`,
//! `EPIGRAPH_API_SIGNING_KEY_FILE`, the WebAuthn pair) refuse the same way.
#![cfg(feature = "db")]

use std::process::{Command, Output};

const KEY_VAR: &str = "EPIGRAPH_WEBHOOK_SECRET_KEY";
const KEY_ID_VAR: &str = "EPIGRAPH_WEBHOOK_SECRET_KEY_ID";

/// 32 bytes of 0x5A in standard base64: a valid key, used only here.
const VALID_KEY_B64: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=";

/// Run the server with the JWT gate opted out, a dummy database and the given
/// webhook key variables (`None` removes the variable from the child's
/// environment, so the test runner's own environment cannot leak in).
fn boot(key: Option<&str>, key_id: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_server"));
    cmd.env("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")
        .env_remove("EPIGRAPH_JWT_SECRET")
        .env_remove("EPIGRAPH_JWT_SIGNING_KEY")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env("RUST_LOG", "info")
        .env("EPIGRAPH_PORT", "0")
        .env(
            "DATABASE_URL",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
        );
    for (var, value) in [(KEY_VAR, key), (KEY_ID_VAR, key_id)] {
        match value {
            Some(v) => cmd.env(var, v),
            None => cmd.env_remove(var),
        };
    }
    cmd.output().expect("run server bin")
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_refused(out: &Output, needle: &str, key: Option<&str>) {
    let log = combined(out);
    assert!(
        !out.status.success(),
        "a misconfigured webhook key must refuse the boot; got: {log}"
    );
    assert!(
        log.contains("webhook secret key") && log.contains("is misconfigured"),
        "the refusal must name the webhook key check; got: {log}"
    );
    assert!(
        log.contains(needle),
        "the refusal must say what is wrong ({needle}); got: {log}"
    );
    if let Some(key) = key {
        assert!(!log.contains(key), "the refusal echoes the key");
    }
}

#[test]
fn a_key_without_its_id_refuses_the_boot() {
    let out = boot(Some(VALID_KEY_B64), None);
    assert_refused(
        &out,
        "EPIGRAPH_WEBHOOK_SECRET_KEY_ID is not set",
        Some(VALID_KEY_B64),
    );
}

#[test]
fn an_id_without_its_key_refuses_the_boot() {
    let out = boot(None, Some("webhook-test"));
    assert_refused(&out, "EPIGRAPH_WEBHOOK_SECRET_KEY is not set", None);
}

#[test]
fn a_hex_key_refuses_the_boot() {
    // 64 hex characters: valid base64 of the WRONG length (48 bytes), the
    // likeliest paste from `openssl rand -hex 32`.
    let hex = "ab".repeat(32);
    let out = boot(Some(&hex), Some("webhook-test"));
    assert_refused(&out, "must decode to 32 bytes", Some(&hex));
}

#[test]
fn a_url_safe_base64_key_refuses_the_boot() {
    // URL-safe alphabet ('-', '_') is not standard base64.
    let url_safe = "-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-=";
    let out = boot(Some(url_safe), Some("webhook-test"));
    assert_refused(&out, "is not valid base64", Some(url_safe));
}

/// Positive control for the refusals above: a valid pair passes the gate (the
/// key-id is logged, the key is not), and both unset passes it too, with the
/// warning. Without this, a gate that refused EVERY configuration would
/// satisfy the four tests above.
#[test]
fn a_valid_key_and_no_key_both_pass_the_gate() {
    let out = boot(Some(VALID_KEY_B64), Some("webhook-test"));
    let log = combined(&out);
    assert!(
        !log.contains("is misconfigured"),
        "a valid key must pass the webhook key gate; got: {log}"
    );
    assert!(
        log.contains("webhook secret key loaded") && log.contains("webhook-test"),
        "a valid key must be logged as loaded, by key id; got: {log}"
    );
    assert!(!log.contains(VALID_KEY_B64), "the boot log echoes the key");

    let out = boot(None, None);
    let log = combined(&out);
    assert!(
        !log.contains("is misconfigured"),
        "both variables unset must pass the webhook key gate; got: {log}"
    );
    assert!(
        log.contains("are not set"),
        "both variables unset must be warned about at boot; got: {log}"
    );
}
