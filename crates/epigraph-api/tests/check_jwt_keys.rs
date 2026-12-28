#![cfg(all(feature = "db", unix))]
//! `server --check-jwt-keys`: the start's own verdict on the JWT keys of its
//! environment, asked before a restart. It answers what a start answers, shows
//! no part of a key, and needs no database.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::process::{Command, Output};

const SEED: &[u8] = b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const GOOD: &[u8] = b"a-window-secret-that-is-at-least-32-bytes";

/// The server binary with only these keys in its environment.
fn server(args: &[&str], signing_key: Option<&[u8]>, secret: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_server"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", "postgres://nobody:nothing@127.0.0.1:1/nope")
        .env("EPIGRAPH_PORT", "0")
        .args(args)
        .current_dir(std::env::temp_dir());
    for (var, value) in [
        ("EPIGRAPH_JWT_SIGNING_KEY", signing_key),
        ("EPIGRAPH_JWT_SECRET", secret),
    ] {
        if let Some(value) = value {
            cmd.env(var, OsStr::from_bytes(value));
        }
    }
    cmd.output().expect("run the server binary")
}

#[test]
fn the_check_and_a_start_agree_and_neither_shows_a_key() {
    let not_unicode = [GOOD, b"\xff"].concat();
    let dev = [epigraph_auth::DEV_JWT_SECRET, b"\n"].concat();
    let repeated = b"MARKER-u".repeat(4);
    // Signing key, secret, why it is refused ("" when it is not).
    type Case<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, &'a str);
    let cases: [Case; 11] = [
        (None, Some(GOOD), ""),
        (Some(SEED), None, ""),
        (Some(SEED), Some(GOOD), ""),
        (None, None, "EPIGRAPH_JWT_SECRET is empty"),
        (None, Some(b"MARKER"), "shorter than the minimum of 32"),
        (None, Some(&dev), "committed dev literal"),
        (None, Some(&repeated), "repeated"),
        (None, Some(&not_unicode), "EPIGRAPH_JWT_SECRET is set, but"),
        // Read as unset, this one would pass.
        (
            Some(SEED),
            Some(&not_unicode),
            "EPIGRAPH_JWT_SECRET is set, but",
        ),
        (Some(SEED), Some(&repeated), "repeated"),
        (
            Some(b"MARKER"),
            Some(GOOD),
            "EPIGRAPH_JWT_SIGNING_KEY is not hex",
        ),
    ];
    for (signing_key, secret, why) in cases {
        let check = server(&["--check-jwt-keys"], signing_key, secret);
        let start = server(&[], signing_key, secret);
        let checked = String::from_utf8_lossy(&check.stderr).into_owned();
        let started = String::from_utf8_lossy(&start.stderr).into_owned();
        if why.is_empty() {
            assert_eq!(check.status.code(), Some(0), "{checked}");
            assert_eq!((&check.stdout[..], &checked[..]), (&b"ok\n"[..], ""));
            // Past the key gate: the start fails later, on the database.
            assert_eq!(start.status.code(), Some(101), "{started}");
        } else {
            assert_eq!(check.status.code(), Some(1), "{why}: {checked}");
            assert!(checked.contains(why), "{why}: {checked}");
            assert!(check.stdout.is_empty(), "{why}");
            assert_eq!(start.status.code(), Some(1), "{why}: {started}");
            assert!(started.contains(why), "{why}: {started}");
        }
        for shown in ["MARKER", "a-window", "9d61b19d", "epigraph-dev"] {
            assert!(!checked.contains(shown), "{why}: {checked}");
        }
    }
}
