//! The two tools that take keys as arguments never repeat an argument in an
//! error: a key put in the wrong place must not reach a terminal log.
//!
//! The real binaries, because most of these errors come from the argument parser.

use std::process::{Command, Output};

const PRIVATIZE: &str = env!("CARGO_BIN_EXE_epigraph-privatize");
const GROUP: &str = env!("CARGO_BIN_EXE_epigraph-group");
const PLAN: &str = "00000000-0000-0000-0000-000000000001";

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .env_clear()
        .env("EPIGRAPH_API", "http://127.0.0.1:9")
        .env("EPIGRAPH_TOKEN", "t")
        .output()
        .expect("spawn")
}

/// A short secret too: length is not what makes an argument one.
#[test]
fn a_misplaced_key_is_refused_and_not_repeated() {
    for secret in ["5ec2e75ec2e75ec2e7".repeat(4), "5ec2e7".to_string()] {
        let s = secret.as_str();
        let with_epoch = format!("1={s}");
        let e = with_epoch.as_str();
        let glued = format!("--base-key-hexx={e}");
        let good = format!("1={}", "ab".repeat(32));
        let glued_plan = format!("--plan={s}");
        let address = format!("http://127.0.0.1:9/{s}");
        // Each with a word the message must still say.
        let cases: Vec<(&str, Vec<&str>, &str)> = vec![
            (PRIVATIZE, vec![s], "subcommand"),
            (PRIVATIZE, vec!["seal", "--plan", s], "--plan"),
            (PRIVATIZE, vec!["seal", &glued_plan], "--plan"),
            (PRIVATIZE, vec!["seal", "--plan", PLAN, e], "unexpected"),
            (
                PRIVATIZE,
                vec!["seal", "--plan", PLAN, &glued],
                "unexpected",
            ),
            (
                PRIVATIZE,
                vec!["seal", "--plan", PLAN, "--base-key-file", e],
                "--base-key-file",
            ),
            (
                PRIVATIZE,
                vec!["seal", "--plan", PLAN, "--base-key-file", s],
                "--base-key-file",
            ),
            (
                PRIVATIZE,
                vec![
                    "seal",
                    "--plan",
                    PLAN,
                    "--base-key-hex",
                    e,
                    "--base-key-file",
                    e,
                ],
                "--base-key-hex",
            ),
            (
                PRIVATIZE,
                vec!["--api", s, "seal", "--plan", PLAN, "--base-key-hex", &good],
                "--api",
            ),
            // A valid address, so the refusal is the failed connection's.
            (
                PRIVATIZE,
                vec![
                    "--api",
                    &address,
                    "seal",
                    "--plan",
                    PLAN,
                    "--base-key-hex",
                    &good,
                ],
                "--api server",
            ),
            (GROUP, vec![s], "subcommand"),
            (
                GROUP,
                vec!["epoch-key", "--base-key", s, "--epoch", s],
                "--epoch",
            ),
            (
                GROUP,
                vec!["epoch-key", "--base-key", "00", "--epoch", "0", s],
                "unexpected",
            ),
            (
                GROUP,
                vec![
                    "wrap",
                    "--base-key",
                    "00",
                    "--admin-secret",
                    "00",
                    "--member-public",
                    "00",
                    "--group-id",
                    PLAN,
                    "--epoch",
                    "0",
                    "--member-agent-id",
                    PLAN,
                    "--role",
                    s,
                ],
                "role",
            ),
        ];
        for (bin, args, word) in cases {
            let out = run(bin, &args);
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let shown = said.replace(s, "<THE KEY>");
            assert!(!out.status.success(), "{word}: {shown}");
            assert!(!said.contains("5ec2e7"), "{word}: {shown}");
            assert!(said.contains(word), "{word}: {shown}");
        }
    }
}

/// Help and version still print, and a usage error is still exit code 2.
#[test]
fn help_and_usage_errors_keep_their_exit_codes() {
    for bin in [PRIVATIZE, GROUP] {
        let help = run(bin, &["--help"]);
        assert_eq!(help.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&help.stdout).contains("Usage"));
        let bad = run(bin, &["--nope"]);
        assert_eq!(bad.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&bad.stderr).contains("--help"));
    }
}
