//! `epigraph-operator <verb> --help` opens with that verb's own description.
//! No database: clap answers `--help` before the binary connects.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");

/// Each verb's help opens with its own description (clap joins every `///`
/// block above a variant, so a block left above the wrong variant gives a
/// destructive verb another verb's text).
#[test]
fn each_verbs_help_opens_with_its_own_description() {
    for (verb, opening) in [
        (
            "clear-belief-cache",
            "Clear listed claims' cached belief to NULL",
        ),
        (
            "grant-authority-scope",
            "Grant `groups:authority`, and no other scope",
        ),
        (
            "revoke-authority-scope",
            "Revoke `groups:authority`, and no other scope",
        ),
        ("factor-audit", "Classify the belief-propagation factors"),
        (
            "factor-audit-reverse",
            "Reverse one applied `factor-audit` manifest",
        ),
        ("reown-workflows", "Move listed workflow LINEAGES"),
        ("withdraw-claims", "Retire listed claims as WITHDRAWN"),
        (
            "strip-evidence-passages",
            "Replace the verbatim source passage in old literature evidence rows",
        ),
        (
            "verify-evidence-strip",
            "Check a `strip-evidence-passages` run from its manifest",
        ),
        (
            "reown-workflow-edges",
            "Move the world-owned public edges with a WORKFLOW end",
        ),
        (
            "withdraw-claims-reverse",
            "Reverse one applied `withdraw-claims` manifest",
        ),
    ] {
        let out = Command::new(BIN)
            .args([verb, "--help"])
            .env_remove("DATABASE_URL")
            .output()
            .expect("spawn epigraph-operator");
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && help.trim_start().starts_with(opening),
            "{verb} --help must open with {opening:?}:\n{help}"
        );
    }
}
