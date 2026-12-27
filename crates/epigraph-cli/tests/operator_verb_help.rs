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
            "list-split-plans",
            "List the workflows whose row, claims and `executes` edges",
        ),
        (
            "retirement-drift",
            "Compare each retired claim's typed record",
        ),
        (
            "retire-repeated-edges",
            "Retire every in-force edge that repeats another",
        ),
        (
            "reverse-repeated-edges",
            "Reverse a `retire-repeated-edges` run from its manifest",
        ),
        (
            "withdraw-claims-reverse",
            "Reverse one applied `withdraw-claims` manifest",
        ),
        (
            "reown-oauth-clients",
            "Name another owner for listed ACTIVE agent OAuth clients",
        ),
        (
            "retype-agents",
            "Store the right type on listed software agents typed `human`",
        ),
        (
            "backfill-snapshot-groups",
            "Record the group of listed prompt snapshots that name none",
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

/// The operator must read, before an apply, that nothing gives the text back.
#[test]
fn the_strips_help_says_a_re_ingest_does_not_restore_a_passage() {
    let out = Command::new(BIN)
        .args(["strip-evidence-passages", "--help"])
        .env_remove("DATABASE_URL")
        .output()
        .expect("spawn epigraph-operator");
    let help = String::from_utf8_lossy(&out.stdout);
    let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        words.contains(
            "ingesting the source again does not restore a stripped passage on a claim that \
             already exists"
        ),
        "{help}"
    );
}

/// The operator must read when to run it, and what it does not take.
#[test]
fn scope_authors_help_says_when_to_run_it_and_what_it_leaves_out() {
    let out = Command::new(BIN)
        .args(["scope-authors", "--help"])
        .env_remove("DATABASE_URL")
        .output()
        .expect("spawn epigraph-operator");
    let help = String::from_utf8_lossy(&out.stdout);
    let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for said in [
        "RUN IT BEFORE THE GROUP'S WORKFLOWS ARE INGESTED AGAIN",
        "ORGANIZATIONS are left out",
    ] {
        assert!(words.contains(said), "{said:?}\n{help}");
    }
}

/// 388 refuses to change or clear a recorded group, so no reverse verb exists.
#[test]
fn the_snapshot_backfills_help_says_it_cannot_be_undone() {
    let out = Command::new(BIN)
        .args(["backfill-snapshot-groups", "--help"])
        .env_remove("DATABASE_URL")
        .output()
        .expect("spawn epigraph-operator");
    let help = String::from_utf8_lossy(&out.stdout);
    let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        words.contains("THIS CANNOT BE UNDONE: a recorded group can never be changed or cleared"),
        "{help}"
    );
}

/// The operator must read, before an apply, which binaries go live first, when
/// to run it and what to do after a batch failed.
#[test]
fn retire_repeated_edges_help_names_the_deploy_order_and_the_rerun() {
    let out = Command::new(BIN)
        .args(["retire-repeated-edges", "--help"])
        .env_remove("DATABASE_URL")
        .output()
        .expect("spawn epigraph-operator");
    let help = String::from_utf8_lossy(&out.stdout);
    let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for said in [
        "Before the first `--apply`, every binary that writes edges (API, MCP, ingest) must run \
         this build or a later one",
        "Run it when supersessions are quiet",
        "Exit 2 means the run stopped at a failed batch, which the output names; the batches before \
         it stand. Take a new dry run and apply its list with a new manifest",
    ] {
        assert!(words.contains(said), "{said:?}\n{help}");
    }
}
