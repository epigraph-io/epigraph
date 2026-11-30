//! Three accepted tenancy properties stay written down where a reader of the
//! code they constrain finds them.
//!
//! Each is a ruling, not a defect, so no behaviour test can pin it: what can
//! drift is the record. This file pins that each record exists in the section
//! it belongs to, cites its ruling and its backlog item, and is pointed at
//! from the source it explains:
//!
//! * **Delegator credential reach** (backlog 1dcb2b7d): in `docs/tenancy.md`'s
//!   "Delegated run tokens" section, naming the precondition for arming run
//!   tokens beyond the operator (backlog f8cde19f) and the webhook carve-out
//!   (backlog 9cd4592b); mirrored in `oauth/run_token.rs`'s module doc.
//! * **The end state of the two read layers** (ruling 98b19197, backlog
//!   99242548): in `docs/tenancy.md`'s row-level-security section and in
//!   `docs/tenancy/COMPLETION-PLAN.md`, naming BOTH ratchets step 11d waits on
//!   and the conversion-tail items 30c84267 and 4cbd4192.
//! * **No curator boundary in a personal group** (ruling be6ab08c, backlog
//!   9d734ac3): in `docs/tenancy.md`, and cited by the module doc of
//!   `tests/workflow_ingest_group_tenancy.rs`, which pins the consequence.
//!
//! A dropped paragraph, a paragraph moved out of its section, a renamed
//! heading a pointer names, or a pointer dropped from the source fails here.
//! Source text only: no feature and no database.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The Markdown section under the heading line `heading` (exactly), up to the
/// next heading of the same or a higher level. Whitespace is collapsed, so a
/// phrase wrapped across lines still matches.
fn section(doc: &str, heading: &str) -> String {
    let level = heading.chars().take_while(|c| *c == '#').count();
    let mut lines = doc.lines().skip_while(|l| l.trim_end() != heading);
    assert!(
        lines.next().is_some(),
        "the heading {heading:?} must exist (a pointer below names it)"
    );
    let body: Vec<&str> = lines
        .take_while(|l| {
            let hashes = l.chars().take_while(|c| *c == '#').count();
            !(hashes > 0 && hashes <= level && l[hashes..].starts_with(' '))
        })
        .collect();
    collapse(&body.join("\n"))
}

/// The `//!` module doc at the top of a Rust source, prefixes removed,
/// whitespace collapsed.
fn module_doc(src: &str) -> String {
    let doc: Vec<&str> = src
        .lines()
        .skip_while(|l| l.starts_with("#!["))
        .take_while(|l| l.starts_with("//!"))
        .map(|l| l.trim_start_matches("//!"))
        .collect();
    collapse(&doc.join(" "))
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn assert_names(text: &str, what: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            text.contains(needle),
            "{what} must name {needle:?}; it reads:\n{text}"
        );
    }
}

/// Catches: the delegator-reach record dropped from (or moved out of) the
/// delegated-run-token section, losing its precondition or its carve-out,
/// or the run-token module losing its pointer to it.
#[test]
fn the_delegator_credential_reach_is_recorded_beside_the_run_token_grant() {
    let tenancy = read("docs/tenancy.md");
    let delegated = section(&tenancy, "### Delegated run tokens (dormant until armed)");
    assert_names(
        &delegated,
        "docs/tenancy.md, \"Delegated run tokens\"",
        &[
            "**Delegator credential reach (accepted, R-183; backlog 1dcb2b7d).**",
            "**it can read**",
            "(the owner-group writer arm)",
            "backlog f8cde19f",
            "backlog 9cd4592b",
            "`EPIGRAPH_RUN_TOKENS` is armed for any other human",
        ],
    );
    let run_token = module_doc(&read("crates/epigraph-api/src/oauth/run_token.rs"));
    assert_names(
        &run_token,
        "oauth/run_token.rs's module doc",
        &[
            "backlog 1dcb2b7d",
            "backlog f8cde19f",
            "\"Delegator credential reach\"",
        ],
    );
}

/// Catches: the end-state ruling missing from either tenancy document, or
/// either of them naming only one of the two ratchets step 11d waits on.
#[test]
fn the_read_layer_end_state_is_recorded_in_both_tenancy_documents() {
    let tenancy = read("docs/tenancy.md");
    let rls = section(
        &tenancy,
        "## Row-level security, and who may declassify (PR-17)",
    );
    let plan = read("docs/tenancy/COMPLETION-PLAN.md");
    let plan_s1 = section(&plan, "## §1 — What step 11d actually buys, measured");
    for (what, text) in [
        ("docs/tenancy.md, the row-level-security section", &rls),
        ("COMPLETION-PLAN.md §1", &plan_s1),
    ] {
        assert_names(
            text,
            what,
            &[
                "**End state (ruling 98b19197, 2026-11-24; backlog 99242548).**",
                "`Viewer::splice`",
                "`crates/epigraph-db/tests/no_unscoped_pool.rs`",
                "`crates/epigraph-mcp/tests/raw_pool_register.rs`",
                "backlog 30c84267",
                "4cbd4192",
            ],
        );
    }
}

/// Catches: the personal-group curator ruling dropped from the tenancy docs,
/// or the test that pins its consequence losing its citation of the ruling.
#[test]
fn the_personal_group_curator_ruling_is_recorded_and_cited_by_its_pinned_test() {
    let tenancy = collapse(&read("docs/tenancy.md"));
    assert_names(
        &tenancy,
        "docs/tenancy.md",
        &[
            "**A personal group carries no curator boundary for workflow plans \
             (accepted, ruling be6ab08c; backlog 9d734ac3).**",
            "must be owned by a TEAM group",
        ],
    );
    let pinned = module_doc(&read(
        "crates/epigraph-api/tests/workflow_ingest_group_tenancy.rs",
    ));
    assert_names(
        &pinned,
        "workflow_ingest_group_tenancy.rs's module doc",
        &[
            "Only a separate team group separates a curator from the rest of `H`'s agents. \
             That is accepted by operator ruling be6ab08c",
            "\"A personal group carries no curator boundary for workflow plans\"",
        ],
    );
}
