//! No comment may describe the unauthenticated write opt-in as if it still
//! existed (backlog b6bcaf8b).
//!
//! Backlog 1646c653 removed `--allow-unauthenticated-writes`: every listener
//! with no authenticated principal now injects the zero-membership reader, and
//! every write from such a caller is refused. Comments written before that
//! kept telling the reader the flag "keeps the server agent", or that a
//! principal-less caller is refused only "without a write scope". A reader
//! who trusts them would look for a write path that is gone.
//!
//! Two checks, no database:
//!
//! * the fragments the backlog item measured are gone from the files that
//!   carried them;
//! * every remaining mention of the flag or of a "write opt-in" anywhere under
//!   `crates/` sits next to a word that says it is history (removed, gone,
//!   before, ...). The flag's own removal test, which passes the flag to prove
//!   `main` refuses it, is exempt.
//!
//! The needles are split with `concat!` so this file is not itself a match.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} must exist: {e}", path.display()))
}

/// The three stale fragments, at the files that carried them.
#[test]
fn the_measured_stale_fragments_are_gone() {
    let stale: &[(&str, &str)] = &[
        (
            "crates/epigraph-db/tests/locked_decisions.rs",
            concat!("opt-in keeps the server", " agent"),
        ),
        (
            "crates/epigraph-mcp/src/server.rs",
            concat!("context) without a write", " scope"),
        ),
        (
            "crates/epigraph-mcp/src/server.rs",
            concat!("server agent itself (write", " opt-in;"),
        ),
    ];
    for (file, needle) in stale {
        assert!(
            !read(file).contains(needle),
            "{file} still describes the removed write opt-in as current: {needle:?}"
        );
    }
}

/// The server's write-identity doc states the current rule: a principal-less
/// caller is refused whatever scopes it carries.
#[test]
fn the_write_identity_doc_states_the_current_refusal() {
    let server = read("crates/epigraph-mcp/src/server.rs");
    assert!(
        server.contains("every write from it is refused, whatever scopes it carries"),
        "EpiGraphMcpFull::write_identity's doc must say a principal-less caller writes nothing"
    );
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every mention of the removed flag (or of "the write opt-in") has a word
/// within three lines that marks it as history.
#[test]
fn every_mention_of_the_write_opt_in_is_history() {
    let flag = concat!("allow-unauthenticated", "-writes");
    let opt_in = concat!("write", " opt-in");
    let history = [
        "remov",
        "REMOVED",
        "is gone",
        "There is no",
        "before",
        "used to",
        " had ",
    ];
    // The removal test passes the flag on purpose, to prove `main` refuses it.
    let exempt = [
        "jwt_secret_gate_test.rs",
        "write_opt_in_docs_are_current.rs",
    ];

    let mut files = Vec::new();
    rust_files(&repo_root().join("crates"), &mut files);
    assert!(
        files.len() > 100,
        "CALIBRATION: walked {} files",
        files.len()
    );

    let mut seen = 0;
    let mut stale = Vec::new();
    for file in files {
        if exempt
            .iter()
            .any(|e| file.file_name().is_some_and(|n| n == *e))
        {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !(line.contains(flag) || line.contains(opt_in)) {
                continue;
            }
            seen += 1;
            let window = lines[i.saturating_sub(3)..(i + 4).min(lines.len())].join("\n");
            if !history.iter().any(|h| window.contains(h)) {
                stale.push(format!("{}:{}: {}", file.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        seen > 5,
        "CALIBRATION: expected the removal's own comments, saw {seen}"
    );
    assert!(
        stale.is_empty(),
        "these comments describe the removed write opt-in as current (say it was \
         removed, or describe the read-only reader instead):\n  {}",
        stale.join("\n  ")
    );
}
