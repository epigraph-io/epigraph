//! `split_state` has exactly ONE definition in this crate's test tree,
//! `split_state/mod.rs` (backlog b283992e, register entry `F-SHARD6-A2`).
//!
//! Its calibration asserts are what keep every scoped-read mutation proof
//! non-vacuous. While each test file carried its own copy, a correction to
//! those asserts reached one file and left the others proving less than they
//! claimed. `epigraph-db/tests/viewer_fixture_single_source.rs` is the same
//! ratchet for the fixture underneath; it looks only at files of that name, so
//! it cannot see this helper.
//!
//! A copy is found two ways: by a definition of either function's name, and by
//! the text of the calibration message, which a copy pasted under a new name
//! still carries. A rewritten body under a new name is not found. Some tests
//! build a different state on purpose (a downgraded scoped arm, no maintenance
//! pool), so a pool's shape alone is not an offence.

use std::path::{Path, PathBuf};

/// The one definition, relative to `tests/`.
const CANONICAL: &str = "split_state/mod.rs";

/// The functions only [`CANONICAL`] may define. `split_state_with_embedder`
/// (`search_fixture/mod.rs`) is a wrapper that calls the shared one.
const NAMES: &[&str] = &["split_state", "split_state_with_maintenance"];

/// This file, which quotes what it looks for.
const SELF: &str = "split_state_single_source.rs";

/// The calibration message's opening. Every hand copy carried it.
const FINGERPRINT: &str = "CALIBRATION: AppState.db_pool must be DOWNGRADED";

/// Whether `line` defines a function called `name`. A comment line does not:
/// only visibility and `async` may come before `fn`.
fn defines(line: &str, name: &str) -> bool {
    let Some((before, after)) = line.split_once("fn ") else {
        return false;
    };
    let only_modifiers = before
        .split_whitespace()
        .all(|w| w == "async" || w.starts_with("pub"));
    let rest = after.trim_start().strip_prefix(name);
    only_modifiers && rest.is_some_and(|r| r.trim_start().starts_with(['(', '<']))
}

/// Why `text`, a file other than the canonical one, is a second copy.
fn copies_in(text: &str) -> Vec<String> {
    let mut found: Vec<String> = NAMES
        .iter()
        .filter(|name| text.lines().any(|l| defines(l, name)))
        .map(|name| format!("defines `fn {name}`"))
        .collect();
    if text.contains(FINGERPRINT) {
        found.push("carries split_state's calibration message".to_string());
    }
    found
}

/// Every `.rs` file under `tests/`, as (path relative to it, text), sorted.
fn test_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut stack: Vec<PathBuf> = vec![root.clone()];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read a test directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path.strip_prefix(&root).expect("under tests/");
                let text = std::fs::read_to_string(&path).expect("read a test file");
                out.push((rel.to_string_lossy().replace('\\', "/"), text));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn split_state_is_defined_once() {
    let sources = test_sources();

    // Non-vacuity: both detectors must find the canonical file, or a renamed
    // helper or a reworded message turns the scan below into a pass over
    // nothing.
    let canonical = sources
        .iter()
        .find(|(rel, _)| rel == CANONICAL)
        .map(|(_, text)| copies_in(text))
        .unwrap_or_default();
    assert_eq!(
        canonical.len(),
        NAMES.len() + 1,
        "tests/{CANONICAL} must define every name in NAMES and carry FINGERPRINT; \
         found only {canonical:?}"
    );

    let offenders: Vec<String> = sources
        .iter()
        .filter(|(rel, _)| rel != CANONICAL && rel != SELF)
        .flat_map(|(rel, text)| {
            copies_in(text)
                .into_iter()
                .map(move |why| format!("tests/{rel} {why}"))
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "a second copy of split_state:\n  {}\n\nDeclare `mod split_state;` beside \
         `mod viewer_fixture;` and `use split_state::split_state;` instead, and make \
         any change to the instrument in tests/{CANONICAL}, where every caller gets it.",
        offenders.join("\n  ")
    );
}

#[test]
fn a_second_copy_is_recognised_in_each_spelling() {
    for copy in [
        "async fn split_state(pool: &PgPool) -> AppState {",
        "    pub async fn split_state(pool: &PgPool) -> AppState {",
        "pub(crate) async fn split_state_with_maintenance(pool: &PgPool) -> AppState {",
        "fn split_state<'a>(pool: &'a PgPool) -> AppState {",
        "async fn renamed() {}\n// CALIBRATION: AppState.db_pool must be DOWNGRADED, or",
    ] {
        assert_eq!(copies_in(copy).len(), 1, "{copy}");
    }
    for fine in [
        "    let state = split_state(&pool).await;",
        "use split_state::split_state_with_maintenance as split_state;",
        "/// async fn split_state(pool: &PgPool) is defined elsewhere",
        "pub async fn split_state_with_embedder(pool: &PgPool) -> AppState {",
    ] {
        assert!(copies_in(fine).is_empty(), "{fine}: {:?}", copies_in(fine));
    }
}
