//! Ratchet: this crate's deleted zero-caller surface stays deleted.
//!
//! These names had no caller in the workspace or in the downstream consumers
//! (backlog 08dcaeec, 593c1852). They were `pub`, so the compiler never
//! flagged them. A change that brings one back fails here and has to justify
//! itself with a caller.
//!
//! It reads code only: everything from a line's first `//` is dropped, so a
//! history note in a doc comment does not trip it.

use std::path::{Path, PathBuf};

const DELETED: &[&str] = &[
    "CombinationRule",
    "select_combination_rule",
    "cross_frame_combine",
    "fold_monoid",
    "DempsterMonoid",
    "ConjunctiveMonoid",
    "power_set",
];

/// Whether the code on `line` holds `name` as a whole identifier.
fn names(line: &str, name: &str) -> bool {
    let code = line.split("//").next().unwrap_or("");
    code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|token| token == name)
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn zero_caller_ds_surface_stays_deleted() {
    let mut files = Vec::new();
    rs_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut hits = Vec::new();
    let mut saw_live_name = false;
    for path in &files {
        let src = std::fs::read_to_string(path).expect("read source");
        for (i, line) in src.lines().enumerate() {
            saw_live_name |= names(line, "combine_multiple");
            for name in DELETED.iter().filter(|name| names(line, name)) {
                hits.push(format!("{}:{}: {name}", path.display(), i + 1));
            }
        }
    }
    assert!(
        saw_live_name,
        "calibration: the scan must see `combine_multiple`"
    );
    assert!(
        hits.is_empty(),
        "deleted zero-caller symbol(s) are back in src/:\n{}",
        hits.join("\n")
    );
}

#[test]
fn the_matcher_reads_whole_identifiers_in_code() {
    assert!(names("pub enum CombinationRule {", "CombinationRule"));
    assert!(!names("/// see `CombinationRule`", "CombinationRule"));
    assert!(!names("let CombinationRules = 1;", "CombinationRule"));
}
