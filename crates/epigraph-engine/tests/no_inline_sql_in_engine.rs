//! Source lint: inline SQL in `epigraph-engine/src` is a ratchet, not a
//! free-for-all.
//!
//! # The rule and where it comes from
//!
//! CLAUDE.md, "Schema, migrations, claim mechanics": *"All SQL stays in
//! `crates/epigraph-db/src/repos/`."* The HTTP routes are pinned by
//! `crates/epigraph-api/tests/no_inline_sql_in_routes.rs` and the MCP tools by
//! `crates/epigraph-mcp/tests/no_inline_sql_in_tools.rs`. `epigraph-engine` held its
//! own SQL outside the repo layer and outside every lint (backlog c6a964f8).
//! This file is that crate's ratchet; its sibling
//! `crates/epigraph-jobs/tests/no_inline_sql_in_jobs.rs` is the other half.
//!
//! # The count is NOT zero
//!
//! Like the routes ratchet this file does not pass at zero. It is an
//! **exact-set ratchet**: [`REGISTER`] is the measured per-file production
//! count, so the test passes today and the number can only fall.
//! [`HIGH_WATER`] is the measured total.
//!
//! 39 production statements in 15 files when this file was written, led by
//! `supersede_delta.rs` (8), `visibility_act.rs` (6) and `matching/scorer.rs`
//! (5). [`REGISTER`] is authoritative if this sentence ever drifts from it.
//!
//! # What counts, and what does not
//!
//! The scanner is a copy of the routes ratchet's (copied, not shared: a test
//! file is private to its crate), with the same rules and the same blind
//! spots, which are documented there in full. In short: a *statement* is one
//! occurrence of the token `sqlx::query` in code, after line comments, block
//! comments, string literals and char literals are masked, and after every
//! item annotated `#[cfg(test)]` or `#[cfg(all(test, ..))]` is dropped by
//! brace matching. `sqlx::QueryBuilder`, `sqlx::raw_sql`, a `use sqlx::query;`
//! followed by a bare `query(..)`, `Connection::begin_with` and a helper that
//! wraps `sqlx::query` in another module are invisible to it. This is a
//! ratchet over a proxy for "SQL outside the repo layer", not a proof of it;
//! review the diff, not just the number.
//!
//! The scan root is `epigraph-engine/src`, recursively.
//!
//! # How to change the register
//!
//! **Only downward.** To remove a statement, move it into
//! `crates/epigraph-db/src/repos/` and call it from here, then lower that
//! file's number in [`REGISTER`] and [`HIGH_WATER`] in the same commit. A file
//! driven to zero has its row REMOVED, not set to `0`: the scanner only emits
//! non-zero files, so a `0` row can never be satisfied. Do not raise a number
//! or add a row to make a new query pass; put the query in the repo layer
//! instead.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Production inline-SQL statements per file, as
/// `(path relative to epigraph-engine/src, count)`, sorted by path.
const REGISTER: &[(&str, usize)] = &[
    ("edge_factor.rs", 1),
    ("matching/blocker/compound_nbhd.rs", 1),
    ("matching/blocker/content_hash_prefix.rs", 1),
    ("matching/blocker/embedding_ann.rs", 1),
    ("matching/blocker/mod.rs", 1),
    ("matching/blocker/shared_triple.rs", 1),
    ("matching/blocker/stance_probe.rs", 2),
    ("matching/blocker/theme_cluster.rs", 1),
    ("matching/contamination.rs", 1),
    ("matching/source_key.rs", 3),
    ("retraction_cascade.rs", 2),
    ("supersede_delta/r173.rs", 3),
    ("visibility_act.rs", 6),
];

/// Total of [`REGISTER`]. Never raise this.
///
/// Measured when this file was written (backlog c6a964f8): 39. Lowered to 34
/// when `matching/scorer.rs`'s five statements moved into
/// `epigraph_db::repos::match_features::MatchFeatureRepository`
/// (`matching/scorer.rs` 5 -> 0, row removed). Lowered to 26 when
/// `supersede_delta.rs`'s statements moved into
/// `epigraph_db::repos::supersede_delta::SupersedeDeltaRepository`
/// (`supersede_delta.rs` 8 -> 0, row removed; `supersede_delta/r173.rs` keeps
/// its 3). Lowered to 24 when `edge_factor.rs`'s source-interval and
/// `is_current` reads became viewer-spliced `ClaimRepository` reads
/// (`edge_factor.rs` 3 -> 1; `edge_source_is_intra` keeps its DOI read).
const HIGH_WATER: usize = 24;

/// The token that marks an inline query. Same needle as
/// `epigraph-api/tests/no_inline_sql_in_routes.rs::QUERY_TOKEN`.
const QUERY_TOKEN: &str = "sqlx::query";

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn collect(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Replace comments, string literals and char literals with spaces, keeping
/// newlines and byte offsets, so later passes see code only.
fn mask(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                // Block comments nest in Rust.
                let (mut depth, mut j) = (1usize, i + 2);
                while j < b.len() && depth > 0 {
                    if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i, j);
                i = j;
            }
            b'r' | b'b'
                if {
                    // Raw string: r"..", r#".."#, br#".."#. Not preceded by an
                    // identifier character (so `for"` style is not misread).
                    let prev_ident =
                        i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
                    let mut j = i;
                    if b[j] == b'b' {
                        j += 1;
                    }
                    let raw = b.get(j) == Some(&b'r');
                    if raw {
                        j += 1;
                    }
                    while b.get(j) == Some(&b'#') {
                        j += 1;
                    }
                    !prev_ident && raw && b.get(j) == Some(&b'"')
                } =>
            {
                let mut j = i;
                if b[j] == b'b' {
                    j += 1;
                }
                j += 1; // 'r'
                let hashes = b[j..].iter().take_while(|&&c| c == b'#').count();
                j += hashes + 1; // hashes and opening quote
                let close: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', hashes))
                    .collect();
                let end = b[j..]
                    .windows(close.len())
                    .position(|w| w == close.as_slice())
                    .map_or(b.len(), |n| j + n + close.len());
                blank(&mut out, i, end);
                i = end;
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(b.len());
                blank(&mut out, i, end);
                i = end;
            }
            b'\'' => {
                // A char literal ('x', '\n', '\u{..}') versus a lifetime ('a).
                let rest = &src[i + 1..];
                let mut chars = rest.chars();
                let len = match chars.next() {
                    Some('\\') => rest.find('\'').map(|n| n + 1),
                    Some(c) if chars.next() == Some('\'') => Some(c.len_utf8() + 1),
                    _ => None,
                };
                if let Some(n) = len {
                    blank(&mut out, i, i + 1 + n);
                    i += 1 + n;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("masking only writes ASCII spaces over whole literals")
}

/// Is this attribute (whitespace removed) a test-only `cfg`?
fn is_test_only_cfg(attr: &str) -> bool {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[cfg(test)]" || compact.starts_with("#[cfg(all(test,")
}

/// Blank out every item annotated with a test-only `cfg`, by brace matching.
/// Operates on [`mask`]ed text, so braces in strings and comments are gone.
fn drop_test_items(masked: &str) -> String {
    let b = masked.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while let Some(at) = masked[i..].find("#[") {
        let start = i + at;
        // The attribute ends at its matching `]`.
        let (mut depth, mut j) = (0usize, start + 1);
        while j < b.len() {
            match b[j] {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        j += 1;
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        if !is_test_only_cfg(&masked[start..j]) {
            i = j;
            continue;
        }
        // Skip to the end of the annotated item: the close of its first
        // top-level `{..}` block, or a top-level `;`, whichever comes first.
        let (mut brace, mut nest, mut k) = (0usize, 0usize, j);
        let mut end = b.len();
        while k < b.len() {
            match b[k] {
                b'(' | b'[' => nest += 1,
                b')' | b']' => nest = nest.saturating_sub(1),
                b'{' => brace += 1,
                b'}' => {
                    brace = brace.saturating_sub(1);
                    if brace == 0 {
                        end = k + 1;
                        break;
                    }
                }
                b';' if brace == 0 && nest == 0 => {
                    end = k + 1;
                    break;
                }
                _ => {}
            }
            k += 1;
        }
        for c in &mut out[start..end] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
        i = end;
    }
    String::from_utf8(out).expect("blanking only writes ASCII spaces")
}

/// Production inline-SQL statements in one source file.
fn count_sites(src: &str) -> usize {
    drop_test_items(&mask(src)).matches(QUERY_TOKEN).count()
}

/// Every scanned file with at least one production statement, keyed relative
/// to `src/`. Only non-zero entries, which is why a `0` row in [`REGISTER`]
/// can never be satisfied.
fn measure() -> BTreeMap<String, usize> {
    let root = src_dir();
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    let mut out = BTreeMap::new();
    for path in &files {
        let n = count_sites(&std::fs::read_to_string(path).expect("read source"));
        if n > 0 {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, n);
        }
    }
    out
}

/// The scan must read the tree it claims to. A silently empty scan is how a
/// ratchet certifies a codebase it never opened.
#[test]
fn the_scan_root_resolves_and_contains_rs_files() {
    let root = src_dir();
    assert!(
        root.is_dir(),
        "scan root epigraph-engine/src does not exist at {}",
        root.display()
    );
    let mut files = Vec::new();
    collect(&root, &mut files);
    assert!(
        files.len() > 40,
        "expected >40 .rs files under epigraph-engine/src; found {}",
        files.len()
    );
    // The recursion reaches the subdirectories that hold registered files.
    assert!(
        files
            .iter()
            .any(|p| p.parent().is_some_and(|d| d != root.as_path())),
        "the scan did not descend into any subdirectory of epigraph-engine/src"
    );
}

/// The ratchet proper: every file's production count is exactly what was
/// recorded, and no unregistered file has any.
#[test]
fn inline_sql_in_engine_is_exactly_the_registered_residue() {
    let measured = measure();
    let expected: BTreeMap<&str, usize> = REGISTER.iter().copied().collect();
    let mut findings = Vec::new();

    for (file, n) in &measured {
        match expected.get(file.as_str()) {
            None => findings.push(format!(
                "  {file}: {n} inline sqlx::query* statement(s) and the file is NOT in REGISTER.\n    \
                 Don't add one: put the query in crates/epigraph-db/src/repos/ and call it \
                 from here (CLAUDE.md)."
            )),
            Some(e) if e < n => findings.push(format!(
                "  {file}: registered {e}, measured {n}.\n    \
                 MORE than registered: a new inline query was added. Move it to \
                 crates/epigraph-db/src/repos/ rather than raising the number."
            )),
            Some(e) if e > n => findings.push(format!(
                "  {file}: registered {e}, measured {n}.\n    \
                 FEWER than registered: a statement was moved out. Lower this number (and \
                 HIGH_WATER) in the same commit so the ratchet tightens."
            )),
            Some(_) => {}
        }
    }
    for (file, e) in &expected {
        if !measured.contains_key(*file) {
            findings.push(format!(
                "  {file}: registered {e}, measured NONE.\n    \
                 The file is clean: REMOVE its row (do not set it to 0; the scanner only \
                 emits non-zero files) and lower HIGH_WATER by {e}."
            ));
        }
    }
    assert!(
        findings.is_empty(),
        "\n\nInline SQL under epigraph-engine/src changed. {} finding(s):\n{}\n",
        findings.len(),
        findings.join("\n")
    );
}

/// The total equals [`HIGH_WATER`], the register is well formed, and the
/// ceiling is not above what was measured when the ratchet was written.
#[test]
fn the_total_can_only_fall() {
    assert!(
        REGISTER.windows(2).all(|w| w[0].0 < w[1].0),
        "REGISTER must be sorted by path with no duplicates"
    );
    assert!(
        REGISTER.iter().all(|(_, n)| *n > 0),
        "a REGISTER row at 0 can never be satisfied; remove the row"
    );
    let registered: usize = REGISTER.iter().map(|(_, n)| n).sum();
    assert_eq!(
        registered, HIGH_WATER,
        "REGISTER sums to {registered} but HIGH_WATER is {HIGH_WATER}; keep them equal"
    );
    let measured: usize = measure().values().sum();
    assert_eq!(
        measured, HIGH_WATER,
        "measured {measured} production inline statements, HIGH_WATER is {HIGH_WATER}. \
         HIGH_WATER is never raised; if it is above the measurement, lower it."
    );
    // The ceiling at the time of writing. Lowering HIGH_WATER is the only edit
    // this test allows.
    const MEASURED_AT_WRITING: usize = 39;
    const {
        assert!(HIGH_WATER <= MEASURED_AT_WRITING, "HIGH_WATER exceeds the total measured when the ratchet was written; it may only go down")
    };
}

/// The scanner's own blind spots, pinned against synthetic input, so a counter
/// that silently stopped counting cannot certify the tree.
#[test]
fn the_scanner_is_not_vacuous() {
    let sample = "\
fn a() { sqlx::query(\"SELECT 1\"); }
fn b() { let _ = sqlx::query_as::<_, i64>(\"x\"); sqlx::query_scalar(\"y\"); }
";
    assert_eq!(
        count_sites(sample),
        3,
        "two forms on one line and one on another are three statements"
    );
    assert_eq!(count_sites("let q = sqlx::query!(\"SELECT 1\");"), 1);

    // The same statement in a cfg(test) module, in a cfg(all(test, ..)) module
    // and on a single cfg(test) fn mid-file does not count, and production code
    // after a cfg-test item still does.
    let gated = "\
fn prod() { sqlx::query(\"SELECT 1\"); }
#[cfg(test)]
fn only_in_tests() { sqlx::query(\"SELECT 2\"); }
#[cfg(all(test, feature = \"db\"))]
mod db_tests {
    fn t() { sqlx::query(\"SELECT {} 3\"); }
}
#[cfg(test)]
mod tests {
    fn t() { sqlx::query(\"SELECT 4\"); }
}
fn prod_after() { sqlx::query(\"SELECT 5\"); }
";
    assert_eq!(
        count_sites(gated),
        2,
        "only the two production statements count"
    );
    // `cfg(any(test, ..))` is not test-only, so it is scanned.
    assert_eq!(
        count_sites("#[cfg(any(test, feature = \"db\"))]\nfn f() { sqlx::query(\"x\"); }"),
        1
    );

    // Comments and string contents are ignored.
    let prose = "\
// sqlx::query in a line comment
/// sqlx::query! in a doc comment
/* sqlx::query in a block comment */
fn f() { let _ = \"sqlx::query in a string\"; let _ = r#\"sqlx::query raw\"#; }
";
    assert_eq!(
        count_sites(prose),
        0,
        "prose and literals are not statements"
    );
}
