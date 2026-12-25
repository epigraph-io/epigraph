//! Only `PrivatizationRepository::hull_round` may call the SQL function
//! `epigraph_content_lineage_hull`.
//!
//! One call follows `step_lineage_id` siblings for one hop and stops a
//! `supersedes` chain at 64 (migration 080's header).
//! `PrivatizationRepository::select_content_lineage_hull` calls it, through
//! `hull_round`, again and again until a round adds nothing, and
//! `privatization_hull.rs` proves that the loop finds what one call does not.
//! A second direct caller would get the one-call answer.
//!
//! This fails when a code line names the function anywhere in the Rust, SQL,
//! Python or shell sources under [`ROOTS`], other than:
//!
//! * the one line in [`CALLER`], counted, so a second call in that file fails;
//! * migration 080's definition, grants and revoke, also counted;
//! * test directories, whose tests compare one call with the loop.
//!
//! Whole-line comments are skipped. A name split across lines or assembled at
//! run time is not seen.
//!
//! A new caller must go through `select_content_lineage_hull` instead. A
//! migration that makes the function itself complete may add its own entry to
//! [`EXPECTED`]. Static: no database.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const FUNCTION: &str = "epigraph_content_lineage_hull";

/// The one file that calls the function.
const CALLER: &str = "crates/epigraph-db/src/repos/privatization.rs";

/// Where production sources live, relative to the repository root.
const ROOTS: &[&str] = &[
    "crates",
    "migrations",
    "scripts",
    "ops",
    "services",
    "tools",
];

/// Every file that may name the function in code, and in how many lines.
const EXPECTED: &[(&str, usize)] = &[
    (CALLER, 1),
    // CREATE, GRANT, REVOKE.
    ("migrations/080_privatization_plans.sql", 3),
];

/// Repo root: `CARGO_MANIFEST_DIR` is `crates/epigraph-db`.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/epigraph-db has two ancestors")
        .to_path_buf()
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            // Build output and installed packages are not source.
            if !path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules")
            {
                collect(&path, out);
            }
        } else if comment_marker(&path.to_string_lossy()).is_some() {
            out.push(path);
        }
    }
}

/// The whole-line comment marker of a source this scan reads, `None` for a
/// file it does not.
fn comment_marker(file: &str) -> Option<&'static str> {
    match Path::new(file).extension()?.to_str()? {
        "rs" => Some("//"),
        "sql" => Some("--"),
        "py" | "sh" => Some("#"),
        _ => None,
    }
}

/// Every source under [`ROOTS`], repo-relative, with its text.
fn sources() -> BTreeMap<String, String> {
    let root = repo_root();
    let mut files = Vec::new();
    for top in ROOTS {
        collect(&root.join(top), &mut files);
    }
    files
        .into_iter()
        .map(|path| {
            let rel = path
                .strip_prefix(&root)
                .expect("under the repo root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
            (rel, String::from_utf8_lossy(&text).into_owned())
        })
        .collect()
}

/// Whether `line` names [`FUNCTION`] as a whole identifier.
fn names_function(line: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(FUNCTION).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + FUNCTION.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// How many code lines of each non-test file name the function.
fn code_mentions(files: &BTreeMap<String, String>) -> BTreeMap<String, usize> {
    files
        .iter()
        .filter(|(rel, _)| !rel.contains("/tests/"))
        .filter_map(|(rel, text)| {
            let marker = comment_marker(rel)?;
            let count = text
                .lines()
                .filter(|l| !l.trim_start().starts_with(marker) && names_function(l))
                .count();
            (count > 0).then(|| (rel.clone(), count))
        })
        .collect()
}

#[test]
fn only_the_repeating_loop_calls_the_lineage_hull() {
    let files = sources();
    let expected: BTreeMap<String, usize> = EXPECTED
        .iter()
        .map(|(file, count)| ((*file).to_string(), *count))
        .collect();
    assert_eq!(
        code_mentions(&files),
        expected,
        "the places that name {FUNCTION} in code (left) are not the registered ones (right). One \
         call of it does not return the whole lineage: call \
         PrivatizationRepository::select_content_lineage_hull, which repeats it until nothing new \
         appears"
    );

    // The registered call is the one inside `hull_round`.
    let caller = &files[CALLER];
    let start = caller
        .find("async fn hull_round(")
        .expect("hull_round is defined in the caller file");
    let body = &caller[start..];
    let body = &body[..body.find("\n    }\n").expect("hull_round ends")];
    assert!(
        body.lines().any(names_function),
        "the one registered call is no longer in hull_round"
    );
}

#[test]
fn the_scan_reads_every_root() {
    let files = sources();
    for top in ROOTS {
        assert!(
            files.keys().any(|k| k.starts_with(&format!("{top}/"))),
            "no source read under {top}/: the ratchet must move with the tree"
        );
    }
}

/// The detector counts a call in each language, twice in one file when there
/// are two, and skips comments, longer names and test directories.
#[test]
fn the_detector_counts_a_direct_call() {
    let call = "SELECT claim_id FROM public.epigraph_content_lineage_hull($1)";
    let files: BTreeMap<String, String> = [
        (
            "crates/x/src/a.rs",
            format!("// {call}\nquery(\"{call}\");\nquery(\"{call}\");\n"),
        ),
        ("migrations/999_x.sql", format!("-- {call}\n{call};\n")),
        ("scripts/x.py", format!("# {call}\nq = \"{call}\"\n")),
        ("scripts/x.sh", format!("psql -c '{call}'\n")),
        ("crates/x/tests/t.rs", format!("query(\"{call}\");\n")),
        (
            "crates/x/src/b.rs",
            "query(\"SELECT epigraph_content_lineage_hull_v2($1)\");\n".to_string(),
        ),
    ]
    .into_iter()
    .map(|(file, text)| (file.to_string(), text))
    .collect();
    let expected: BTreeMap<String, usize> = [
        ("crates/x/src/a.rs", 2),
        ("migrations/999_x.sql", 1),
        ("scripts/x.py", 1),
        ("scripts/x.sh", 1),
    ]
    .into_iter()
    .map(|(file, count)| (file.to_string(), count))
    .collect();
    assert_eq!(code_mentions(&files), expected);
}
