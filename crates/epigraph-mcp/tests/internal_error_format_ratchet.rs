//! Source ratchet: no new `internal_error(format!("ctx: {e}"))` in this crate
//! (backlog e0f0cb68 (2)), nor in the service crate, whose
//! `errors::internal_error` is this one's twin and where the claim write core
//! moved (backlog 371bd58a).
//!
//! `crate::errors::internal_error` redacts what it is handed: the caller gets
//! the fixed `INTERNAL_ERROR_MESSAGE`, and the text goes to the server log. A
//! `format!` built for it therefore throws away its own context. The caller
//! never learns which step failed ("could not commit", "could not record
//! authorship"), and a coded refusal formatted into the `String` loses the type
//! `designed_refusal` recognises it by. The form that keeps both halves is
//! `internal_error_logged("ctx", e)`: the designed context goes to the caller
//! and the error goes to the log.
//!
//! The scan drops `//` and `/* */` comments (but not a `//` inside a string),
//! is not fooled by a line break between `internal_error(` and `format!` or by
//! a borrowed `&format!`, and skips rmcp's two-argument constructor
//! (`McpError::internal_error(format!(..), None)`), which sends its message as
//! written.
//!
//! It also refuses `internal_error(<expr>.to_string())` (backlog 0bc4636e):
//! stringifying the error first erases its type, so `designed_refusal` cannot
//! recognise a `DbError::Refused` (or a coded database refusal) routed
//! through it and the caller gets the redacted message instead of the
//! refusal. `.map_err(internal_error)`, handing over the typed error, is the
//! shape that keeps it. The receiver before `.to_string()` is an expression
//! of identifiers, `.` and call parentheses (`e`, `x.source`,
//! `e.message()`); a string literal's `"..".to_string()` is designed text and
//! is not flagged, nor is a `.to_string()` followed by a further call.
//!
//! Known limits: it sees the `format!` or `.to_string()` only as the call's
//! own argument. A string built first (`let m = format!(..);
//! internal_error(m)`) is not caught.

mod lint_text;

use std::path::{Path, PathBuf};

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// The service crate's source, reported under [`SERVICE_PREFIX`].
fn service_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/src")
}

const SERVICE_PREFIX: &str = "epigraph-service/src/";

/// Files allowed to keep the pattern, how many sites each, and why.
///
/// `errors.rs` defines the helper, and its own redaction test calls it with a
/// `format!` on purpose; its count is exact. Nothing else is allowlisted:
/// `tools/recall.rs`, grandfathered at 12 sites on 2026-10-26, was converted
/// (backlog e0f0cb68 (2)), so it is scanned like every other file.
const ALLOWED: &[(&str, usize, Bound, &str)] = &[(
    "errors.rs",
    1,
    Bound::Exact,
    "the helper's own test of its redaction (internal_error_withholds_the_error_text_and_logs_it)",
)];

/// How an allowlisted file's count is held.
#[derive(Clone, Copy, Debug)]
enum Bound {
    /// Exactly this many: a change in either direction fails.
    Exact,
    /// No more than this many: a CEILING for a grandfathered file, which may
    /// lose sites without editing this test but may not gain one. No file
    /// holds one today; kept so the next grandfathering is not a redesign.
    #[allow(dead_code)]
    AtMost,
}

/// The 1-based lines where `internal_error(` (the crate helper, not
/// `McpError::internal_error` / `ErrorData::internal_error`) takes a
/// `format!` as its first argument.
fn sites(text: &str) -> Vec<usize> {
    const CALL: &str = "internal_error(";
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(off) = text[from..].find(CALL) {
        let at = from + off;
        from = at + CALL.len();
        let before = &text[..at];
        // A longer identifier ending in `internal_error` (e.g.
        // `log_internal_error(`) is not the helper.
        if before
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            continue;
        }
        if before.ends_with("McpError::") || before.ends_with("ErrorData::") {
            continue;
        }
        let arg = text[from..].trim_start();
        let arg = arg.strip_prefix('&').map_or(arg, str::trim_start);
        if arg.starts_with("format!") || stringified_path(arg) {
            out.push(before.matches('\n').count() + 1);
        }
    }
    out
}

/// Whether `arg` opens with an expression (`e`, `err.source`,
/// `e.message()`, `f(e)`) stringified with `.to_string()`: the error's type
/// is erased before `internal_error` can recognise a designed refusal by it.
/// The receiver is identifiers, `.` and balanced `(..)` groups. A string
/// literal (`"text".to_string()`) does not start with an identifier and is
/// not matched.
fn stringified_path(arg: &str) -> bool {
    if !arg
        .chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_')
    {
        return false;
    }
    let mut depth = 0usize;
    let mut end = arg.len();
    for (i, c) in arg.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => {
                end = i;
                break;
            }
            ')' => depth -= 1,
            c if depth > 0 || c.is_alphanumeric() || c == '_' || c == '.' => {}
            _ => {
                end = i;
                break;
            }
        }
    }
    arg[..end].ends_with(".to_string()")
}

/// The source with `//` and `/* */` comments removed, string literals kept
/// (`lint_text::strip_comments`), so a `//` inside a string (a URL) does not
/// hide the rest of its line. It drops the byte after a `\` escape, so a line
/// continuation inside a string can shift reported line numbers by one; the
/// counts are unaffected.
fn strip(text: &str) -> String {
    lint_text::strip_comments(text)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_internal_error_is_handed_a_formatted_string() {
    // Each source file with the name it is reported and allowlisted under.
    let mut files = Vec::new();
    for (root, prefix, at_least) in [(src(), "", 50), (service_src(), SERVICE_PREFIX, 10)] {
        let mut found = Vec::new();
        rust_files(&root, &mut found);
        found.sort();
        assert!(
            found.len() > at_least,
            "the scan found only {} files under {}",
            found.len(),
            root.display()
        );
        for path in found {
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            files.push((format!("{prefix}{rel}"), path));
        }
    }

    let mut offenders = Vec::new();
    let mut allowed_seen = std::collections::BTreeMap::new();
    for (rel, path) in &files {
        let text = strip(&std::fs::read_to_string(path).expect("read source"));
        let found = sites(&text);
        if let Some((_, allowed, _, _)) = ALLOWED.iter().find(|(f, _, _, _)| f == rel) {
            allowed_seen.insert(rel.clone(), (found.len(), *allowed));
            continue;
        }
        for line in found {
            offenders.push(format!("{rel}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "internal_error(format!(..)) discards its own context (the caller gets only \
         INTERNAL_ERROR_MESSAGE), and internal_error(e.to_string()) erases the error's type, \
         so a designed refusal routed through it is redacted. Use \
         internal_error_logged(\"<context>\", e), or .map_err(internal_error) to keep a \
         designed refusal. Sites:\n  {}",
        offenders.join("\n  ")
    );
    for (file, allowed, bound, why) in ALLOWED {
        let (found, _) = allowed_seen
            .get(*file)
            .copied()
            .unwrap_or_else(|| panic!("allowlisted file {file} was not scanned"));
        let holds = match bound {
            Bound::Exact => found == *allowed,
            Bound::AtMost => found <= *allowed,
        };
        assert!(
            holds,
            "{file} has {found} internal_error(format!(..)) sites; the ratchet allows {bound:?} \
             {allowed} ({why}). Convert the new site with internal_error_logged, or lower the \
             number."
        );
    }
}

/// The scanner itself: the shapes it must catch and the ones it must skip.
#[test]
fn the_scanner_tells_the_helper_from_the_rmcp_constructor() {
    let caught = "a.map_err(|e| internal_error(format!(\"x: {e}\")))?;\n\
                  b.map_err(|e| {\n    crate::errors::internal_error(\n        format!(\"y: {e}\"),\n    )\n})?;\n\
                  c.map_err(|e| internal_error(&format!(\"w: {e}\")))?;\n\
                  let u = \"https://h/p\"; d.map_err(|e| internal_error(format!(\"v: {e}\")))?;";
    assert_eq!(sites(&strip(caught)), vec![1, 3, 7, 8]);
    let skipped = "McpError::internal_error(format!(\"t\"), None);\n\
                   McpError::internal_error(\n    format!(\"t\"),\n    None,\n);\n\
                   internal_error_logged(\"ctx\", e);\n\
                   .map_err(internal_error)?;\n\
                   log_internal_error(format!(\"z\"));";
    assert!(
        sites(&strip(skipped)).is_empty(),
        "{:?}",
        sites(&strip(skipped))
    );
    // `.to_string()` on the error erases its type (backlog 0bc4636e).
    let stringified = "a.map_err(|e| internal_error(e.to_string()))?;\n\
                       E::Db(_) => internal_error(\n    err.source.to_string(),\n),\n\
                       c.map_err(|e| internal_error(&e.to_string()))?;\n\
                       d.map_err(|e| internal_error(e.message().to_string()))?;\n\
                       f.map_err(|e| internal_error(describe(&e, 2).to_string()))?;";
    assert_eq!(sites(&strip(stringified)), vec![1, 2, 5, 6, 7]);
    let designed = "internal_error(\"no pool\".to_string());\n\
                    internal_error(e);\n\
                    internal_error(e.to_string_lossy());\n\
                    internal_error(e.to_string().len());\n\
                    McpError::internal_error(e.to_string(), None);";
    assert!(
        sites(&strip(designed)).is_empty(),
        "{:?}",
        sites(&strip(designed))
    );
    let commented = "// a.map_err(|e| internal_error(format!(\"x: {e}\")))?;\n\
                     /* internal_error(format!(\"y\")) */";
    assert!(sites(&strip(commented)).is_empty());
}
