//! Source ratchet: no hand-built `McpError { .., data: None }` in this crate
//! (backlog 63e7fa8d).
//!
//! A tool error tells a client WHAT KIND of failure it is in
//! `data: {kind, code}` (`crate::errors::McpErrorKind`). The helpers in
//! `errors.rs` (`invalid_params`, `denied`, `refused`, `mcp_error`,
//! `internal_error*`, ...) set it; a struct literal with `data: None` is an
//! error that names no kind, so a client is back to parsing the message
//! prefix. `errors::with_kind` can classify such an error, but only from its
//! code and message, so a site that knows better (a state conflict, an
//! ownership denial sent as `INVALID_PARAMS`) must say so through a helper.
//!
//! The scan drops `//` and `/* */` comments (`lint_text::strip_comments`), so
//! a doc comment may name the pattern. It sees only the literal field
//! `data: None`; rmcp's two-argument constructors
//! (`McpError::invalid_request(msg, None)`) are not matched; their kind is
//! `errors::with_kind`'s.

mod lint_text;

use std::path::{Path, PathBuf};

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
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

/// The 1-based lines of `text` holding the field `data: None`.
fn sites(text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| {
            l.split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|w| w[0] == "data:" && w[1].starts_with("None"))
        })
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn the_scan_sees_the_shape_it_refuses() {
    let literal =
        "McpError {\n    code: ErrorCode::INVALID_REQUEST,\n    message: m,\n    data: None,\n}";
    assert_eq!(sites(literal), vec![4]);
    assert!(sites("let d = data.take();\nmatch d { None => {} }").is_empty());
    assert!(
        sites(&lint_text::strip_comments("// data: None in a comment\n")).is_empty(),
        "a comment may name the pattern"
    );
}

#[test]
fn no_mcp_error_is_built_without_its_kind() {
    let root = src();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();
    assert!(
        files.len() > 50,
        "the scan found only {} files",
        files.len()
    );
    let mut offenders = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = lint_text::strip_comments(&std::fs::read_to_string(path).expect("read source"));
        for line in sites(&text) {
            offenders.push(format!("{rel}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "an McpError built with `data: None` names no error kind (backlog 63e7fa8d). Build \
         it with a crate::errors helper (invalid_params, denied, refused, mcp_error, \
         internal_error_text, ...), which sets data: {{kind, code}}. Sites:\n  {}",
        offenders.join("\n  ")
    );
}
