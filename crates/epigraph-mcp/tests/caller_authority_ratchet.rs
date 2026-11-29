//! Ratchet: a transport-dependent rule asks `CallerAuthority`, never an ad hoc
//! `auth.is_some()` / `auth.is_none()` (backlog c1fc8d8c).
//!
//! `crate::caller_authority` documents why the `Option<&AuthContext>` a tool
//! receives is the transport `server.rs::call_tool` resolved, and names the
//! rules that depend on it ("over HTTP the caller must own the row; stdio is
//! ungated", "over HTTP a row is attributed to its caller"). Before it, those
//! rules were spelled as `auth.is_some()` / `auth.is_none()` branches spread
//! over seven files, each re-deriving the transport from the token's
//! presence. This scan keeps them from coming back anywhere under `src/`.
//!
//! The only exemption is `caller_authority.rs`, whose doc names the pattern it
//! replaced. `auth_owned.is_some()` in `call_tool` is not matched: that is the
//! dispatch gate's own reading of the context before a tool runs, pinned by
//! `http_calls_cannot_reach_a_tool_without_an_auth_context.rs`.

use std::path::{Path, PathBuf};

const FORBIDDEN: &[&str] = &["auth.is_some()", "auth.is_none()"];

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

/// Every `file:line` under `src/` (minus the exemption) that spells a
/// forbidden transport test.
fn offenders(src: &Path) -> Vec<String> {
    let mut files = Vec::new();
    rs_files(src, &mut files);
    files.sort();
    let mut found = Vec::new();
    for path in files {
        if path.file_name().is_some_and(|n| n == "caller_authority.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read source");
        for (i, line) in text.lines().enumerate() {
            if FORBIDDEN.iter().any(|f| line.contains(f)) {
                found.push(format!(
                    "{}:{}: {}",
                    path.strip_prefix(src).unwrap_or(&path).display(),
                    i + 1,
                    line.trim()
                ));
            }
        }
    }
    found
}

#[test]
fn no_ad_hoc_transport_test_outside_caller_authority() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let found = offenders(&src);
    assert!(
        found.is_empty(),
        "ask `crate::caller_authority::CallerAuthority::of(auth)` (`is_http`, `is_stdio`, \
         `must_own`) instead of testing the AuthContext's presence:\n{}",
        found.join("\n")
    );
}

/// The scan reaches the files the rule lives in: the tool modules (nested
/// under `src/tools`) and `server.rs`. A scan rooted at the wrong directory
/// would pass vacuously.
#[test]
fn the_scan_covers_the_tool_modules_and_the_dispatcher() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&src, &mut files);
    for needed in [
        "server.rs",
        "tools/claims.rs",
        "tools/perspectives.rs",
        "tools/events.rs",
        "tools/label_dedup.rs",
        "tools/viewer.rs",
        "tools/workflow_authority.rs",
    ] {
        assert!(
            files.iter().any(|p| p.ends_with(needed)),
            "the scan no longer reaches src/{needed}"
        );
    }
}
