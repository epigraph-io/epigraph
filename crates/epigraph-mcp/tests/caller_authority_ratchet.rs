//! Ratchet: a transport-dependent rule asks `CallerAuthority`, never an ad hoc
//! test of the `AuthContext`'s presence (backlog c1fc8d8c).
//!
//! `crate::caller_authority` documents why the `Option<&AuthContext>` a tool
//! receives carries the transport `server.rs::call_tool` decided, and names
//! the rules that depend on it ("over HTTP the caller must own the row; stdio
//! is ungated", "over HTTP a row is attributed to its caller"). Before it,
//! those rules were spelled as `auth.is_some()` / `auth.is_none()` branches
//! spread over seven files, each re-deriving the transport from the token's
//! presence. Two scans keep them from coming back anywhere under `src/`:
//!
//! 1. **No presence test of `auth`**, in any spelling that asks only "is there
//!    a token" (`auth.is_some()`, `auth.as_ref().is_none()`,
//!    `matches!(auth, Some(_))`, `Option::is_some(&auth)`,
//!    `if let Some(_) = auth`, ...), compared with whitespace normalised.
//!    A binding form (`let Some(token) = auth else`) is not matched: it USES
//!    the token, and the sites still spelled that way are the open half of
//!    c1fc8d8c (`caller_authority`'s module doc).
//! 2. **Every direct `require_owner_or_admin(` call is registered**
//!    ([`DIRECT_GATE_CALLS`]). An edit verb's ownership gate goes through
//!    `CallerAuthority::must_own`; a direct call is a gate with its own shape
//!    (`resolve_backlog_item`, supersede's `begin_claim_act`, label dedup's
//!    per-member control), and a new one is reviewed into the register.
//!    Since ownership P1 every one of them holds on both transports. Without
//!    the register, `if let Some(t) = auth { require_owner_or_admin(..) }`
//!    would bring an ad hoc HTTP-only branch back past scan 1.
//!
//! The only exemption from scan 1 is `caller_authority.rs`, whose doc names
//! the pattern it replaced. `auth_owned.is_some()` in `call_tool` is not
//! matched: that is the dispatch gate's own reading of the context before a
//! tool runs, pinned by
//! `http_calls_cannot_reach_a_tool_without_an_auth_context.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Presence tests of `auth`, as [`squeeze`] spells them. Each must start or end at a
/// non-identifier character (see [`forbidden_at`]), so `auth_owned.is_some()`
/// and `Some(_) = authority` do not match.
const FORBIDDEN: &[&str] = &[
    "auth.is_some()",
    "auth.is_none()",
    "auth.as_ref().is_some()",
    "auth.as_ref().is_none()",
    "matches!(auth,Some(_))",
    "matches!(auth,None)",
    "Option::is_some(&auth)",
    "Option::is_none(&auth)",
    "Option::is_some(auth)",
    "Option::is_none(auth)",
    "Some(_)=auth",
    "Some(_)=&auth",
];

/// The reviewed direct callers of `tools::claims::require_owner_or_admin`, as
/// (file under `src/`, number of call lines). Each is a gate that is not an
/// HTTP-only "must own" rule: it holds on every transport (since ownership P1
/// every claim-control gate asks the owner group on stdio as well as HTTP).
/// `caller_authority.rs` is `must_own`'s arm, which every transport takes.
const DIRECT_GATE_CALLS: &[(&str, usize)] = &[
    // `CallerAuthority::must_own`, the owner-group gate of the edit verbs.
    ("caller_authority.rs", 1),
    // `resolve_backlog_item` (twice: the gate, and its re-decision on the
    // write transaction). P1 removed `gate_retirement_label`: the retirement
    // label is gated by `must_own` with every other label.
    ("tools/claims.rs", 2),
    // `claim_control`, each member's gate (Content for a mark, Label for a
    // relabel). P1 removed the retirement-label prediction, which
    // `claim_control`'s Label ask now covers.
    ("tools/label_dedup.rs", 1),
    // `begin_claim_act`: the act's claim and, for a mark, the canonical it is
    // marked onto. P1 removed the un-mark's `LinkRecheck` and
    // `mark_duplicates_onto`'s link re-decision with the operator-link arms
    // they re-ran.
    ("tools/supersede.rs", 2),
    // `flat_workflow_admin`: flat `deprecate_workflow` is a retirement, so it
    // asks for an ADMIN of the workflow claim's owner group on the deprecation's
    // own transaction, on every transport (ownership P1 for workflows).
    ("tools/workflows.rs", 1),
];

fn is_ident(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// Whether `line` (as [`squeeze`] spells it) holds `pat` as a whole token: the
/// character before a pattern that starts with `auth`, and the character after
/// one that ends with `auth`, is not part of an identifier.
fn forbidden_at(line: &str, pat: &str) -> bool {
    line.match_indices(pat).any(|(i, _)| {
        let before = line[..i].chars().next_back();
        let after = line[i + pat.len()..].chars().next();
        !(pat.starts_with("auth") && is_ident(before))
            && !(pat.ends_with("auth") && is_ident(after))
    })
}

/// `line` with every whitespace run removed, except one space between two
/// identifier characters (so `if auth` stays two tokens and
/// `Some(_) = auth else` keeps `auth` whole).
fn squeeze(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut pending_space = false;
    for c in line.chars() {
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && is_ident(out.chars().next_back()) && is_ident(Some(c)) {
            out.push(' ');
        }
        pending_space = false;
        out.push(c);
    }
    out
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
            let squeezed = squeeze(line);
            if FORBIDDEN.iter().any(|f| forbidden_at(&squeezed, f)) {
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

/// Per file under `src/`, the number of non-comment lines that call
/// `require_owner_or_admin(` (the definition excluded).
fn direct_gate_calls(src: &Path) -> BTreeMap<String, usize> {
    let mut files = Vec::new();
    rs_files(src, &mut files);
    let mut found = BTreeMap::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read source");
        let n = text
            .lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with("//"))
            .filter(|l| {
                l.contains("require_owner_or_admin(") && !l.contains("fn require_owner_or_admin(")
            })
            .count();
        if n > 0 {
            let rel = path.strip_prefix(src).unwrap_or(&path);
            found.insert(rel.to_string_lossy().replace('\\', "/"), n);
        }
    }
    found
}

#[test]
fn every_direct_ownership_gate_call_is_registered() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let found = direct_gate_calls(&src);
    let expected: BTreeMap<String, usize> = DIRECT_GATE_CALLS
        .iter()
        .map(|(f, n)| ((*f).to_string(), *n))
        .collect();
    assert_eq!(
        found, expected,
        "a direct `require_owner_or_admin(` call was added, moved or removed. An ownership \
         gate that applies over HTTP only goes through `CallerAuthority::must_own`; a gate that \
         must hold on every transport may call it directly, and is reviewed into \
         DIRECT_GATE_CALLS with the reason"
    );
}

/// Scan 1 catches each spelling it lists and none of the look-alikes, so a
/// later edit to [`forbidden_at`] cannot make it vacuous.
#[test]
fn the_presence_scan_matches_the_spellings_it_names_and_not_their_look_alikes() {
    for hit in [
        "if auth.is_some() && x {",
        "if let Some(_) = auth {",
        "let Some(_) = auth else { return; };",
        "matches!(auth, Some(_))",
        "auth.as_ref().is_none()",
        "Option::is_some(&auth)",
    ] {
        let s = squeeze(hit);
        assert!(
            FORBIDDEN.iter().any(|f| forbidden_at(&s, f)),
            "missed: {hit}"
        );
    }
    for miss in [
        "if auth_owned.is_some() {",
        "if let Some(_) = authority {",
        "let Some(token) = auth else {",
        "auth.is_some_and(crate::auth::is_principal_less)",
        "CallerAuthority::of(auth).is_http()",
    ] {
        let s = squeeze(miss);
        assert!(
            !FORBIDDEN.iter().any(|f| forbidden_at(&s, f)),
            "false positive: {miss}"
        );
    }
}
