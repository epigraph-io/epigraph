//! The route layer's scope-check idioms (backlog 8dce2cfd).
//!
//! # Why this file exists
//!
//! A handler in `src/routes/` can check its scope three ways: a
//! `RequireScope*` extractor in its signature
//! (`crate::middleware::bearer`), an inline
//! `crate::middleware::scopes::check_scopes(..)` call, or an inline
//! `auth.has_scope(..)` test. The extractor is the standard: it rejects a
//! wrong-scope request with 403 before any body extractor runs (issue #128),
//! and the handler's signature shows its gate. A fourth spelling, the
//! route-layer `require_scope` middleware, was removed with no caller left.
//!
//! # What it checks
//!
//! * [`the_scope_module_offers_no_route_layer_middleware`] checks that
//!   `scopes.rs` defines no `require_scope` middleware, and that its module
//!   doc names the `RequireScope*` extractors rather than telling a reader to
//!   wrap route groups with a function that no longer exists.
//! * [`inline_check_scopes_calls_do_not_increase`] and
//!   [`inline_has_scope_calls_do_not_increase`] compare the per-file count of
//!   inline `check_scopes(` and `has_scope(` calls under `src/routes/`
//!   (recursive, comments stripped) with [`INLINE_CHECK_SCOPES`] and
//!   [`INLINE_HAS_SCOPE`], exactly and in both directions. A new inline call
//!   fails; so does a removed one until its register entry is lowered, so the
//!   registers can only fall and always say where the inline checks are.
//! * [`route_files_reference_scope_helpers_only_by_call`] closes the
//!   counters' textual escape: both count `name(`, so an aliased import
//!   (`use crate::middleware::check_scopes as cs;`) or a function value
//!   (`.filter(AuthContext::has_scope)`, `.and_then(check_scopes)`) would add
//!   a gate the registers never see. Under `src/routes/`, every mention of
//!   either name must be a call or the last segment of an un-aliased `use`
//!   statement; the other mentions are an exact register
//!   ([`NON_CALL_SCOPE_MENTIONS`]: today a local variable that happens to be
//!   called `has_scope`).
//! * [`scope_helpers_are_not_mentioned_outside_routes_and_middleware`]
//!   closes the other escape: the route registers only read `src/routes/`, so
//!   a helper in, say, `src/services/` wrapping `auth.has_scope(..)` and called
//!   from a handler would gate a route uncounted. Outside `src/routes/` and
//!   `src/middleware/`, no file under `src/` may mention either name at all
//!   (zero today). `src/middleware/` is exempt because it is the guard layer:
//!   the extractors, `check_scopes` itself and the per-row guards live there,
//!   so a new helper added THERE still escapes; review it as a guard.
//! * [`the_inline_scope_scanner_is_not_vacuous`] is the calibration: the
//!   counter sees two calls on one line, ignores a call quoted in a comment,
//!   a declaration and a longer identifier; the mention classifier refuses an
//!   alias and a function value but admits a call and a `use` item; and the
//!   walker reaches the whole routes tree.
//!
//! # What it does not do
//!
//! It converts nothing. Moving an inline check onto an extractor changes the
//! response (an absent `AuthContext` is a 401 from the extractor, and a scope
//! refusal moves ahead of body parsing), so each conversion is its own change
//! with its own test. Not every `has_scope(` is convertible either: an admin
//! bypass (`auth.has_scope("claims:admin") || is_author`) or an any-of gate
//! (`evidence:write` or `evidence:submit`) has no single-scope extractor. Such
//! a call is still counted, so adding one means raising its file's entry in the
//! same diff, where a reviewer sees it.
//!
//! It reads only this crate. Another crate's scope checks (the MCP server's
//! tool gates, for one) are outside it.

mod lint_text;

use lint_text::strip_comments;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Inline `check_scopes(` calls per file under `src/routes/` (path relative to
/// `src/routes/`). Lower an entry when a call is removed; remove the entry at 0.
/// Baseline at introduction: 85 calls in 35 files.
const INLINE_CHECK_SCOPES: &[(&str, usize)] = &[
    ("admin.rs", 2),
    ("agent_keys.rs", 3),
    ("agent_prompt_history.rs", 2),
    ("agents.rs", 4),
    ("audit.rs", 1),
    ("bba_retract.rs", 2),
    ("challenge.rs", 2),
    ("claim_visibility.rs", 1),
    ("claims.rs", 4),
    ("clusters.rs", 1),
    ("computation.rs", 1),
    ("conflicts.rs", 1),
    ("conventions.rs", 2),
    ("countersign.rs", 1),
    ("cross_source.rs", 3),
    ("crud.rs", 12),
    ("edges.rs", 5),
    ("experiment_loop.rs", 2),
    ("experiments.rs", 1),
    ("groups.rs", 1),
    ("mcp_twins.rs", 1),
    ("papers.rs", 1),
    ("policies.rs", 1),
    ("privatization.rs", 2),
    ("provenance.rs", 1),
    ("reasoning.rs", 1),
    ("recall_events.rs", 1),
    ("revoke_signature.rs", 1),
    ("structural.rs", 2),
    ("tasks.rs", 6),
    ("team_groups.rs", 1),
    ("versioning.rs", 3),
    ("webhooks.rs", 1),
    ("workflows.rs", 10),
];

/// Inline `has_scope(` calls per file under `src/routes/`, counted per
/// occurrence (`crud.rs` has two on one line). Baseline at introduction: 14
/// calls in 7 files.
const INLINE_HAS_SCOPE: &[(&str, usize)] = &[
    ("agent_keys.rs", 1),
    ("agents.rs", 3),
    ("bba_retract.rs", 2),
    // 2 -> 0, key removed (ownership P1): `patch_claim` and `update_labels`
    // decide the audited admin path from the owner-group grant
    // (`scopes::ClaimControlGrant::takes_admin_path`), so the `claims:admin`
    // check lives in `middleware/scopes.rs`.
    ("crud.rs", 4),
    ("webhooks.rs", 1),
    ("workflows.rs", 1),
];

/// Mentions of `check_scopes` / `has_scope` under `src/routes/` that are neither
/// a call nor the tail of an un-aliased `use` path, per `(file, name)`. These
/// are not scope checks; the register exists so that a NEW non-call mention (an
/// alias or a function value, which the call counters cannot see) fails.
const NON_CALL_SCOPE_MENTIONS: &[(&str, &str, usize)] = &[
    // `let has_scope: (bool,) = ..` and `has_scope.0`: a query result, not
    // `AuthContext::has_scope`.
    ("hypothesis.rs", "has_scope", 2),
];

fn scopes_rs_raw() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/middleware/scopes.rs");
    std::fs::read_to_string(path).expect("read src/middleware/scopes.rs")
}

/// The module's `//!` doc block, read from RAW source (it is a comment, so a
/// stripped read would see nothing).
fn module_doc(raw: &str) -> String {
    raw.lines()
        .take_while(|l| l.trim_start().starts_with("//!") || l.trim().is_empty())
        .filter(|l| l.trim_start().starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_scope_module_offers_no_route_layer_middleware() {
    let raw = scopes_rs_raw();
    assert!(
        !raw.contains("fn require_scope("),
        "src/middleware/scopes.rs defines `require_scope`, a route-layer scope \
         middleware. It had no caller, and the standard is a `RequireScope*` \
         extractor in the handler's signature (middleware/bearer.rs)."
    );
    let doc = module_doc(&raw);
    assert!(
        !doc.contains("`require_scope`"),
        "the scopes.rs module doc still tells a reader to use `require_scope`:\n{doc}"
    );
    assert!(
        doc.contains("RequireScope"),
        "the scopes.rs module doc must name the `RequireScope*` extractors as the \
         standard scope gate:\n{doc}"
    );
}

fn routes_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes")
}

/// Every `.rs` file under `dir`, recursively, as `(path relative to root with
/// '/' separators, comment-stripped source)`, sorted.
fn rust_files_under(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read routes dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .expect("under root")
                .components()
                .map(|c| c.as_os_str().to_str().expect("utf-8 path").to_string())
                .collect::<Vec<_>>()
                .join("/");
            let body = strip_comments(&std::fs::read_to_string(&path).expect("read route file"));
            out.push((rel, body));
        }
    }
    out.sort();
    out
}

fn route_files() -> Vec<(String, String)> {
    let out = rust_files_under(&routes_dir());
    assert!(
        out.len() > 40,
        "expected src/routes/ to hold the whole HTTP surface, found {} files: the \
         lint is probably looking in the wrong place and would pass vacuously",
        out.len()
    );
    out
}

/// Occurrences of the call `name(` in `src`: not preceded by an identifier
/// byte (so `recheck_scopes(` is not `check_scopes(`) and not a declaration
/// (`fn has_scope(`).
fn count_calls(src: &str, name: &str) -> usize {
    let needle = format!("{name}(");
    src.match_indices(&needle)
        .filter(|(at, _)| {
            let before = &src[..*at];
            let ident_byte = before
                .bytes()
                .next_back()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
            !ident_byte && !before.trim_end().ends_with("fn")
        })
        .count()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Mentions of the identifier `name` in `src` (whole identifier, not part of a
/// longer one) that are neither a call spelled exactly as the counters see it
/// (`name(`) nor an un-aliased item of a `use` statement (followed by `;`, `,`
/// or `}`). An aliased import (`name as x`), a function value (`.map(name)`,
/// `Type::name)`) and a call with a space before `(` are such mentions, and so
/// is an unrelated local of the same name, which is why the caller compares
/// against a register rather than zero.
///
/// "In a `use` statement" means the text since the last `;` or `}` starts with
/// `use`. A nested use list (`use a::{b::{c}, name}`) or an attribute before
/// the `use` defeats that, which fails safe: the mention is reported.
fn count_non_call_mentions(src: &str, name: &str) -> usize {
    src.match_indices(name)
        .filter(|(at, _)| {
            let before = &src[..*at];
            let after = &src[*at + name.len()..];
            if before.bytes().next_back().is_some_and(is_ident_byte)
                || after.bytes().next().is_some_and(is_ident_byte)
            {
                return false; // part of a longer identifier
            }
            if after.starts_with('(') {
                return false; // a call (or a declaration), counted elsewhere
            }
            let stmt = before[before.rfind([';', '}']).map_or(0, |i| i + 1)..].trim_start();
            let in_use = ["use ", "pub use ", "pub(crate) use "]
                .iter()
                .any(|kw| stmt.starts_with(kw));
            let rest = after.trim_start();
            let use_item =
                in_use && (rest.starts_with(';') || rest.starts_with(',') || rest.starts_with('}'));
            !use_item
        })
        .count()
}

fn measure(name: &str) -> BTreeMap<String, usize> {
    route_files()
        .into_iter()
        .filter_map(|(file, body)| {
            let n = count_calls(&body, name);
            (n > 0).then_some((file, n))
        })
        .collect()
}

fn expected(list: &[(&str, usize)]) -> BTreeMap<String, usize> {
    list.iter().map(|(f, n)| ((*f).to_string(), *n)).collect()
}

/// The per-file delta, plus the measured register to paste when lowering it.
fn diff_report(actual: &BTreeMap<String, usize>, want: &BTreeMap<String, usize>) -> String {
    let mut lines = Vec::new();
    let mut files: Vec<&String> = actual.keys().chain(want.keys()).collect();
    files.sort();
    files.dedup();
    for f in files {
        let a = actual.get(f).copied().unwrap_or(0);
        let w = want.get(f).copied().unwrap_or(0);
        if a != w {
            let verdict = if a > w {
                "REGRESSION"
            } else {
                "improved: lower the entry"
            };
            lines.push(format!("  {f}: expected {w}, found {a}  [{verdict}]"));
        }
    }
    let total: usize = actual.values().sum();
    lines.push(format!("measured (total {total}):"));
    for (f, n) in actual {
        lines.push(format!("    (\"{f}\", {n}),"));
    }
    lines.join("\n")
}

const FIX: &str = "An increase: gate the handler with a `RequireScope*` extractor \
     (crate::middleware::bearer; add one with `require_scope_extractor!` if the scope has \
     none) instead of an inline check. If the check cannot be an extractor (a per-row admin \
     bypass, an any-of gate, a check after the body is read), raise this file's entry in the \
     same diff and say why there. A decrease: lower the entry (remove it at 0).";

#[test]
fn inline_check_scopes_calls_do_not_increase() {
    let actual = measure("check_scopes");
    let want = expected(INLINE_CHECK_SCOPES);
    assert_eq!(
        actual,
        want,
        "\n\nInline check_scopes( ratchet (INLINE_CHECK_SCOPES) moved:\n{}\n\n{FIX}\n",
        diff_report(&actual, &want)
    );
}

#[test]
fn inline_has_scope_calls_do_not_increase() {
    let actual = measure("has_scope");
    let want = expected(INLINE_HAS_SCOPE);
    assert_eq!(
        actual,
        want,
        "\n\nInline has_scope( ratchet (INLINE_HAS_SCOPE) moved:\n{}\n\n{FIX}\n",
        diff_report(&actual, &want)
    );
}

#[test]
fn route_files_reference_scope_helpers_only_by_call() {
    let mut actual = BTreeMap::new();
    for (file, body) in route_files() {
        for name in ["check_scopes", "has_scope"] {
            let n = count_non_call_mentions(&body, name);
            if n > 0 {
                actual.insert(format!("{file} {name}"), n);
            }
        }
    }
    let want: BTreeMap<String, usize> = NON_CALL_SCOPE_MENTIONS
        .iter()
        .map(|(f, name, n)| (format!("{f} {name}"), *n))
        .collect();
    assert_eq!(
        actual,
        want,
        "\n\nA route file mentions `check_scopes` or `has_scope` other than by calling \
         it (register NON_CALL_SCOPE_MENTIONS):\n{}\n\nAn aliased import \
         (`check_scopes as x`) or a function value (`.filter(AuthContext::has_scope)`) \
         adds a scope gate that the inline-call registers cannot count. Call the helper \
         by its own name, or better, gate the handler with a `RequireScope*` extractor. \
         If the mention is not a scope check at all (an unrelated local), add it to the \
         register with a comment saying what it is.\n",
        diff_report(&actual, &want)
    );
}

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Mentions of `name` as a whole identifier in `src` (any use: call, path,
/// import, local).
fn count_mentions(src: &str, name: &str) -> usize {
    src.match_indices(name)
        .filter(|(at, _)| {
            !src[..*at].bytes().next_back().is_some_and(is_ident_byte)
                && !src[*at + name.len()..]
                    .bytes()
                    .next()
                    .is_some_and(is_ident_byte)
        })
        .count()
}

#[test]
fn scope_helpers_are_not_mentioned_outside_routes_and_middleware() {
    let files: Vec<(String, String)> = rust_files_under(&src_dir())
        .into_iter()
        .filter(|(f, _)| !f.starts_with("routes/") && !f.starts_with("middleware/"))
        .collect();
    assert!(
        files.iter().any(|(f, _)| f == "lib.rs")
            && files.iter().any(|(f, _)| f.starts_with("services/")),
        "the src/ walk outside routes/ and middleware/ missed lib.rs or services/: \
         it would pass vacuously"
    );
    let mut found = Vec::new();
    for (file, body) in &files {
        for name in ["check_scopes", "has_scope"] {
            let n = count_mentions(body, name);
            if n > 0 {
                found.push(format!("  {file}: {n} mention(s) of `{name}`"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "\n\nA scope check outside src/routes/ and src/middleware/:\n{}\n\nA helper \
         there that wraps `check_scopes` or `has_scope` and is called from a handler \
         gates a route without moving the inline-call registers. Gate the handler with \
         a `RequireScope*` extractor, or make the check inline in the route file and \
         raise its register entry.\n",
        found.join("\n")
    );
}

#[test]
fn the_inline_scope_scanner_is_not_vacuous() {
    let src = strip_comments(
        "fn has_scope(&self, s: &str) -> bool { true }\n\
         // check_scopes(&auth, &[\"claims:write\"])?; quoted in a comment\n\
         /* auth.has_scope(\"claims:admin\") in a block comment */\n\
         if !auth.has_scope(\"evidence:write\") && !auth.has_scope(\"evidence:submit\") {}\n\
         crate::middleware::scopes::check_scopes(&auth, &[\"claims:write\"])?;\n\
         recheck_scopes(&auth);\n",
    );
    assert_eq!(
        count_calls(&src, "has_scope"),
        2,
        "two calls on one line, no decl"
    );
    assert_eq!(
        count_calls(&src, "check_scopes"),
        1,
        "one call; comment and longer ident ignored"
    );

    // The mention classifier: calls and `use` tails pass; an alias, a path-form
    // function value and a bare-name function value are each one mention; a
    // longer identifier is not the name.
    let admitted = "use crate::middleware::scopes::check_scopes;\n\
         use crate::middleware::{check_scopes, other};\n\
         use crate::middleware::{other, check_scopes};\n\
         fn f() { check_scopes(&auth, &[\"x\"])?; }\n\
         if auth.has_scope(\"y\") {}\n\
         let has_scoped = 1; recheck_scopes(&auth);\n";
    assert_eq!(count_non_call_mentions(admitted, "check_scopes"), 0);
    assert_eq!(count_non_call_mentions(admitted, "has_scope"), 0);
    assert_eq!(
        count_non_call_mentions("use crate::middleware::check_scopes as cs;", "check_scopes"),
        1,
        "an aliased import"
    );
    assert_eq!(
        count_non_call_mentions(
            "use crate::middleware::{check_scopes as cs};",
            "check_scopes"
        ),
        1,
        "an aliased import in a use list"
    );
    assert_eq!(
        count_non_call_mentions("v.iter().filter(AuthContext::has_scope)", "has_scope"),
        1,
        "a path-form function value"
    );
    assert_eq!(
        count_non_call_mentions("r.and_then(check_scopes)", "check_scopes"),
        1,
        "a bare-name function value"
    );
    assert_eq!(
        count_non_call_mentions("f(a, check_scopes, b);", "check_scopes"),
        1,
        "a function value in an argument list, which looks like a use-list item"
    );
    assert_eq!(
        count_non_call_mentions("if auth.has_scope (\"y\") {}", "has_scope"),
        1,
        "a call the `name(` counter cannot see"
    );

    assert_eq!(
        count_mentions(
            "a.has_scope(\"x\"); use m::check_scopes as cs; has_scoped; my_has_scope",
            "has_scope"
        ),
        1
    );
    assert_eq!(
        count_mentions("use m::check_scopes as cs; f(check_scopes)", "check_scopes"),
        2
    );

    // The walker recurses and keys nested files by their relative path.
    let tmp = std::env::temp_dir().join(format!("inline-scope-ratchet-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("nested")).expect("mkdir");
    std::fs::write(tmp.join("top.rs"), "check_scopes(a, b);").expect("write");
    std::fs::write(tmp.join("nested/inner.rs"), "x.has_scope(\"s\");").expect("write");
    std::fs::write(tmp.join("nested/skip.js"), "has_scope(\"s\");").expect("write");
    let files: Vec<String> = rust_files_under(&tmp).into_iter().map(|(f, _)| f).collect();
    std::fs::remove_dir_all(&tmp).ok();
    assert_eq!(
        files,
        vec!["nested/inner.rs".to_string(), "top.rs".to_string()]
    );

    // On the real tree, both registers are non-empty: a scanner that found
    // nothing would let both ratchets pass against empty registers.
    assert!(measure("check_scopes").values().sum::<usize>() > 50);
    assert!(measure("has_scope").values().sum::<usize>() > 5);
}
