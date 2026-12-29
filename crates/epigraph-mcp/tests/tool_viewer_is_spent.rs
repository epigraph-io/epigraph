//! Source lint: an MCP tool function that takes a `&Viewer` and runs SQL must
//! actually spend it.
//!
//! # The gap this closes
//!
//! `epigraph-db/tests/visibility_lint.rs` enforces exactly this property — and
//! scans `crates/epigraph-db/src/repos/` only. That was the whole SQL surface
//! when it was written. It is not any more: PR-09 leaves 37 `sqlx::` sites
//! under `crates/epigraph-mcp/src/tools/` (see
//! `no_inline_sql_in_tools.rs`'s ratchet), and twelve of them are the
//! visibility predicates in `recall.rs`.
//!
//! Those twelve were protected by **nothing**. Walk the three controls:
//!
//! * `Viewer::splice`'s missing-marker panic cannot fire — `recall.rs` uses
//!   `sqlx::query!`, which needs a compile-time literal of fixed arity and so
//!   cannot be spliced. The predicates are hand-written in the static
//!   three-bind form instead.
//! * `visibility_lint.rs` never looks at this directory.
//! * `no_inline_sql_in_tools.rs` counts sites; a site with its predicate
//!   deleted counts the same as one with it.
//!
//! `fetch_batched_context` is the reason that matters. It is, by its own doc,
//! "the single largest fail-open the MCP surface had": ten statements, four of
//! which select `c.content` directly. It now takes a `&Viewer` and spends it
//! entirely through hand-written text — which is exactly the shape the splice
//! mechanism exists to prevent, a read that holds a viewer and can silently
//! stop using it. Add an eleventh enrichment statement, or refactor one and
//! drop its three-bind clause, and every gate in the tree stays green while a
//! `recall_with_context` caller starts receiving private sibling-paragraph and
//! atom content verbatim.
//!
//! # Why a sibling rather than widening `visibility_lint.rs`'s scan root
//!
//! Two allowlists that are reviewed for different reasons should not share one
//! constant. `visibility_lint.rs`'s exemptions are corpus-wide maintenance
//! enumerators and write paths; this file's are write-path helpers and test
//! modules. Merging them would mean a reviewer of one has to reason about the
//! other, and `EXPECTED_EXEMPTIONS` is asserted as an exact set precisely so
//! that a new entry is a visible, reviewable diff.
//!
//! The detector is deliberately identical: `.splice(` or the literal
//! `visibility = 'public'` (the static three-bind spelling `visibility.rs`'s
//! module doc names as the accepted macro-site equivalent), or an explicit
//! `VISIBILITY-EXEMPT:` reason. `group_bind()` is NOT accepted, for the reason
//! `visibility_lint.rs` gives: binding an array proves a parameter was
//! supplied, not that the SQL reads it.

//!
//! # Since backlog ada8ee55: which statement, not only whether
//!
//! Spending the viewer once is not enough: a fn can spend it on a count while
//! the read whose rows it returns runs without it, and every check above
//! passes. [`REVIEWED_CALLS`] closes that the way
//! `epigraph-api/tests/viewer_spend_lint.rs` does for the routes: every
//! database call in a viewer-holding tool fn whose arguments and statement do
//! not spend the viewer is named, with a reason class, as an exact register.
//! The scanner is shared with `epigraph-db/tests/visibility_lint.rs`, which
//! keeps the same register for the repo layer (`viewer_calls/mod.rs`).

use std::path::{Path, PathBuf};

/// Every viewer-taking fn under `src/tools/` that runs SQL and carries a
/// `VISIBILITY-EXEMPT:` reason, as measured on **2026-09-03**.
///
/// Asserted as an exact set, not counted. A NEW exemption is then a diff that
/// names the function, which is the point: an exemption appearing on a READ
/// path is almost always a leak being annotated instead of fixed.
const EXPECTED_EXEMPTIONS: &[(&str, &str)] = &[
    // (`recall.rs::compute_corpus_scope` left this set with backlog 408e1f7a:
    // its `claim_themes` count is now scoped through the theme's members, the
    // static predicate over `claims`, so no row it counts is exempt. `papers`
    // had left the site's exemption earlier, with migration 246.)
    // (`workflow_hierarchical.rs::do_report_hierarchical_outcome_as` left this
    // set with backlog c34a0643: its `workflows` counter read-modify-write
    // moved to `WorkflowRepository::record_hierarchical_outcome`, which
    // splices the viewer, so the tool runs no inline SQL to exempt.)
];

// Four sites that were NOT exempted, recorded because the alternative was
// tempting and wrong.
//
// `ds.rs::submit_ds_evidence`, `ds_auto.rs::auto_wire_ds_update`,
// `link_epistemic.rs::do_link_epistemic` and `workflows.rs::deprecate_workflow`
// each ran a `SELECT <scalar> FROM claims WHERE id = $1` keyed on a
// caller-supplied uuid — a per-id oracle for belief value, authorship or
// label membership, not a bulk read. They sit on write paths, and locked
// decision Q6 assigns write-path authorisation to PR-16, so "annotate and
// defer" had a defensible-sounding case. It was refused: these are READ
// authorisation sites that happen to be reached from a write path, the
// predicate is one line each, and an exemption whose real reason is "we did
// not get to it" is the failure mode `the_exemption_set_is_exactly_what_was_reviewed`
// exists to catch. All four are filtered. What PR-16 still owns is the
// *write* half — whether a viewer who cannot read a claim may write against
// it — which none of these four decides.
const EXEMPT_MARKER: &str = "VISIBILITY-EXEMPT:";

/// The two ways a body can legitimately spend its viewer. Same list, same
/// order, same reasoning as `visibility_lint.rs::SPENT_MARKERS`.
const SPENT_MARKERS: &[&str] = &[".splice(", "visibility = 'public'"];

/// Does `body` spend its viewer?
///
/// Each marker is matched only where it can take effect, through
/// [`spend_views`]: the method-call marker (`.splice(`) against the body's
/// CODE — Rust comments removed and string contents blanked — and the SQL-text
/// marker (`visibility = 'public'`) against its LIVE SQL — Rust comments
/// removed, string contents kept minus their own `--` / `/* */` comments. So a
/// commented-out call, a log line naming the method, and a predicate commented
/// out of the statement all fail to count.
///
/// Only the spend side is stripped. [`EXEMPT_MARKER`] is read from the raw body
/// on purpose: `VISIBILITY-EXEMPT:` is a comment convention, and stripping it
/// would turn a reviewed exemption into an offender.
fn spends_viewer(body: &str) -> bool {
    let (code, live_sql) = spend_views(body);
    SPENT_MARKERS.iter().any(|m| {
        let is_call = m.starts_with('.') && m.ends_with('(');
        let view = if is_call { &code } else { &live_sql };
        view.contains(m)
    })
}

/// The two texts a SPEND check reads, returned as `(code, live_sql)`.
///
/// A copy of `epigraph-db/tests/lint_text/mod.rs::spend_views`, with a
/// byte-identical body. It lives in this file rather than in this crate's
/// `lint_text` module because `tool_viewer_coverage.rs` also compiles that
/// module and has no spend check, so it would be dead code there.
///
///
/// * **`code`** — Rust comments removed and string-literal CONTENTS blanked,
///   the quotes kept. A method-call marker (`.splice(`, `.splice_write(`)
///   counts only here: written inside a string — a log line, an error
///   message — it calls nothing.
/// * **`live_sql`** — Rust comments removed, string-literal contents kept minus
///   the comments of the SQL they carry: `--` up to the end of its line (a real
///   newline or a `\n` escape) and `/* */` spans. A SQL-text marker
///   (`visibility = 'public'`) counts only here: a predicate commented out of
///   the statement is not one the database evaluates.
///
/// One pass over the RAW source, with the comment and char-literal rules of
/// `lint_text::strip_comments`. It does not run on that function's output,
/// because that output drops the byte after each `\` escape — the byte that
/// tells `\n` (an SQL newline) from any other escape.
///
/// Limits, stated so a green run is not read as more than it is:
///
/// * A `--` inside a SQL quoted literal (`'--'`) is read as a comment. That
///   over-strips: it can only hide a marker and report a function as unspent,
///   a loud failure.
/// * An SQL comment is ended at the close of its Rust string. Where one
///   statement is assembled from several literals with no newline between
///   them, a comment that runs on into the next literal is not followed.
/// * Raw strings are read with ordinary-string rules, as `strip_comments`
///   reads them. The `"` pairs of sqlx `AS "col!"` overrides inside an
///   `r#"…"#` statement keep the state in sync at the literal's end; the
///   override name between them is read as code, in both views alike.
///
/// The `VISIBILITY-EXEMPT:` marker reads neither view: it is a comment
/// convention by design and is read from the raw body.
fn spend_views(src: &str) -> (String, String) {
    let b = src.as_bytes();
    let mut code = String::with_capacity(b.len());
    let mut sql = String::with_capacity(b.len());
    let mut i = 0;
    let (mut in_line, mut in_block, mut in_str) = (false, false, false);
    let (mut sql_line, mut sql_block) = (false, false);
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if in_line {
            if c == b'\n' {
                in_line = false;
                code.push('\n');
                sql.push('\n');
            }
        } else if in_block {
            if c == b'*' && next == Some(b'/') {
                in_block = false;
                i += 1;
            }
        } else if in_str {
            if c == b'\\' {
                // An escape is never a delimiter. `\n` is an SQL newline, so it
                // ends an SQL line comment; `\` + a real newline is a Rust line
                // continuation, which removes the newline, so it does not.
                if sql_line && next == Some(b'n') {
                    sql_line = false;
                }
                if !sql_line && !sql_block {
                    sql.push('\\');
                    if let Some(n) = next {
                        sql.push(n as char);
                    }
                }
                i += 2;
                continue;
            }
            if c == b'"' {
                (in_str, sql_line, sql_block) = (false, false, false);
                code.push('"');
                sql.push('"');
            } else if sql_line {
                if c == b'\n' {
                    sql_line = false;
                    sql.push('\n');
                }
            } else if sql_block {
                if c == b'*' && next == Some(b'/') {
                    sql_block = false;
                    i += 1;
                }
            } else if c == b'-' && next == Some(b'-') {
                sql_line = true;
                i += 1;
            } else if c == b'/' && next == Some(b'*') {
                sql_block = true;
                i += 1;
            } else {
                sql.push(c as char);
            }
        } else if c == b'/' && next == Some(b'/') {
            in_line = true;
            i += 1;
        } else if c == b'/' && next == Some(b'*') {
            in_block = true;
            i += 1;
        } else if c == b'\'' {
            // The char-literal SHAPE rule of `strip_comments`, for the same
            // reason: a lifetime tick must not open a string, and the contents
            // of `'"'` must not either.
            let close = if next == Some(b'\\') {
                (i + 2..(i + 14).min(b.len())).find(|&k| b[k] == b'\'')
            } else if b.get(i + 2) == Some(&b'\'') {
                Some(i + 2)
            } else {
                None
            };
            let end = close.unwrap_or(i);
            for &x in &b[i..=end] {
                code.push(x as char);
                sql.push(x as char);
            }
            i = end;
        } else {
            if c == b'"' {
                in_str = true;
            }
            code.push(c as char);
            sql.push(c as char);
        }
        i += 1;
    }
    (code, sql)
}

/// One line per viewer-taking fn that runs SQL, does not spend its viewer and
/// carries no `VISIBILITY-EXEMPT:` reason — the verdict
/// [`every_viewer_taking_tool_fn_that_runs_sql_spends_the_viewer`] asserts empty.
fn unspent_offenders(fns: &[ViewerFn]) -> Vec<String> {
    let mut offenders = Vec::new();
    for f in fns {
        if !f.body.contains("sqlx::query") && !f.body.contains("sqlx::raw_sql") {
            // Delegating wrapper: its callee is subject to this lint or to
            // `visibility_lint.rs`.
            continue;
        }
        let spends = spends_viewer(&f.body);
        let exempt = f.body.contains(EXEMPT_MARKER);
        if !spends && !exempt {
            offenders.push(format!("  {}:{} — {}", f.file, f.line, f.name));
        }
    }
    offenders
}

fn tools_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tools")
}

fn tool_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(tools_dir()).expect("read tools dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 file name")
            .to_string();
        out.push((
            name,
            std::fs::read_to_string(&path).expect("read tool file"),
        ));
    }
    out.sort();
    assert!(
        out.len() > 30,
        "expected the tools directory to hold the whole MCP tool surface, \
         found {} files — the lint is looking in the wrong place and would \
         pass vacuously",
        out.len()
    );
    out
}

/// The balanced region starting at `src[start]`, which must be `open`.
///
/// Skips string literals (normal and raw), char literals and line comments, so
/// braces or parens inside SQL text cannot unbalance the count. Ported from
/// `visibility_lint.rs::balanced`; the two must behave identically or the two
/// halves of one property are measured by two different parsers.
fn balanced(src: &str, start: usize, open: u8, close: u8) -> &str {
    let b = src.as_bytes();
    debug_assert_eq!(b[start], open);
    let n = src.len();
    let mut j = start;
    let mut depth = 0usize;
    while j < n {
        if b[j] == b'r' && j + 1 < n && (b[j + 1] == b'#' || b[j + 1] == b'"') {
            let mut k = j + 1;
            let mut hashes = 0usize;
            while k < n && b[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < n && b[k] == b'"' {
                let mut term = String::from('"');
                for _ in 0..hashes {
                    term.push('#');
                }
                j = match src[k + 1..].find(&term) {
                    Some(e) => k + 1 + e + term.len(),
                    None => n,
                };
                continue;
            }
        }
        match b[j] {
            b'"' => {
                let mut k = j + 1;
                while k < n {
                    if b[k] == b'\\' {
                        k += 2;
                        continue;
                    }
                    if b[k] == b'"' {
                        break;
                    }
                    k += 1;
                }
                j = k + 1;
                continue;
            }
            b'\'' if j + 2 < n && b[j + 2] == b'\'' => {
                j += 3;
                continue;
            }
            b'/' if j + 1 < n && b[j + 1] == b'/' => {
                j = src[j..].find('\n').map_or(n, |e| j + e + 1);
                continue;
            }
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    let mut e = j + 1;
                    while e < n && !src.is_char_boundary(e) {
                        e += 1;
                    }
                    return &src[start..e];
                }
            }
            _ => {}
        }
        j += 1;
    }
    &src[start..]
}

struct ViewerFn {
    file: String,
    line: usize,
    name: String,
    body: String,
}

/// Tool modules that moved to the service crate and are re-exported from
/// `src/tools/` (`tools::ds_auto` is `pub use epigraph_service::ds_auto::*`,
/// backlog 9a826a1a), keyed `epigraph-service/src/<name>.rs` as
/// [`root_files`] keys them. The fn-level check reads them as it read them
/// under `src/tools/`, so the move does not take their SQL out of this lint.
// `ingest.rs`: `tools::ingestion`'s twin cores (backlog 22c9321e);
// `claims_read.rs` and `key_binding.rs`: `tools::claims`' twin cores and the
// signature binder `verify_claim_report` runs, and `alternative_sets.rs`:
// `tools::alternative_sets`' core (backlog 36c354e5); `recall.rs`, `lens.rs`
// and `themes.rs`: `tools::memory`'s recall core with the audit write, the
// read-lens checks and the theme selector it runs (backlog 6c79d2df);
// `recall_context.rs`: `tools::recall`'s `recall_with_context` core with its
// batched context read (backlog e4437f4d); `ingest_walk.rs` and
// `ingest_authors.rs`: `tools::ingestion`'s document walk and its author
// resolution (backlog 15f37caf); `ingest_request.rs`: its request, preflight
// and waited or queued answer (backlog fff61b9e); `rulings_docket/read.rs` and
// `rulings_docket/record.rs`: the Rulings Docket cores `tools::docket` and the
// API's docket routes share (backlog 3ed8be55).
const MOVED_TOOL_MODULES: &[&str] = &[
    "ds_auto.rs",
    "ingest.rs",
    "claims_read.rs",
    "key_binding.rs",
    "alternative_sets.rs",
    "recall.rs",
    "lens.rs",
    "themes.rs",
    "recall_context.rs",
    "ingest_walk.rs",
    "ingest_authors.rs",
    "ingest_request.rs",
    "ingest_author_nodes.rs",
    "rulings_docket/read.rs",
    "rulings_docket/record.rs",
];

fn moved_tool_files() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/src");
    MOVED_TOOL_MODULES
        .iter()
        .map(|name| {
            let path = dir.join(name);
            let src = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            (format!("epigraph-service/src/{name}"), src)
        })
        .collect()
}

/// Every `fn` under `src/tools/`, or in a [`MOVED_TOOL_MODULES`] file, whose
/// parameter list mentions `Viewer`.
fn viewer_taking_fns() -> Vec<ViewerFn> {
    tool_files()
        .into_iter()
        .chain(moved_tool_files())
        .flat_map(|(file, src)| viewer_taking_fns_in(&file, &src))
        .collect()
}

/// [`viewer_taking_fns`] over ONE source string, so the verdict can be
/// exercised on synthetic sources that do not exist under `src/tools/`.
fn viewer_taking_fns_in(file: &str, src: &str) -> Vec<ViewerFn> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = src[from..].find("fn ") {
        let at = from + rel;
        from = at + 3;

        if at > 0 {
            let prev = src.as_bytes()[at - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }

        let after = &src[at + 3..];
        let name_end = after
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(after.len());
        if name_end == 0 {
            continue;
        }
        let name = after[..name_end].to_string();

        let mut cursor = at + 3 + name_end;
        let rest = src[cursor..].trim_start();
        if rest.starts_with('<') {
            let lt = src[cursor..].find('<').expect("just matched") + cursor;
            let generics = balanced(src, lt, b'<', b'>');
            cursor = lt + generics.len();
        }
        let Some(paren_rel) = src[cursor..].find('(') else {
            continue;
        };
        let paren = cursor + paren_rel;
        if !src[cursor..paren].trim().is_empty() {
            continue;
        }
        let params = balanced(src, paren, b'(', b')');
        if !params.contains("Viewer") {
            continue;
        }

        let Some(brace_rel) = src[paren + params.len()..].find('{') else {
            continue;
        };
        let brace = paren + params.len() + brace_rel;
        let body = balanced(src, brace, b'{', b'}').to_string();

        out.push(ViewerFn {
            file: file.to_string(),
            line: src[..at].matches('\n').count() + 1,
            name,
            body,
        });
    }
    out
}

#[test]
fn the_scanner_finds_the_tool_surface_rather_than_passing_vacuously() {
    let fns = viewer_taking_fns();
    assert!(
        fns.len() > 40,
        "found only {} viewer-taking fns under src/tools/ — PR-06 and PR-09 \
         between them thread a viewer through far more than that, so the \
         scanner is not matching declarations and every assertion below would \
         be vacuous",
        fns.len()
    );
    // The specific function this lint was written for must be in the set, or
    // the scan is finding the wrong things.
    assert!(
        fns.iter()
            .any(|f| f.file == "epigraph-service/src/recall_context.rs"
                && f.name == "fetch_batched_context"),
        "`recall_context.rs::fetch_batched_context` — the ten-statement enrichment read \
         this lint exists to watch — is not in the scanned set"
    );
}

#[test]
fn every_viewer_taking_tool_fn_that_runs_sql_spends_the_viewer() {
    let offenders = unspent_offenders(&viewer_taking_fns());

    assert!(
        offenders.is_empty(),
        "\n\nThese MCP tool functions take a `&Viewer`, run SQL, and never \
         spend it:\n{}\n\n\
         A read that accepts read authority and ignores it is a fail-open that \
         compiles and returns MORE rows, not fewer — so it passes every \
         \"a stranger cannot read\" test. Spend it with a spliced \
         `/* {{VISIBILITY:<alias>}} */` marker, or (for a `sqlx::query!` macro, \
         which cannot be spliced) the static three-bind form \
         `($N::bool OR <a>.visibility = 'public' OR <a>.owner_group_id = \
         ANY($M::uuid[]))`, or annotate a `VISIBILITY-EXEMPT:` reason and add \
         it to EXPECTED_EXEMPTIONS.\n",
        offenders.join("\n")
    );
}

#[test]
fn the_exemption_set_is_exactly_what_was_reviewed() {
    let mut found: Vec<(String, String)> = viewer_taking_fns()
        .into_iter()
        .filter(|f| {
            (f.body.contains("sqlx::query") || f.body.contains("sqlx::raw_sql"))
                && f.body.contains(EXEMPT_MARKER)
        })
        .map(|f| (f.file, f.name))
        .collect();
    found.sort();
    found.dedup();

    let expected: Vec<(String, String)> = EXPECTED_EXEMPTIONS
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .collect();

    assert_eq!(
        found, expected,
        "\n\nThe set of VISIBILITY-EXEMPT tool functions changed.\n\
         An exemption is a leak that was ARGUED rather than fixed, so the set \
         is pinned by name. If the new one is correct, add it to \
         EXPECTED_EXEMPTIONS in the same commit and say at the site why no \
         predicate can be written — and if the reason cites a compensating \
         control, make sure that control exists in this tree.\n"
    );
}

/// A spend marker counts only where it is CODE, never where it is prose.
///
/// The fixtures are synthetic source strings run through the same selector and
/// the same verdict as the real scan, so this test cannot be satisfied by
/// editing `src/tools/`.
#[test]
fn spend_markers_count_only_in_code_not_in_comments() {
    // 1. Markers present only in comments (line, block, doc): the SQL runs
    //    with no predicate, so the function must be reported.
    let commented = r#"
        pub async fn list_titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, McpError> {
            // let sql = viewer.splice("SELECT c.content FROM claims c WHERE /* {VISIBILITY:c} */");
            /* previously: AND (c.visibility = 'public' OR ...) */
            /// TODO restore viewer.splice( here
            let rows = sqlx::query_scalar("SELECT content FROM claims")
                .fetch_all(pool)
                .await?;
            Ok(rows)
        }
    "#;
    let fns = viewer_taking_fns_in("synthetic.rs", commented);
    assert_eq!(fns.len(), 1, "the fixture must be selected: {}", fns.len());
    let offenders = unspent_offenders(&fns);
    assert_eq!(
        offenders.len(),
        1,
        "a viewer-taking fn whose only `.splice(` / `visibility = 'public'` \
         text is inside comments runs its SQL unfiltered and must be reported, \
         got {offenders:?}"
    );
    assert!(offenders[0].contains("list_titles"), "{}", offenders[0]);

    // 2. A real `.splice(` call spends the viewer.
    let spliced = r#"
        pub async fn list_titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, McpError> {
            let sql = viewer.splice("SELECT c.content FROM claims c WHERE /* {VISIBILITY:c} */", 1);
            let rows = sqlx::query_scalar(&sql).fetch_all(pool).await?;
            Ok(rows)
        }
    "#;
    assert!(
        unspent_offenders(&viewer_taking_fns_in("synthetic.rs", spliced)).is_empty(),
        "a spliced statement must count as spending the viewer"
    );

    // 3. The static three-bind predicate lives INSIDE the SQL string literal,
    //    so string contents must stay visible to the spend check.
    let three_bind = r#"
        pub async fn list_titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, McpError> {
            let rows = sqlx::query_scalar!(
                "SELECT c.content FROM claims c WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))",
                viewer.bypass_bind(),
                &viewer.group_bind()
            )
            .fetch_all(pool)
            .await?;
            Ok(rows)
        }
    "#;
    assert!(
        unspent_offenders(&viewer_taking_fns_in("synthetic.rs", three_bind)).is_empty(),
        "the static three-bind predicate inside a SQL literal must count as \
         spending the viewer"
    );

    // 4. `VISIBILITY-EXEMPT:` is a comment convention by design, including a
    //    Rust line comment: it must still exempt (and stay in the reviewed
    //    exemption set, which reads the same raw body).
    let exempt = r#"
        pub async fn corpus_size(pool: &PgPool, viewer: &Viewer) -> Result<i64, McpError> {
            // VISIBILITY-EXEMPT: corpus-cardinality scalar, no row content leaves.
            let n = sqlx::query_scalar("SELECT COUNT(*) FROM claims").fetch_one(pool).await?;
            Ok(n)
        }
    "#;
    assert!(
        unspent_offenders(&viewer_taking_fns_in("synthetic.rs", exempt)).is_empty(),
        "a `// VISIBILITY-EXEMPT:` line comment must still exempt the function"
    );
}

/// A synthetic viewer-taking tool function whose body is `body`, for the
/// SQL-text spend fixtures below.
fn viewer_fn_fixture(body: &str) -> String {
    format!(
        "
        pub async fn titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, McpError> {{
            {body}
        }}
    "
    )
}

/// The verdict for one synthetic function: is it reported as unspent?
fn fixture_is_unspent(body: &str) -> bool {
    let fns = viewer_taking_fns_in("synthetic.rs", &viewer_fn_fixture(body));
    assert_eq!(fns.len(), 1, "the fixture must be selected: {}", fns.len());
    unspent_offenders(&fns).len() == 1
}

/// `visibility = 'public'` commented out INSIDE the SQL text with `--` is not a
/// predicate the database evaluates, so it must not spend the viewer.
#[test]
fn a_predicate_inside_an_sql_line_comment_does_not_spend() {
    assert!(
        fixture_is_unspent(
            r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c WHERE c.id = $1 -- AND ($2::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($3::uuid[]))").fetch_all(pool).await?)"#
        ),
        "a three-bind predicate after an in-SQL `--` is commented out of the \
         statement and must not count as spending the viewer"
    );
}

/// The same for an in-SQL `/* */` comment.
#[test]
fn a_predicate_inside_an_sql_block_comment_does_not_spend() {
    assert!(
        fixture_is_unspent(
            r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c /* WHERE c.visibility = 'public' */").fetch_all(pool).await?)"#
        ),
        "a predicate inside an in-SQL `/* */` comment must not count as \
         spending the viewer"
    );
}

/// `.splice(` is a METHOD CALL: written inside a string
/// literal (a log line, an error message) it calls nothing.
#[test]
fn a_splice_call_named_only_inside_a_string_does_not_spend() {
    let body = r#"tracing::debug!("not yet routed through viewer.splice( here");
            Ok(sqlx::query_scalar("SELECT c.content FROM claims c").fetch_all(pool).await?)"#;
    assert!(
        fixture_is_unspent(body),
        "`.splice(` inside a string literal is not a call and must not count \
         as spending the viewer"
    );
}

/// The over-strip guard for the two tests above: an in-SQL `--` comment ends at
/// the end of ITS line, so a live predicate on the next line of the same
/// literal — a real newline or a `\n` escape — still spends the viewer.
#[test]
fn an_sql_comment_does_not_hide_a_live_predicate_on_a_later_line() {
    let multi_line = r#"Ok(sqlx::query_scalar(
                "SELECT c.content FROM claims c
                 -- visibility: the static three-bind form
                 WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))",
            ).fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(multi_line),
        "a `--` line must not hide the live predicate on the next line"
    );

    let escaped = r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c -- read path\n WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))").fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(escaped),
        "a `\\n` escape ends an in-SQL `--` comment like a real newline does"
    );

    let after_block = r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c /* read path */ WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))").fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(after_block),
        "an in-SQL `/* */` comment must not hide the predicate after it"
    );

    let char_quote = r#"let _q = '"';
            Ok(sqlx::query_scalar("SELECT c.content FROM claims c WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))").fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(char_quote),
        "a `'\"'` char literal must not desynchronise the string state"
    );
}

// ── the per-call register (backlog ada8ee55) ────────────────────────────────

#[path = "../../epigraph-db/tests/viewer_calls/mod.rs"]
mod viewer_calls;

use viewer_calls::{Measured, Population, Surface};

/// The MCP tools' database handles, for the per-call scanner.
const TOOLS: Surface = Surface {
    // `RecallHost`: the front-end handle the moved recall cores take
    // (`host: &impl RecallHost`, `epigraph-service/src/recall.rs`), which
    // lends them the viewer-stamped read and the audit pool. `Ctx` and an
    // `IngestHost`: the service context the moved modules run on, and the
    // document walk's host (backlog 15f37caf), which hand the pools on as
    // the server does.
    state_types: &["EpiGraphMcpFull", "RecallHost", "Ctx", "IngestHost"],
    // `scoped` is the server's `ScopedPool`: it runs nothing without a viewer
    // or a maintenance lease, but a helper handed it can resolve another
    // principal's viewer (`write_recall_audit`), so a call handed it is a
    // database call like one handed `pool`.
    pool_fields: &["pool", "scoped"],
    // `audit_scoped`: `RecallHost`'s accessor for that same `ScopedPool`, the
    // one `write_recall_audit` is handed.
    state_db_methods: &["read_as", "audit_scoped"],
    viewer_ctors: &[
        "request_viewer(",
        "caller_viewer(",
        "maintenance_viewer(",
        "Viewer::resolve(",
        "Viewer::resolve_conn(",
        "Viewer::resolve_elevated(",
    ],
    // The maintenance session a cascade runs on, opened directly or through
    // the supersede helpers that return it beside a deferral status.
    conn_ctors: &[
        "admin_cascade_session(",
        "maintenance_tool_session(",
        "admin_session_or_deferral(",
        "supersede_session_or_deferral(",
    ],
    conn_closure_macros: &[],
    marker_spend: call_spends_viewer,
};

/// The per-call marker spend: the statement's live SQL (comments removed) puts
/// `visibility = 'public'` in predicate position. See
/// [`viewer_calls::predicate_spend`].
fn call_spends_viewer(region: &str) -> bool {
    let (_, live_sql) = spend_views(region);
    viewer_calls::predicate_spend(&live_sql)
}

/// Every database call in a viewer-holding tool fn that does not spend the
/// fn's viewer, as measured and reviewed on **2026-11-22** (backlog ada8ee55):
/// the per-call register `epigraph-api/tests/viewer_spend_lint.rs` keeps for
/// the routes, for the MCP tools. The fn-level check above passes a fn that
/// spends its viewer ONCE; this names every other call, so a content read
/// running beside the spend without it cannot pass unseen.
///
/// The population is every fn under `src/tools/`, and in the crate-root files
/// a tool hands its viewer to (`claim_helper.rs`, `maintenance.rs`, ..; see
/// [`root_files`]), that takes a `Viewer` or binds one (`request_viewer`,
/// `Viewer::resolve`, a `unwrap_or(viewer)` fallback, or a field destructured
/// from a viewer-carrier struct such as
/// `workflow_authority.rs::ReporterAuthority`; see
/// [`viewer_carrier_structs_are_reviewed`]). The `#[tool]` methods
/// in `server.rs` are not in it: each resolves the viewer and hands it to a fn
/// here, and none touches a pool, a connection or a repository itself
/// (measured 2026-11-22). Viewer-taking fns in other crates a tool calls are
/// not followed: a call that hands one the viewer counts as viewed here, and
/// the callee's own body is measured by its crate's register
/// (`epigraph-engine/tests/viewer_calls_register.rs`,
/// `epigraph-ingest-executor/tests/viewer_calls_register.rs`, backlog
/// 37e68f5b; the repo layer's is `epigraph-db/tests/visibility_lint.rs`).
///
/// Asserted as an exact multiset per fn. The comment above each entry is the
/// review, by reason class:
///
/// * **write** — the call writes, on the author-stamped transaction the fn
///   opened (or on `server.pool`, where the entry says "Raw pool"), a row
///   about a target the fn read through its viewer first. Write
///   authority is the stamp's `WITH CHECK` plus the write registers
///   (`residual_unstamped_writes.rs`; the few writes on `server.pool` are
///   named in `raw_pool_register.rs`). A write returns at most the ids and
///   flags it wrote.
/// * **opener** — opens the transaction a write runs on, stamped from the
///   AUTHOR (`begin_author_stamped_tx`, `begin_caller_workflow_tx`,
///   `begin_ingest_tx`), or returns the server's `ScopedPool` (`scoped`). It
///   is handed the server, not the viewer, by design, and reads no content.
/// * **authority** — decides whether the caller may act on a target it has
///   already read through its viewer: ownership and operator links
///   (`require_owner_or_admin`, the workflow-authority arms), the target's
///   tenancy or the caller's own default (`tenancy_on_session_conn`,
///   `default_decl_for_author`), a hidden-row or foreign-owner boolean. It
///   returns allow or refuse, never row content.
/// * **stamped or raw-pool fallback** — a `stamped` read that, on a server
///   built without a `ScopedPool` (a fixture), falls back to `server.pool`,
///   as `raw_pool_register.rs` registers it.
/// * **stamped** — a read on the caller's viewer-stamped connection
///   (`server.read_as`) or author-stamped transaction, of a table whose forced
///   row security carries its tenancy (`workflows`, migration 183), or of the
///   caller's own rows (its bug reports, its elevation, its memberships), or a
///   boolean about an edge the fn just read or wrote. Stamping is not a spend
///   (row security only), so each is listed.
/// * **untenanted** — the table has no tenancy columns: `agents` (whose
///   group author nodes, migration 405, are hidden by row security, so a read
///   of `agents` on a stamped connection is listed as stamped),
///   `entities` and `entity_types`, `claim_themes`, `match_candidates`.
///   (`papers` carries tenancy since migration 246 and `behavioral_executions`
///   since migration 240: a read of either is stamped or viewed.)
/// * **narrows** — `derivation_scope::retain_for_cache` filters rows the fn
///   already read through the viewer; it can drop a row, never add one.
/// * **audit** — records the caller's own act (an event, a recall audit row,
///   a workflow-write record, a cascade deferral).
/// * **maintenance** — opens the admin cascade session, or records its
///   deferral, after the act's gate; the cascade runs there by design.
///   "maintenance (counts only)" is a cascade run on that session without the
///   caller's viewer whose result reaches the response only as counts.
/// * **resolves** — `Viewer::resolve` (or its connection form,
///   `Viewer::resolve_conn`), the membership read that builds the viewer itself.
/// * **no SQL** — handed the server for something that is not a tenancy read:
///   an embedding stored on the author's stamp, the evidence-type
///   vocabulary.
///
/// No entry reads content into a response without the viewer: the review
/// found nothing to fix. Do not add an entry to make the build pass. Read the
/// call; if it reads something the caller may not read, give it the viewer.
const REVIEWED_CALLS: &[(&str, &str, &[&str])] = &[
    // write: `CountersignRepository::countersign_conn`; opener: `scoped`; stamped:
    // `PaperRepository::resolve_merged_conn`, as `get_neighborhood` below.
    (
        "agent_lookup.rs",
        "countersign_authorship",
        &[
            "CountersignRepository::countersign_conn",
            "PaperRepository::resolve_merged_conn",
            "scoped",
        ],
    ),
    // opener: `scoped`.
    ("agent_lookup.rs", "find_agent", &["scoped"]),
    // stamped: `AgentRepository::merged_into` on the connection `read_as(viewer)`
    // stamped (migration 476's definer names the other record only to a session
    // that may read both); opener: `scoped`.
    (
        "agent_lookup.rs",
        "get_agent",
        &["AgentRepository::merged_into", "scoped"],
    ),
    // opener: `scoped`, whose `begin_as(viewer)` stamps the transaction;
    // `link_conn` takes the viewer itself.
    ("agent_lookup.rs", "link_agent_identity", &["scoped"]),
    // write: `AgentIdentityLinkRepository::unlink_conn` (migration 371's admin
    // definer, which reads the stamped principal); opener: `scoped`, as
    // `link_agent_identity`.
    (
        "agent_lookup.rs",
        "unlink_agent_identity",
        &["AgentIdentityLinkRepository::unlink_conn", "scoped"],
    ),
    // write: `IngestAuthorRepository::correct_name_conn` (migration 556's admin
    // definer, which reads the stamped principal); opener: `scoped`, likewise.
    (
        "agent_lookup.rs",
        "correct_author_name",
        &["IngestAuthorRepository::correct_name_conn", "scoped"],
    ),
    // write: `MassFunctionRepository::retract_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`.
    (
        "bba_retract.rs",
        "retract_bba",
        &[
            "MassFunctionRepository::retract_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // write: `MassFunctionRepository::unretract_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`.
    (
        "bba_retract.rs",
        "unretract_bba",
        &[
            "MassFunctionRepository::unretract_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // stamped: `BugReportRepository::list_mine_conn`.
    (
        "bug_report.rs",
        "list_my_bug_reports",
        &["BugReportRepository::list_mine_conn"],
    ),
    // write: `BugReportRepository::submit_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`; authority:
    // `BugReportRepository::preflight_conn`.
    (
        "bug_report.rs",
        "submit_bug_report",
        &[
            "BugReportRepository::preflight_conn",
            "BugReportRepository::submit_conn",
            "claim_helper::begin_author_stamped_tx",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`; the decision itself
    // (`ReviewRequest::apply`) takes the viewer.
    (
        "candidates.rs",
        "decide",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // write: `upsert_link_edge`, armed and disarmed by `set_config` on the same
    // transaction (`CandidateStateRepository::arm_candidate_writes` /
    // `disarm_candidate_writes`, no table); opener: `claim_helper::begin_author_stamped_tx`;
    // stamped: `EdgeRepository::owned_by_session`, `screen_compound_target` (over a target
    // read through the viewer just before); audit: `record_link_edge`. As
    // `link_epistemic`'s own entries.
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "candidates.rs",
        "stage_candidate_edge",
        &[
            "CandidateStateRepository::arm_candidate_writes",
            "CandidateStateRepository::disarm_candidate_writes",
            "EdgeRepository::owned_by_session",
            "claim_helper::begin_author_stamped_tx",
            "record_link_edge",
            "screen_compound_target",
            "upsert_link_edge",
            "withhold_link_words",
        ],
    ),
    // write: `ChallengeRepository::create`; opener: `claim_helper::begin_author_stamped_tx`;
    // audit: `EventRepository::publish_or_log_conn`.
    // The sealed claim's rule asks whether the CALLER holds a key share of the
    // sealing group; it runs on the stamped transaction, on the claim the
    // viewer has read.
    (
        "challenges.rs",
        "challenge_claim",
        &[
            "ChallengeRepository::create",
            "EventRepository::publish_or_log_conn",
            "claim_helper::begin_author_stamped_tx",
            "epigraph_db::refuse_challenge_of_unopened_conn",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`. The act itself is
    // `epigraph_service::resolutions`, which receives the viewer (rows below).
    (
        "challenges.rs",
        "resolve_challenge",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // The resolution act shared by both transports (backlog 915dc064), on the
    // caller's author-stamped transaction. write: the automatic challenge and
    // the record row; `ResolutionRepository::record` is 471's definer, which
    // re-derives the plan and the authority from the stamped principal.
    // `ClaimRepository::lock_claim_author` is an advisory lock on the caller's own
    // agent and reads no table (backlog 5ff7a0c9).
    (
        "epigraph-service/src/resolutions.rs",
        "resolve",
        &[
            "ChallengeRepository::create",
            "ClaimRepository::lock_claim_author",
            "ResolutionRepository::record",
        ],
    ),
    // write: 471's `epigraph_resolution_begin` and 168's resolution definer,
    // which refuse a session that cannot read or may not settle the challenge.
    (
        "epigraph-service/src/resolutions.rs",
        "set_challenge_status",
        &["mark_under_review"],
    ),
    // write: the labels, author edge, evidence and trace of the claim this fn
    // just inserted with the viewer; `AgentRepository::get_by_id` reads the
    // caller's own agent row for its public key.
    (
        "epigraph-service/src/resolutions.rs",
        "write_claim",
        &[
            "AgentRepository::get_by_id",
            "ClaimRepository::update_labels_conn",
            "ClaimRepository::update_trace_id_conn",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "EvidenceRepository::create",
            "ReasoningTraceRepository::create",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`. The read
    // (`ChallengeRepository::get`) and the write
    // (`ChallengeRepository::withdraw_as_challenger`, `{WRITABLE}`-spliced)
    // both spend the viewer.
    (
        "challenges.rs",
        "withdraw_challenge",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // no SQL: `submission_evidence` builds the submission's evidence row in memory and signs it
    // with the server's key (the server is handed over for its signer); it reads nothing.
    (
        "claims.rs",
        "corroborate_submission",
        &["submission_evidence"],
    ),
    // no SQL: `claim_helper::embed_claim_author_stamped`.
    (
        "claims.rs",
        "finish_submission",
        &["claim_helper::embed_claim_author_stamped"],
    ),
    // write: `ClaimRepository::patch_claim_atomic_conn`, `admin_write::admin_patch`; opener:
    // `claim_helper::begin_author_stamped_tx`; authority:
    // `CallerAuthority::must_own` (`require_owner_or_admin` over HTTP); audit:
    // `WriteRecord::claim_patched`.
    (
        "claims.rs",
        "patch_claim",
        &[
            "ClaimRepository::patch_claim_atomic_conn",
            "WriteRecord::claim_patched",
            "admin_write::admin_patch",
            "claim_helper::begin_author_stamped_tx",
            "must_own",
        ],
    ),
    // authority: `claim_helper::resolve_claim_visibility`.
    (
        "claims.rs",
        "prepare_submission",
        &["claim_helper::resolve_claim_visibility"],
    ),
    // write: `ClaimRepository::update_labels_conn`, `admin_write::admin_patch`; authority:
    // `CallerAuthority::must_own` (`require_owner_or_admin` over HTTP).
    (
        "claims.rs",
        "relabel_claim",
        &[
            "ClaimRepository::update_labels_conn",
            "admin_write::admin_patch",
            "must_own",
        ],
    ),
    // write: `ClaimRepository::update_labels_conn`,
    // `EdgeRepository::create_if_not_exists_signed_conn`, `admin_write::admin_patch`; opener:
    // `claim_helper::begin_author_stamped_tx`, `claim_helper::begin_author_stamped_tx_for`;
    // authority: `ClaimRepository::default_decl_for_author`,
    // `ClaimRepository::tenancy_on_session_conn`, `require_owner_or_admin`; audit:
    // `WriteRecord::claim_created`.
    (
        "claims.rs",
        "resolve_backlog_item",
        &[
            "ClaimRepository::default_decl_for_author",
            "ClaimRepository::tenancy_on_session_conn",
            "ClaimRepository::update_labels_conn",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "WriteRecord::claim_created",
            "admin_write::admin_patch",
            "claim_helper::begin_author_stamped_tx",
            "claim_helper::begin_author_stamped_tx_for",
            "require_owner_or_admin",
            "require_owner_or_admin",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx_for`; audit:
    // `WriteRecord::claim_created`.
    (
        "claims.rs",
        "stage_claim_response",
        &["claim_helper::begin_author_stamped_tx_for"],
    ),
    // opener: `claim_helper::begin_author_stamped_tx_for`.
    (
        "claims.rs",
        "submit_claim_response",
        &[
            "WriteRecord::claim_created",
            "claim_helper::begin_author_stamped_tx_for",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`.
    (
        "claims.rs",
        "update_labels",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // write: `ClaimRepository::update_labels_conn`, `ClaimRepository::update_truth_value_conn`,
    // `EvidenceRepository::create_with_source_url`; opener:
    // `claim_helper::begin_author_stamped_tx`; authority:
    // `foreign_attach::is_foreign_public_claim`,
    // `CallerAuthority::must_own` (`require_owner_or_admin` over HTTP). (The DS wiring and
    // its divergence record run in `wire_attached_evidence_in_tx`, entry below.) Also
    // authority, for evidence without text on a sealed claim:
    // `foreign_attach::may_add_own_evidence`; and, on the claim the fn already read through
    // the viewer, `claim_is_sealed_conn`, which answers a boolean, never a row.
    (
        "claims.rs",
        "update_with_evidence",
        &[
            "ClaimRepository::update_labels_conn",
            "ClaimRepository::update_truth_value_conn",
            "EvidenceRepository::create_with_source_url",
            "claim_helper::begin_author_stamped_tx",
            "epigraph_db::claim_is_sealed_conn",
            "foreign_attach::is_foreign_public_claim",
            "foreign_attach::may_add_own_evidence",
            "must_own",
        ],
    ),
    // untenanted: `AgentRepository::key_kind_of_public_key`, the `agents.key_kind` of the
    // signer's public key of a claim the fn already read through the viewer, on the caller's
    // stamped read; it returns a key kind (is the bare key a signature verifier), never a row.
    // (Keyed by its service-crate path since backlog 36c354e5 moved it.)
    (
        "epigraph-service/src/claims_read.rs",
        "verify_claim_report",
        &["AgentRepository::key_kind_of_public_key"],
    ),
    // write: `ds_divergence::record_divergence`, the divergence row of the BBA this fn just
    // combined, on the caller's author-stamped connection (`update_with_evidence`'s and the
    // novelty gate's corroboration share this core); the claim was read through the viewer
    // by its caller, and the frame reads here take the viewer.
    (
        "claims.rs",
        "wire_attached_evidence_in_tx",
        &["ds_divergence::record_divergence"],
    ),
    // write: `ClaimRepository::update_labels_conn`, `ClaimRepository::update_trace_id_conn`,
    // `EvidenceRepository::create_with_source_url`,
    // `ReasoningTraceRepository::create_with_reasoning_type`,
    // `emit_verb_edge_best_effort`; authority: `claim_tenancy_report`; no SQL:
    // `submission_evidence` (builds and signs the evidence row in memory).
    // (Keyed by its service-crate path since backlog 371bd58a moved it.)
    (
        "epigraph-service/src/claims.rs",
        "write_submission",
        &[
            "ClaimRepository::update_labels_conn",
            "ClaimRepository::update_trace_id_conn",
            "EvidenceRepository::create_with_source_url",
            "ReasoningTraceRepository::create_with_reasoning_type",
            "claim_tenancy_report",
            "emit_verb_edge_best_effort",
            "emit_verb_edge_best_effort",
            "submission_evidence",
        ],
    ),
    // write: `ClaimRepository::consolidate_act_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`; maintenance:
    // `supersede::admin_session_or_deferral`; maintenance (counts only):
    // `admin_cascade::apply_after_consolidate` migrates the retired sources'
    // edges on the admin session and returns only `edges_migrated` /
    // `edges_deduped` counts (the ids stay in the audit row); no SQL:
    // `claim_helper::embed_claim_author_stamped`.
    (
        "consolidate.rs",
        "consolidate_claims",
        &[
            "ClaimRepository::consolidate_act_conn",
            "admin_cascade::apply_after_consolidate",
            "claim_helper::begin_author_stamped_tx",
            "claim_helper::embed_claim_author_stamped",
            "supersede::admin_session_or_deferral",
        ],
    ),
    // maintenance: the whole fn runs on the maintenance session (the semantic sweep's
    // and the operator's id-list verbs' DSN, #1318), whose `viewer` is that session's
    // bypass viewer, handed to the cascade: `collapse_pair_act_guarded` (the act and
    // its `cascade.deferred` row; its pair guard re-reads the two claims and reports
    // only their ids), `maintenance_lock::try_take` / `maintenance_lock::release` (the
    // replay's advisory lock; no row read).
    (
        "epigraph-service/src/dedup_sweep.rs",
        "collapse_pair",
        &[
            "collapse_pair_act_guarded",
            "maintenance_lock::release",
            "maintenance_lock::try_take",
        ],
    ),
    // The Rulings Docket core (backlog 3ed8be55; the API's `rulings_record.rs`
    // rows of `viewer_spend_lint.rs` until it moved here). authority:
    // `team_gate` reads the named group on the caller's viewer-stamped read
    // (row security shows only a group the caller may see, so only a visible
    // personal group is recognised) and asks `resolve_visibility_choice`, the
    // caller's OWN write authority (definers bound to the caller as
    // principal, migration 346); `gate` reads the item through the viewer
    // first (404). authority: for a ruling, `require_human_operator`
    // (migration 122's `epigraph_is_human_operator` on the caller's id: a
    // boolean, on the caller's viewer-stamped read).
    (
        "epigraph-service/src/rulings_docket/record.rs",
        "gate",
        &["require_human_operator", "team_gate"],
    ),
    // stamped: the tenancy of the ruling claim this request just read through
    // the viewer, on the same write transaction.
    (
        "epigraph-service/src/rulings_docket/record.rs",
        "read_ruling",
        &["owner_of"],
    ),
    // write: the ruling's `derived_from` edges to the legacy claims it
    // restates (backlog e1223f7a), on the transaction stamped from the caller
    // after `require_readable_legacy` read each legacy claim through the
    // viewer; the edge trigger and WITH CHECK decide them. authority:
    // `require_human_operator`, as in `gate`, asked again on that transaction.
    (
        "epigraph-service/src/rulings_docket/record.rs",
        "record_ruling_on",
        &["link_legacy", "require_human_operator"],
    ),
    // untenanted: the caller's own agent row (its key, when no API signer
    // attests). write: the new item's labels and the caller's `AUTHORED`
    // edge, on the transaction stamped from the caller after `team_gate`;
    // WITH CHECK and the edge trigger decide them. stamped: `owner_of` reads
    // the tenancy of the duplicate `create_or_get_signed` just found through
    // the viewer, on the same transaction, to refuse (409) a match another
    // group owns.
    (
        "epigraph-service/src/rulings_docket/record.rs",
        "write_item",
        &[
            "AgentRepository::get_by_id",
            "ClaimRepository::update_labels_conn",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "owner_of",
        ],
    ),
    // untenanted: the caller's own agent row (its key, when no API signer
    // attests). write: the new claim's label and properties, the
    // `item -RESOLVED_BY|relates_to-> claim` edge and the caller's `AUTHORED`
    // edge, on the transaction stamped from the caller after the item was read
    // through the viewer; the edge trigger and WITH CHECK decide the edges.
    // stamped: `owner_of`, as in `write_item`.
    (
        "epigraph-service/src/rulings_docket/record.rs",
        "write_record",
        &[
            "AgentRepository::get_by_id",
            "ClaimRepository::set_properties_conn",
            "ClaimRepository::update_labels_conn",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "owner_of",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx_for`; authority: `record::team_gate` (may
    // the caller write the TEAM group, directly or through its live human: ids and the D-V3
    // grant only, on the caller's viewer-stamped read; a new item has no item to read yet).
    (
        "docket.rs",
        "docket_file_item_with_dossier",
        &[
            "claim_helper::begin_author_stamped_tx_for",
            "record::team_gate",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx_for`.
    (
        "docket.rs",
        "docket_put_dossier",
        &["claim_helper::begin_author_stamped_tx_for"],
    ),
    // opener: `claim_helper::begin_author_stamped_tx_for` (the operator check
    // is the core's: `gate` and `record_ruling_on`).
    (
        "docket.rs",
        "docket_record_ruling",
        &["claim_helper::begin_author_stamped_tx_for"],
    ),
    // write: `FrameRepository::assign_claim`, `MassFunctionRepository::store_with_perspective`,
    // `ds_divergence::record_divergence`; opener: `claim_helper::begin_author_stamped_tx`;
    // authority: `foreign_attach::is_foreign_public_claim`; no SQL: `evidence_type_resolves`;
    // refusal: `refuse_unlisted_words_on_sealed_claim`, whether the claim the fn already read
    // through the viewer is sealed, a boolean and never a row.
    (
        "ds.rs",
        "submit_ds_evidence",
        &[
            "FrameRepository::assign_claim",
            "MassFunctionRepository::store_with_perspective",
            "claim_helper::begin_author_stamped_tx",
            "ds_divergence::record_divergence",
            "evidence_type_resolves",
            "foreign_attach::is_foreign_public_claim",
            "sealed_bba::refuse_unlisted_words_on_sealed_claim",
        ],
    ),
    // write: `FrameRepository::assign_claim`, `MassFunctionRepository::store_with_perspective`,
    // `MassFunctionRepository::update_claim_belief`; stamped: `optional_read_under_savepoint`.
    (
        "epigraph-service/src/ds_auto.rs",
        "auto_wire_ds_for_claim",
        &[
            "FrameRepository::assign_claim",
            "MassFunctionRepository::store_with_perspective",
            "MassFunctionRepository::update_claim_belief",
            "optional_read_under_savepoint",
            "optional_read_under_savepoint",
        ],
    ),
    // write: `FrameRepository::assign_claim`, `MassFunctionRepository::store_for_evidence`
    // (the evidence slot, migration 267), `MassFunctionRepository::store_with_perspective`,
    // `MassFunctionRepository::update_claim_belief`; stamped:
    // `optional_read_under_savepoint`; narrows: `derivation_scope::retain_for_cache`.
    (
        "epigraph-service/src/ds_auto.rs",
        "auto_wire_ds_update_filed_on",
        &[
            "FrameRepository::assign_claim",
            "MassFunctionRepository::store_for_evidence",
            "MassFunctionRepository::store_with_perspective",
            "MassFunctionRepository::update_claim_belief",
            "derivation_scope::retain_for_cache",
            "optional_read_under_savepoint",
            "optional_read_under_savepoint",
            "optional_read_under_savepoint",
        ],
    ),
    // write: `FrameRepository::create`.
    (
        "epigraph-service/src/ds_auto.rs",
        "ensure_axis_frame",
        &["FrameRepository::create"],
    ),
    // write: `FrameRepository::assign_claim`, `MassFunctionRepository::store_for_evidence`.
    (
        "epigraph-service/src/ds_auto.rs",
        "wire_evidence_on_status_frame",
        &[
            "FrameRepository::assign_claim",
            "MassFunctionRepository::store_for_evidence",
        ],
    ),
    // write: `FrameRepository::assign_claim`, `MassFunctionRepository::store_with_perspective`.
    (
        "epigraph-service/src/ds_auto.rs",
        "wire_single_batch_entry",
        &[
            "FrameRepository::assign_claim",
            "MassFunctionRepository::store_with_perspective",
        ],
    ),
    // write: `EdgeRepository::retract_by_id`, `EdgeRepository::withdraw_edge_bbas_conn`;
    // opener: `claim_helper::begin_author_stamped_tx`; audit:
    // `WriteRecord::edge_deleted`.
    (
        "edge_mutation.rs",
        "do_delete_edge",
        &[
            "EdgeRepository::retract_by_id",
            "EdgeRepository::withdraw_edge_bbas_conn",
            "WriteRecord::edge_deleted",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // write: `EdgeRepository::update_valid_to_and_properties`,
    // `EdgeRepository::withdraw_edge_bbas_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`; audit: `WriteRecord::edge_patched`;
    // no SQL: `EdgeRepository::db_now` (`SELECT now()`, the database clock a
    // `valid_to: "now"` resolves to; it reads no row); stamped:
    // `AgentDisclosureRepository::redact_authored_edges`, on the patch's transaction.
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "edge_mutation.rs",
        "do_patch_edge",
        &[
            "AgentDisclosureRepository::redact_authored_edges",
            "EdgeRepository::db_now",
            "EdgeRepository::update_valid_to_and_properties",
            "EdgeRepository::withdraw_edge_bbas_conn",
            "WriteRecord::edge_patched",
            "claim_helper::begin_author_stamped_tx",
            "epigraph_db::withhold_patched_link_words_conn",
        ],
    ),
    // opener: `scoped`.
    ("elevation.rs", "propose_admin_act", &["scoped"]),
    // write: `ElevationCeremony::create_ticket`; opener: `scoped`.
    (
        "elevation.rs",
        "sudo",
        &["ElevationCeremony::create_ticket", "scoped"],
    ),
    // write: `ElevationCeremony::end`; opener: `scoped`; stamped: `ElevationCeremony::live`.
    (
        "elevation.rs",
        "unsudo",
        &[
            "ElevationCeremony::end",
            "ElevationCeremony::live",
            "scoped",
        ],
    ),
    // audit: `EventRepository::insert`. Raw pool: `EventRepository::insert` runs on
    // `server.pool` (registered in `raw_pool_register.rs`).
    ("events.rs", "publish_event", &["EventRepository::insert"]),
    // write: `ClaimRepository::evolve_step_conn`; opener: `claim_helper::begin_author_stamped_tx`;
    // audit: `record_lineage_writes`; maintenance: `supersede::admin_session_or_deferral`; no SQL:
    // `workflow_ingest::embed_created_workflow_claims`. With no ScopedPool the opener refuses
    // (backlog 4cbd4192 removed the `server.pool.begin()` fallback). `require_lineage_authority`
    // now takes the viewer (its own entry). stamped: `WorkflowRepository::embed_opt_out_any`,
    // one boolean about the workflows the locked authority pass returned (migration 382), on the
    // write transaction under the `workflows` table's forced row security; a row it cannot read
    // answers "opted out".
    (
        "evolve_step.rs",
        "evolve_step",
        &[
            "ClaimRepository::evolve_step_conn",
            "WorkflowRepository::embed_opt_out_any",
            "claim_helper::begin_author_stamped_tx",
            "record_lineage_writes",
            "supersede::admin_session_or_deferral",
            "workflow_ingest::embed_created_workflow_claims",
        ],
    ),
    // stamped: `WorkflowRepository::workflows_executing_step_lineage`, on the write transaction
    // under the `workflows` table's forced row security; authority:
    // `WorkflowRepository::step_lineage_executors`, the definer that returns every executing
    // workflow to the server only, which answers a hidden one as an unknown parent, never by id
    // (backlog c831df4a).
    (
        "evolve_step.rs",
        "require_lineage_authority",
        &[
            "WorkflowRepository::step_lineage_executors",
            "WorkflowRepository::workflows_executing_step_lineage",
        ],
    ),
    // write (a lock): `WorkflowRepository::lock_step_lineage_for_evolve` locks the parent's step
    // row and takes its lineage's advisory lock on the evolve's own write transaction, between
    // two viewer-threaded `require_lineage_authority` passes (backlog bf2e9aa6); it returns
    // nothing. Nor does `lock_plans`, which takes the plan lock `add_step` and `delete_step`
    // take for the plans each of those passes admitted, on the same transaction, nor
    // `ClaimRepository::lock_claim_any_visibility`, the dedup locks of the step about to be
    // written (backlog 5ff7a0c9), which read no table.
    (
        "evolve_step.rs",
        "require_lineage_authority_locked",
        &[
            "ClaimRepository::lock_claim_any_visibility",
            "WorkflowRepository::lock_step_lineage_for_evolve",
            "lock_plans",
            "lock_plans",
        ],
    ),
    // authority: `check_explicit_author_ids`.
    (
        "epigraph-service/src/ingest_authors.rs",
        "preflight_document_authors",
        &["check_explicit_author_ids"],
    ),
    // authority: `attributions`, `check_explicit_author_ids`; untenanted:
    // `SystemAgentRepository::registered_agent_ids`; stamped:
    // `AgentLookupRepository::author_nodes`,
    // `AgentLookupRepository::exact_name_candidates` (`agents` under 405's
    // `agents_identity` on the walk's stamped transaction),
    // `AgentDisclosureRepository::disclosure` and `AgentDisclosureRepository::names`
    // (migration 309's rule on the walk's stamped transaction, a definer that applies its
    // own audience).
    (
        "epigraph-service/src/ingest_authors.rs",
        "resolve_document_authors",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentDisclosureRepository::names",
            "AgentLookupRepository::author_nodes",
            "AgentLookupRepository::exact_name_candidates",
            "SystemAgentRepository::registered_agent_ids",
            "attributions",
            "check_explicit_author_ids",
        ],
    ),
    // stamped: `group_node` (a group's own author node by its scoped key, `agents` under
    // 405's `agents_identity` on the walk's stamped transaction).
    (
        "epigraph-service/src/ingest_author_nodes.rs",
        "find",
        &["group_node"],
    ),
    // write (locks): `IngestAuthorRepository::lock_identities_conn`, advisory locks on the
    // identities about to be created, it reads nothing; write: `create` (the new `agents`
    // row: `AgentRepository::create_seed_derived_conn`, or migration 405's
    // `create_group_author_conn`, which the walk's stamped transaction must write).
    (
        "epigraph-service/src/ingest_author_nodes.rs",
        "find_or_create",
        &["IngestAuthorRepository::lock_identities_conn", "create"],
    ),
    // stamped: `group_node` (as in `find`).
    (
        "epigraph-service/src/ingest_author_nodes.rs",
        "listed_by_name",
        &["group_node"],
    ),
    // stamped: `IngestAuthorRepository::key_holder_conn` (the public node by key, `agents`
    // under 405's `agents_identity` on the walk's stamped transaction), and `holds_name` (that
    // node's name as registered, from its event).
    (
        "epigraph-service/src/ingest_author_nodes.rs",
        "public_name_nodes",
        &["IngestAuthorRepository::key_holder_conn", "holds_name"],
    ),
    // write (locks): `ClaimRepository::lock_new_claims` takes, in key order, the
    // dedup lock of every NEW claim in the plan before the walk takes any claim row lock
    // (backlog 5b587ae8, #1029); advisory locks only, it returns no row.
    // write: `ClaimIngestRepository::record_signed_conn`,
    // `ClaimRepository::set_properties_conn`, `ClaimRepository::update_labels_conn`,
    // `ClaimRepository::update_trace_id_conn`,
    // `EdgeRepository::create_if_absent_including_retracted_signed_conn`,
    // `EdgeRepository::create_processed_by_stamp_if_absent_signed_conn`,
    // `EvidenceRepository::create`, `ReasoningTraceRepository::create`,
    // `epigraph_db::create_ingest_written_edge_if_absent_conn`,
    // `epigraph_db::create_ingest_author_edge_if_absent_conn`, `label_resolved_claim`,
    // `persist_planned_claim`; opener: `begin_ingest_tx`; authority:
    // `resolve_ingest_visibility`; stamped: `PaperRepository::licence`, read by the id the
    // write of the row returned (`hold_authors_and_paper_row`, below) on the same stamped
    // transaction. Since backlog b995f117 that is the only write of that row on the
    // detached path too. The one
    // document walk (backlog 3716a30b): the full ingests (`do_ingest_document_reporting`,
    // `ingest_document_walk`) and the spine ingest (`do_ingest_document_spine`) are thin
    // wrappers over it, with no SQL of their own; the spine level takes no atom lock and
    // opens no second (DS) transaction, but the calls are the same fn's. stamped:
    // `ingest_plan_for_scope` (backlog 8f56a641) reads `PaperRepository::asserted_claims_conn`
    // on the same stamped transaction, for the paper row the walk got or created in its own
    // declared scope: the ids that scope's earlier ingest of the document recorded; then
    // `PaperRepository::own_group_legacy_claims_conn`, the owning group's own non-public rows
    // under the global plan's ids or hashes (scoped in its SQL), for a pre-246 ingest; then
    // `PaperRepository::public_twin_recorded_claims_conn`, what the document key's public row
    // recorded, gated and filtered to the group's own and public rows in its SQL.
    // Backlog 216db143: also `PaperRepository::recorded_under_keys_conn` there, which of the
    // plan's own candidate ids a public or own-group paper row records, and under which key.
    //
    // Staging 2026-11-30 (2): stamped: `WorkflowRepository::exists` (#1235, backlog b7354adc:
    // the named ingest workflow must be readable on the walk's own stamped transaction, so
    // `workflows` row security is the filter); audit: `AuthoredByRepository::record_paper_ingest`
    // (#1235, migration 366's recorder definer on the same transaction, which resolves the human
    // and snapshot itself and writes only the session principal's record); write:
    // `record_source_digest` (#1241: migration 377's set-once
    // `papers.source_digest` on the row this transaction got or created, row security admitting
    // only a row the session reads; it returns a digest, never claim content).
    //
    // write: `epigraph_ingest_executor::record_caller_authorship` (backlog 261a3bba): the
    // ingesting agent's `AUTHORED` edge onto each claim this walk created, on the same stamped
    // transaction, by the id `persist_planned_claim` returned; it returns a count, no rows.
    //
    // write: `write_claim_link` (backlog bf139ec8, 63018764): a claim-to-claim
    // edge of the plan, between ids this walk wrote or converged on, on the same stamped
    // transaction under a savepoint, so migration 407's root-attach refusal (DCR01) or
    // 482's source-claim refusal (LNK01) skips that one edge; it returns the edge row it wrote
    // or found, or which refusal it met.
    //
    // stamped: `PaperRepository::find_in_scope` (backlog 1b1e16a5): the `papers` row of the
    // ingest's own declared scope, on the walk's stamped transaction before the row is written,
    // so the viewer-threaded other-scope copy read can leave it out; it returns an id, no row.
    //
    // write (locks): `lock_links_between_stored`, advisory locks on the plan's links between
    // claims this walk converged on that no row states yet; it returns nothing.
    (
        "epigraph-service/src/ingest_walk.rs",
        "walk_document",
        &[
            "AuthoredByRepository::record_paper_ingest",
            "ClaimIngestRepository::record_signed_conn",
            "ClaimIngestRepository::record_signed_conn",
            "ClaimRepository::lock_new_claims",
            "ClaimRepository::set_properties_conn",
            "ClaimRepository::update_labels_conn",
            "ClaimRepository::update_trace_id_conn",
            "EdgeRepository::create_if_absent_including_retracted_signed_conn",
            "EdgeRepository::create_processed_by_stamp_if_absent_signed_conn",
            "EvidenceRepository::create",
            "PaperRepository::find_in_scope",
            "PaperRepository::licence",
            "ReasoningTraceRepository::create",
            "WorkflowRepository::exists",
            "begin_ingest_tx",
            "epigraph_db::create_ingest_author_edge_if_absent_conn",
            "epigraph_db::create_ingest_written_edge_if_absent_conn",
            "epigraph_db::create_ingest_written_edge_if_absent_conn",
            "epigraph_db::create_ingest_written_edge_if_absent_conn",
            "epigraph_db::record_author_replacement_signed_conn",
            "epigraph_ingest_executor::record_caller_authorship",
            "ingest_plan_for_scope",
            "label_resolved_claim",
            "lock_links_between_stored",
            "persist_planned_claim",
            "record_source_digest",
            "resolve_ingest_visibility",
            "write_claim_link",
        ],
    ),
    // write (locks): `IngestAuthorRepository::hold_identities_conn`, shared advisory locks
    // on the public identities the walk may credit (read through the viewer by
    // `author_merge_locks`), it reads nothing; write:
    // `PaperRepository::get_or_create_stored`, the `papers` row in the ingest's declared
    // scope on the walk's stamped transaction, which returns that row's id and title.
    (
        "epigraph-service/src/ingest_walk.rs",
        "hold_authors_and_paper_row",
        &[
            "IngestAuthorRepository::hold_identities_conn",
            "PaperRepository::get_or_create_stored",
        ],
    ),
    // `EdgeRepository::lock_link_endpoints_shared`, advisory locks keyed by the
    // waiting claims the walk converged on and read under the viewer: they
    // answer nothing.
    (
        "epigraph-service/src/ingest_walk.rs",
        "lock_waiting_link_ends",
        &["EdgeRepository::lock_link_endpoints_shared"],
    ),
    // write (locks): `EdgeRepository::lock_symmetric_pairs_conn`, advisory locks
    // on the symmetric pairs of the batch's edges before its claims' rows; it
    // reads nothing.
    (
        "epigraph-service/src/ingest_walk.rs",
        "begin_batch",
        &["EdgeRepository::lock_symmetric_pairs_conn"],
    ),
    // stamped: `EdgeRepository::is_in_force` on an edge the walk just wrote or
    // found on its own stamped transaction (`edges` under its row security); a
    // yes or no that decides only whether to wire the edge's factor. The read of
    // the factor itself takes the viewer.
    (
        "epigraph-service/src/ingest_walk.rs",
        "belief_edges",
        &["EdgeRepository::is_in_force"],
    ),
    // control check on the walk's own stamped transaction:
    // `GroupMembershipRepository::owner_group_control_conn` (does the ingesting
    // agent, the session principal, live-write the resolved claim's owning
    // group, for a label write; ownership P1). The claim and its owner group
    // are read through the viewer (`write_target_of`); the answer is a
    // control level, never a row.
    (
        "epigraph-service/src/ingest_walk.rs",
        "labels_for_resolved_claim",
        &["GroupMembershipRepository::owner_group_control_conn"],
    ),
    // resolves: `Viewer::resolve_conn`, the acting agent's live memberships, read
    // on the operator CLI's privileged ingest transaction, in a savepoint that is
    // always rolled back, to stamp that transaction with its principal
    // (`stamp_transaction_as`, which spends the viewer). The agent is the signer
    // the ingest already credits, never an argument; a failed read stamps
    // nothing and warns. It returns no row.
    (
        "epigraph-service/src/ingest_walk.rs",
        "stamp_privileged_ingest",
        &["Viewer::resolve_conn"],
    ),
    // no SQL: `spawn_ingest_embeds` queues the walk's embeddings on the host's
    // background tasks after `walk_document` returned (backlog 15f37caf split the
    // walk on `&Ctx` from this host-generic shell); it returns a count.
    (
        "epigraph-service/src/ingest_walk.rs",
        "walk_document_and_embed",
        &["spawn_ingest_embeds"],
    ),
    // opener: `begin_ingest_tx`; authority: `resolve_ingest_visibility`; stamped:
    // `PaperRepository::planned`, the `papers` row of the ingest's own declared scope on its
    // stamped transaction (forced row security since migration 246); it returns the id the write
    // would reuse, never another scope's row, or the id a new row is to take (derived for a public
    // row, random for a group's copy), read-only.
    (
        "epigraph-service/src/ingest_walk.rs",
        "preflight_write_authority",
        &[
            "PaperRepository::planned",
            "begin_ingest_tx",
            "resolve_ingest_visibility",
        ],
    ),
    // no SQL: `EdgeRepository::db_now` (`SELECT now()`, the clock the
    // neighbourhood's live-edge cut is taken at; it reads no row). stamped:
    // `PaperRepository::resolve_merged_conn`, one id on the tool's own stamped
    // read; migration 406's redirect answers it only to a session that may read
    // both the merged paper and the surviving one. `AgentRepository::merged_into`
    // likewise, by migration 476's redirect, for an author record.
    (
        "graph.rs",
        "get_neighborhood",
        &[
            "AgentRepository::merged_into",
            "EdgeRepository::db_now",
            "PaperRepository::resolve_merged_conn",
        ],
    ),
    // stamped: as `get_neighborhood` above, for the start node.
    (
        "graph.rs",
        "traverse",
        &[
            "AgentRepository::merged_into",
            "PaperRepository::resolve_merged_conn",
        ],
    ),
    // authority: flat `deprecate_workflow`'s retirement gate over the target and each cascaded
    // descendant, on the deprecation's own transaction (`begin_author_stamped_tx`, stamped from
    // the caller; ownership P1): `admins_group` (twice), whether the caller is a live admin of a
    // group (`GroupMembershipRepository::owner_group_control_conn` at `ControlVerb::Content` for
    // the caller's agent id and the stamp's writable groups, never the login's; one boolean);
    // `live_row_group_other_than`, the owner group of a live `workflows` row sharing the claim's
    // id when it differs from the claim's group (`WorkflowRepository::tenancy_of` and
    // `WorkflowRepository::retired_at_of` on the same stamped transaction, row security on
    // `workflows`, the reach `retire_if_live` then writes with). The group id only adds a
    // required admin check: it never admits, and no refusal names it.
    (
        "workflows.rs",
        "flat_workflow_admin",
        &["admins_group", "admins_group", "live_row_group_other_than"],
    ),
    // write: `EdgeRepository::create_symmetric_if_absent_returning_signed_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`; audit: `workflow_authority::record_workflow_write`
    // (a rival-workflow pair, backlog 41d7b27a; its gate `rival_workflows_gate` reads both
    // workflows through the viewer).
    // authority: `GroupMembershipRepository::session_can_write_group_conn` (#1255, backlog
    // 0239f852: for a non-public rival workflow, and for a public `claim_a` workflow (migration
    // 413: the edge is its source end's group's), whether the stamped session writes its owner
    // group, read from the session's own writable set; one boolean, no row). The workflows
    // themselves are read through the viewer.
    (
        "link_alternative.rs",
        "rival_workflows_gate",
        &[
            "GroupMembershipRepository::session_can_write_group_conn",
            "GroupMembershipRepository::session_can_write_group_conn",
        ],
    ),
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "link_alternative.rs",
        "do_link_alternative",
        &[
            "EdgeRepository::create_symmetric_if_absent_returning_signed_conn",
            "claim_helper::begin_author_stamped_tx",
            "epigraph_db::withhold_link_words_conn",
            "workflow_authority::record_workflow_write",
        ],
    ),
    // The batch twin of `do_link_epistemic` (backlog 2ab4d695): opener:
    // `claim_helper::begin_author_stamped_tx`; stamped: `screen_compound_target`
    // (the compound-target decomposition test, on the author-stamped transaction,
    // over the text the fn already read through the viewer); write (locks):
    // `EdgeRepository::lock_link_endpoints_shared`, `lock_link_facts` and
    // `lock_symmetric_pairs_conn`, advisory locks on the rows' claims, links and
    // symmetric pairs before the first row; they read nothing. Its endpoint
    // reads take the viewer.
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "batch_link_epistemic.rs",
        "batch_link_epistemic",
        &[
            "EdgeRepository::lock_link_endpoints_shared",
            "EdgeRepository::lock_link_facts",
            "EdgeRepository::lock_symmetric_pairs_conn",
            "claim_helper::begin_author_stamped_tx",
            "screen_compound_target",
            "withhold_link_words",
        ],
    ),
    // One batch row, the same steps as `do_link_epistemic`: write:
    // `upsert_link_edge`; authority: `EdgeRepository::owned_by_session`; audit:
    // `record_link_edge`. The wire and the refold take the viewer.
    (
        "batch_link_epistemic.rs",
        "write_row",
        &[
            "EdgeRepository::owned_by_session",
            "record_link_edge",
            "upsert_link_edge",
        ],
    ),
    // write: `upsert_link_edge` (`EdgeRepository::create_if_not_exists_signed_conn`,
    // `EdgeRepository::create_symmetric_if_absent_oriented_signed_conn`); opener:
    // `claim_helper::begin_author_stamped_tx`; authority: `EdgeRepository::owned_by_session`;
    // stamped: `screen_compound_target` (`contradiction_guard::decide`, backlog b4c2fc2f:
    // the compound-target decomposition test for a `contradicts` / `refutes` edge, read on the
    // author-stamped transaction before any write; the text it screens is the target the caller
    // already read through the viewer); audit: `record_link_edge`
    // (`WriteRecord::edge_created`).
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "link_epistemic.rs",
        "do_link_epistemic",
        &[
            "EdgeRepository::owned_by_session",
            "claim_helper::begin_author_stamped_tx",
            "record_link_edge",
            "screen_compound_target",
            "upsert_link_edge",
            "withhold_link_words",
        ],
    ),
    // stamped: `EdgeRepository::is_in_force`, a boolean about the edge the caller just
    // wrote or found, read under a rolled-back savepoint of its author-stamped
    // transaction (the belief-wiring step `link_epistemic` and `batch_link_epistemic` share).
    (
        "link_epistemic.rs",
        "wire_link_belief",
        &["EdgeRepository::is_in_force"],
    ),
    // write: `EdgeRepository::create_if_not_exists_signed_conn`,
    // `EdgeRepository::create_symmetric_if_absent_returning_signed_conn` (the symmetric
    // `related_to`, backlog 41d7b27a); opener:
    // `claim_helper::begin_author_stamped_tx`; authority: `AgentRepository::speaks_for` (the
    // `asserts` verb's source-agent rule, an allow or refuse over untenanted `agents` and operator
    // links), `EdgeRepository::owned_by_session`,
    // `GroupMembershipRepository::owner_group_control_conn` (ownership P1: an `executes`
    // adoption needs a live writer of the step claim's owner group, asked of the caller on the
    // stamped transaction, one control level, no row); stamped:
    // `EdgeRepository::reaches_in_force_conn` (migration 254's cycle-walk definer, which answers a
    // boolean), `WorkflowRepository::canonical_names_of`, `WorkflowRepository::head_by_canonical`,
    // `WorkflowRepository::workflows_executing_step_lineage`; untenanted:
    // `EntityTypeRepository::get_by_name_conn`; audit:
    // `workflow_authority::record_workflow_write`.
    // `workflow_authority::require_workflow_authority` now takes the viewer (its own entry).
    // authority: `GroupMembershipRepository::session_can_write_group_conn` (#1255, backlog
    // 0239f852: whether the stamped session writes a non-public workflow endpoint's owner group,
    // and a public source end's (migration 413: the reference is its source end's group's), read
    // from the session's own writable set; one boolean each, no row).
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "link_hierarchical.rs",
        "do_link_hierarchical",
        &[
            "AgentRepository::speaks_for",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "EdgeRepository::create_symmetric_if_absent_returning_signed_conn",
            "EdgeRepository::owned_by_session",
            "EdgeRepository::reaches_in_force_conn",
            "EntityTypeRepository::get_by_name_conn",
            "GroupMembershipRepository::owner_group_control_conn",
            "GroupMembershipRepository::session_can_write_group_conn",
            "GroupMembershipRepository::session_can_write_group_conn",
            "WorkflowRepository::canonical_names_of",
            "WorkflowRepository::canonical_names_of",
            "WorkflowRepository::head_by_canonical",
            "WorkflowRepository::workflows_executing_step_lineage",
            "WorkflowRepository::workflows_executing_step_lineage",
            "claim_helper::begin_author_stamped_tx",
            "epigraph_db::withhold_link_words_conn",
            "workflow_authority::record_workflow_write",
        ],
    ),
    // untenanted: `AgentRepository::get_by_id` for an `agent` endpoint (`agents` has no tenancy;
    // existence only); the claim and workflow arms read through the viewer.
    (
        "link_hierarchical.rs",
        "endpoint_exists",
        &["AgentRepository::get_by_id"],
    ),
    // write: `MatchCandidateRepo::promote_if_pending_conn`,
    // `MatchCandidateRepo::reject_if_pending`; opener: `claim_helper::begin_author_stamped_tx`;
    // untenanted: `MatchCandidateRepo::get`, `MatchCandidateRepo::new`. Raw pool: the
    // `MatchCandidateRepo` is built on `server.pool` (registered in `raw_pool_register.rs`).
    (
        "matching.rs",
        "decide_match_candidate",
        &[
            "MatchCandidateRepo::get",
            "MatchCandidateRepo::new",
            "MatchCandidateRepo::promote_if_pending_conn",
            "MatchCandidateRepo::reject_if_pending",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`; untenanted: `MatchCandidateRepo::get`,
    // `MatchCandidateRepo::new`; audit: `admin_cascade::record_deferral`; maintenance:
    // `maintenance::admin_cascade_session`. Raw pool: the `MatchCandidateRepo` is built on
    // `server.pool` (registered in `raw_pool_register.rs`).
    (
        "matching.rs",
        "retire_match_candidate",
        &[
            "MatchCandidateRepo::get",
            "MatchCandidateRepo::get",
            "MatchCandidateRepo::new",
            "admin_cascade::record_deferral",
            "claim_helper::begin_author_stamped_tx",
            "maintenance::admin_cascade_session",
        ],
    ),
    // write: `ClaimRepository::update_labels_conn`, `ClaimRepository::update_trace_id_conn`,
    // `EvidenceRepository::create`, `ReasoningTraceRepository::create`; opener:
    // `claim_helper::begin_author_stamped_tx_for`; authority:
    // `claim_helper::claim_tenancy_report`, `claim_helper::resolve_claim_visibility`; no SQL:
    // `claim_helper::embed_claim_author_stamped`.
    (
        "memory.rs",
        "memorize",
        &[
            "ClaimRepository::update_labels_conn",
            "ClaimRepository::update_trace_id_conn",
            "EvidenceRepository::create",
            "ReasoningTraceRepository::create",
            "WriteRecord::claim_created",
            "claim_helper::begin_author_stamped_tx_for",
            "claim_helper::claim_tenancy_report",
            "claim_helper::embed_claim_author_stamped",
            "claim_helper::resolve_claim_visibility",
        ],
    ),
    // audit: `host.audit_scoped`, the `ScopedPool` handed (inside the detached
    // write) to `recall::write_recall_audit`: the caller's own recall event,
    // written on a transaction stamped as the caller (`principal`), which
    // resolves only the caller's owner group (`recall_audit_owner_group`
    // below). Moved from `memory.rs`, where it was `server.scoped` (6c79d2df).
    // opener: `optional_read`, the savepoint on the page's own stamped read that
    // one degradable read runs in (backlog d6d73a05). It returns no row; the
    // read inside it is handed the viewer. Six: belief, lens, dispute,
    // diversity, the open-challenge count (backlog 9bc507f2) and the
    // `candidate_state` marks (backlog d24e7189).
    (
        "epigraph-service/src/recall.rs",
        "recall_post_embed",
        &[
            "host.audit_scoped",
            "optional_read",
            "optional_read",
            "optional_read",
            "optional_read",
            "optional_read",
            "optional_read",
        ],
    ),
    // opener: `recall::optional_read`, the savepoint the lens page's one
    // degradable read runs in, as in `recall_post_embed` above. It returns no
    // row; the read inside it (`viewer_lensed_belief_batch_conn`) is handed the
    // viewer (#1592, the viewer lens on recall and the belief route).
    (
        "epigraph-service/src/lens.rs",
        "viewer_lensed_page",
        &["recall::optional_read"],
    ),
    // write: `EvidenceRepository::create_with_source_url` (the caller's corroborating evidence
    // on the matched claim), `claim_helper::emit_verb_edge_best_effort` (its CORROBORATED edge), both
    // on the author-stamped transaction, after the claim's tenancy was read through the viewer
    // (`ClaimRepository::tenancy_of_conn`); opener: `claim_helper::begin_author_stamped_tx_for`;
    // authority: `ClaimRepository::claims_not_writable_on_session` (may the session write the
    // claim's group: ids only), `foreign_attach::is_foreign_public_claim` and
    // `foreign_attach::is_operator_team_public_claim` (a boolean each).
    (
        "novelty_gate.rs",
        "corroborate",
        &[
            "ClaimRepository::claims_not_writable_on_session",
            "EvidenceRepository::create_with_source_url",
            "claim_helper::begin_author_stamped_tx_for",
            "claim_helper::emit_verb_edge_best_effort",
            "foreign_attach::is_foreign_public_claim",
            "foreign_attach::is_operator_team_public_claim",
        ],
    ),
    // stamped: `PaperRepository::source_digest` (#1241: migration 377's digest
    // of the one paper row the same stamped read already found through the viewer; `papers` has
    // row security, and the answer is one BLAKE3 hex string, never claim content).
    (
        "paper_queries.rs",
        "query_paper",
        &["PaperRepository::source_digest"],
    ),
    // write: `EdgeRepository::create_signed`, `PerspectiveRepository::create`. Raw pool: both
    // writes run on `server.pool` (registered in `raw_pool_register.rs`).
    (
        "perspectives.rs",
        "create_perspective",
        &[
            "EdgeRepository::create_signed",
            "PerspectiveRepository::create",
        ],
    ),
    // write: `PerspectiveRepository::set_source_reliability_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`; authority:
    // `require_perspective_owner_or_admin` (over HTTP the perspective's owning agent, its
    // operator or a live delegate, or `claims:admin`; perspectives are agent-owned).
    (
        "perspectives.rs",
        "set_source_reliability",
        &[
            "PerspectiveRepository::set_source_reliability_conn",
            "claim_helper::begin_author_stamped_tx",
            "require_perspective_owner_or_admin",
        ],
    ),
    // no SQL: `record_iri_base` reads the server's configured public base URL
    // (the origin the export's record IRIs are minted under).
    (
        "prov_export.rs",
        "export_provenance_prov_o",
        &["record_iri_base"],
    ),
    // untenanted: `EntityRepository::find_by_name_and_type`, `EntityRepository::get`.
    (
        "rdf.rs",
        "entity_neighborhood",
        &[
            "EntityRepository::find_by_name_and_type",
            "EntityRepository::get",
        ],
    ),
    // untenanted: `EntityRepository::find_by_name_and_type`.
    (
        "rdf.rs",
        "query_triples",
        &[
            "EntityRepository::find_by_name_and_type",
            "EntityRepository::find_by_name_and_type",
        ],
    ),
    // stamped: `GroupMembershipRepository::visible_personal_group_conn`; resolves:
    // `Viewer::resolve`.
    (
        "epigraph-service/src/recall.rs",
        "recall_audit_owner_group",
        &[
            "GroupMembershipRepository::visible_personal_group_conn",
            "Viewer::resolve",
        ],
    ),
    // audit: `spawn_recall_audit`, handed the host for its `audit_scoped()`
    // pool and its detached runner: the caller's own recall event, written as
    // `recall`'s is. Moved from `recall.rs` (e4437f4d).
    // opener: `recall::optional_read`, the savepoint on the page's own stamped
    // read that the review-state read runs in.
    (
        "epigraph-service/src/recall_context.rs",
        "recall_with_context_core",
        &[
            "recall::optional_read",
            "spawn_recall_audit",
            "spawn_recall_audit",
        ],
    ),
    // write: `ClaimRepository::create_strict_signed`, `ClaimRepository::update_labels_conn`,
    // `claims::emit_verb_edge_best_effort` (the AUTHORED edge, and the `cites` edge onto the
    // workflow's claim only after `ClaimRepository::get_by_id` found it through the viewer):
    // the reporter's outcome companion (backlog c276b834), on the report's own transaction,
    // stamped from the reporter, at the tenancy its caller resolved from the reporter's
    // default. authority: `WorkflowRepository::plan_is_public`, a boolean about PUBLIC rows
    // only, which decides whether the `workflow:<id>` label is allowed; no row content; and
    // `ClaimRepository::resolve_write_decl`, the reporter's OWN default tenancy, resolved as
    // `submit_claim` resolves an omitted visibility (definer reads), on this transaction so a
    // replayed idempotency key never reaches it; it returns a decl, never row content.
    (
        "epigraph-service/src/workflow_outcome.rs",
        "write_outcome_companion",
        &[
            "ClaimRepository::create_strict_signed",
            "ClaimRepository::resolve_write_decl",
            "ClaimRepository::update_labels_conn",
            "WorkflowRepository::plan_is_public",
            "claims::emit_verb_edge_best_effort",
            "claims::emit_verb_edge_best_effort",
        ],
    ),
    // ── crate-root helpers a tool hands its viewer to (`src/*.rs`) ──
    //
    // The author's own viewer, resolved from the author id for a write stamped
    // from it; the two writes are on the author-stamped transaction, after the
    // claim was read or created through the viewer.
    // resolves: `Viewer::resolve`.
    (
        "epigraph-service/src/ctx.rs",
        "author_write_authority",
        &["Viewer::resolve"],
    ),
    // write: `emit_verb_edge_best_effort` (the AUTHORED edge, with the novelty
    // gate's telemetry since backlog c9e81bb0; `create_claim_idempotent` now
    // delegates here). (This entry and the next are keyed by their
    // service-crate path since backlog 371bd58a moved them.) no SQL on a table:
    // `CandidateStateRepository::arm_candidate_writes` / `disarm_candidate_writes`,
    // a `set_config` around a staged claim's INSERT.
    (
        "epigraph-service/src/claims.rs",
        "create_claim_idempotent_gated",
        &[
            "CandidateStateRepository::arm_candidate_writes",
            "CandidateStateRepository::disarm_candidate_writes",
            "emit_verb_edge_best_effort",
        ],
    ),
    // write: `ClaimRepository::update_truth_value_conn`.
    (
        "epigraph-service/src/claims.rs",
        "wire_ds_for_new_claim_in_tx",
        &["ClaimRepository::update_truth_value_conn"],
    ),
    // resolves: `Viewer::resolve`.
    ("src/claim_helper.rs", "write_viewer", &["Viewer::resolve"]),
    // write: `epigraph_ingest_executor::add_step`,
    // `epigraph_ingest_executor::record_caller_authorship`; opener:
    // `claim_helper::begin_caller_workflow_tx`; audit:
    // `workflow_authority::record_workflow_write`; no SQL:
    // `workflow_ingest::embed_created_workflow_claims`. `require_authority_over` now takes the
    // viewer (its own entry). stamped: `WorkflowRepository::embed_opt_out_any`, one boolean
    // about the workflow the step was just written to and every workflow executing the step
    // claim's lineage (migration 382), on the caller's workflow transaction under the
    // `workflows` table's forced row security; a row it cannot read answers "opted out".
    // definer: `WorkflowRepository::step_lineage_executors` (migration 219), that set's workflow
    // ids, unfiltered, kept server-side: they reach the caller only as that one boolean.
    (
        "step_ops.rs",
        "add_step",
        &[
            "WorkflowRepository::embed_opt_out_any",
            "WorkflowRepository::step_lineage_executors",
            "claim_helper::begin_caller_workflow_tx",
            "epigraph_ingest_executor::add_step_as",
            "epigraph_ingest_executor::record_caller_authorship",
            "workflow_authority::record_workflow_write",
            "workflow_ingest::embed_created_workflow_claims",
        ],
    ),
    // write: `epigraph_ingest_executor::delete_step`; opener:
    // `claim_helper::begin_caller_workflow_tx`; audit:
    // `workflow_authority::record_workflow_write`. `require_authority_over` now takes the viewer
    // (its own entry).
    (
        "step_ops.rs",
        "delete_step",
        &[
            "claim_helper::begin_caller_workflow_tx",
            "epigraph_ingest_executor::delete_step",
            "workflow_authority::record_workflow_write",
        ],
    ),
    // stamped: `WorkflowRepository::head_by_canonical`, the lineage head on the caller's workflow
    // transaction under the `workflows` table's forced row security; the authority decision then
    // takes the viewer.
    (
        "step_ops.rs",
        "require_authority_over",
        &["WorkflowRepository::head_by_canonical"],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`;
    // audit: `SecurityEventRepository::record_admin_borrow`, migration 439's definer, which
    // writes the borrow's audit row and its `admin_borrow_acts` record on the same borrowed
    // transaction and reads no content (it re-checks the token's grant and the server agent's
    // registration);
    // authority: `admin_borrowed_server_identity`, `require_owner_or_admin` (the act's claim,
    // and for a mark the canonical it is marked onto: ownership P1's owner-group gate).
    (
        "supersede.rs",
        "begin_claim_act",
        &[
            "SecurityEventRepository::record_admin_borrow",
            "admin_borrowed_server_identity",
            "claim_helper::begin_author_stamped_tx",
            "claim_helper::begin_author_stamped_tx",
            "require_owner_or_admin",
            "require_owner_or_admin",
        ],
    ),
    // write: `ClaimRepository::retract_act_conn`, on the act's stamped transaction, whose row
    // security decides write authority (the caller's stamp, or the server agent's on the
    // `claims:admin` borrow), as for supersede and mark_duplicate; maintenance:
    // `admin_session_or_deferral` (the `retraction` cause, recorded on the same transaction).
    (
        "supersede.rs",
        "retract_claim",
        &[
            "ClaimRepository::retract_act_conn",
            "admin_session_or_deferral",
        ],
    ),
    // write: `ClaimRepository::mark_duplicate_act_attributed_conn`; maintenance:
    // `admin_session_or_deferral`.
    (
        "supersede.rs",
        "mark_duplicate_pair",
        &[
            "ClaimRepository::mark_duplicate_act_attributed_conn",
            "admin_session_or_deferral",
        ],
    ),
    // write: `ClaimRepository::lock_dedup_sources_conn` (row locks),
    // `ClaimRepository::mark_duplicate_act_attributed_conn`, each on the one transaction
    // `begin_claim_act` (viewer) opened, whose owner-group gates decided the acts;
    // audit: `SecurityEventRepository::record_admin_borrow`, once for each further duplicate
    // whose gate borrowed (reads no content, as in `begin_claim_act`); maintenance: `maintenance::admin_cascade_session`, `admin_cascade::record_deferral`, after
    // the acts' gates.
    (
        "supersede.rs",
        "mark_duplicates_onto",
        &[
            "ClaimRepository::lock_dedup_sources_conn",
            "ClaimRepository::mark_duplicate_act_attributed_conn",
            "SecurityEventRepository::record_admin_borrow",
            "admin_cascade::record_deferral",
            "maintenance::admin_cascade_session",
        ],
    ),
    // write: `ClaimRepository::supersede_act_conn`; maintenance:
    // `supersede_session_or_deferral`; no SQL: `claim_helper::embed_claim_author_stamped`.
    (
        "supersede.rs",
        "supersede_claim",
        &[
            "ClaimRepository::supersede_act_conn",
            "claim_helper::embed_claim_author_stamped",
            "supersede_session_or_deferral",
        ],
    ),
    // maintenance: `maintenance::admin_cascade_session`; no SQL:
    // `claim_helper::embed_claim_author_stamped`.
    (
        "supersede.rs",
        "unmark_duplicate",
        &[
            "claim_helper::embed_claim_author_stamped",
            "maintenance::admin_cascade_session",
        ],
    ),
    // authority: `ClaimRepository::session_may_unmark_conn`.
    (
        "supersede.rs",
        "unmark_gate",
        &[
            "ClaimRepository::session_may_unmark_conn",
            "ClaimRepository::session_may_unmark_conn",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`; write: the migration 263 definers
    // (`PersonTeamGroupRepository::create_conn` / `invite_conn` / `accept_conn` /
    // `decline_conn`) on that author-stamped transaction, which act only for the stamped
    // principal (a live admin of a person-made group invites; only the invitee answers) and
    // return the ids they wrote (backlog triage T75, #1024).
    (
        "team_groups.rs",
        "accept_group_invitation",
        &[
            "PersonTeamGroupRepository::accept_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    (
        "team_groups.rs",
        "create_team_group",
        &[
            "PersonTeamGroupRepository::create_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    (
        "team_groups.rs",
        "decline_group_invitation",
        &[
            "PersonTeamGroupRepository::decline_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    (
        "team_groups.rs",
        "invite_to_group",
        &[
            "PersonTeamGroupRepository::invite_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // stamped: `PersonTeamGroupRepository::my_groups_conn` and `my_invitations_conn` run on the
    // caller's viewer-stamped transaction (`ScopedPool::begin_as`, rolled back) and read only the
    // stamped principal's own rows through 263's definers (its live memberships, its pending
    // invitations).
    (
        "team_groups.rs",
        "list_my_groups",
        &[
            "PersonTeamGroupRepository::my_groups_conn",
            "PersonTeamGroupRepository::my_invitations_conn",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`.
    (
        "visibility.rs",
        "narrow_claims",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`.
    (
        "visibility.rs",
        "publicize_claims",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // write: `ClaimRepository::set_agent_default_conn`; opener:
    // `claim_helper::begin_author_stamped_tx`; stamped: `ClaimRepository::writable_teams`.
    (
        "visibility.rs",
        "set_default_group",
        &[
            "ClaimRepository::set_agent_default_conn",
            "ClaimRepository::writable_teams",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // write: `AgentRepository::set_profile_visibility_conn` (310's definer, the
    // stamped principal's own row); opener: `claim_helper::begin_author_stamped_tx`.
    (
        "visibility.rs",
        "set_profile_visibility",
        &[
            "AgentRepository::set_profile_visibility_conn",
            "claim_helper::begin_author_stamped_tx",
        ],
    ),
    // opener: `claim_helper::begin_author_stamped_tx`.
    (
        "visibility.rs",
        "share_claims_with_team",
        &["claim_helper::begin_author_stamped_tx"],
    ),
    // authority: the workflow authority rule's two arms (`owner_group_arm`, the caller's
    // owner-group control; `admin_arm`, the audited claims:admin path), each an allow or refuse
    // on `conn` (ownership P1 removed the submitter, operator and delegate arms); stamped:
    // `WorkflowRepository::submitter_of`, the `workflows` row on the caller's connection under
    // its forced row security. (`caller_view_of` is handed the viewer since backlog bdc96181,
    // and reads through it on `conn` instead of resolving one on `server.pool`.)
    (
        "workflow_authority.rs",
        "require_workflow_authority",
        &[
            "WorkflowRepository::submitter_of",
            "admin_arm",
            "owner_group_arm",
        ],
    ),
    // authority: `owner_group_arm` (the stdio agent's owner-group control; ownership P1 removed
    // the operator and delegate arms); resolves: `Viewer::resolve`. Raw pool:
    // `Viewer::resolve` reads memberships on `server.pool`.
    (
        "workflow_authority.rs",
        "stdio_workflow_authority",
        &["Viewer::resolve", "owner_group_arm"],
    ),
    // audit: `audit_admin_workflow_write`, the admin arm's `workflows.admin_write`
    // row for a report that counts toward promotion, written through migration
    // 112's definer on the report's own transaction (it reads no tenant row).
    // The authority read itself is `require_workflow_authority`, handed the
    // viewer.
    (
        "workflow_authority.rs",
        "standing",
        &["audit_admin_workflow_write"],
    ),
    // write: `BehavioralExecutionRepository::create_reported` (the step rows,
    // stamped by the database from the workflow or the reporter, migration
    // 363). standing: `standing` (the `ReporterStandingProbe`, which reads the
    // caller's authority on the same stamped transaction with its own viewer:
    // `workflow_authority.rs::ReporterAuthority`) and
    // `require_outsider_write_group` (reads `epigraph_writer_group()`, the
    // session's own write group, no tenant row). no row: `lock_outcome_companion`
    // takes the advisory lock of the reporter's own companion.
    (
        "workflow_hierarchical.rs",
        "do_report_hierarchical_outcome_as",
        &[
            "BehavioralExecutionRepository::create_reported",
            "require_outsider_write_group",
            "standing",
            "workflow_outcome::lock_outcome_companion",
        ],
    ),
    // stamped: `WorkflowRunRepository::find_own` (migration 425's `workflow_runs`,
    // no tenancy columns, read on the report's stamped transaction; row security
    // admits only the session principal's own runs and the query names that
    // principal too).
    (
        "workflow_hierarchical.rs",
        "require_locked_run",
        &["WorkflowRunRepository::find_own"],
    ),
    // stamped: `WorkflowRepository::find_hierarchical_by_embedding`,
    // `WorkflowRepository::search_hierarchical_by_text`.
    (
        "workflow_hierarchical.rs",
        "find_workflow_hierarchical",
        &[
            "WorkflowRepository::find_hierarchical_by_embedding",
            "WorkflowRepository::search_hierarchical_by_text",
        ],
    ),
    // stamped: `WorkflowRepository::list_hierarchical_lineage_heads` (on the caller's
    // `read_as`; `workflows` row security returns exactly the rows the stamp reads).
    (
        "workflow_hierarchical.rs",
        "list_workflows",
        &["WorkflowRepository::list_hierarchical_lineage_heads"],
    ),
    // write: `WorkflowRepository::set_portability` (the row's two portability `metadata` keys only, on the
    // caller's transaction; migration 237's owner-scoped UPDATE policy matches only a writer of
    // the owner group, and a zero count is refused); opener:
    // `claim_helper::begin_caller_workflow_tx`; stamped: `WorkflowRepository::stored_portability`
    // (under the `workflows` forced row security, an unreadable row is not found) and
    // `WorkflowRepository::lock_stored_portability` (after the gate; the locking read is
    // owner-scoped by 237 as the UPDATE is); authority: `WorkflowRepository::tenancy_of` (the
    // locked row's owner group, on the caller-stamped transaction) and
    // `epigraph_ingest_executor::caller_writes_group_now` (whether the caller writes it now; one
    // boolean, no row); audit: `workflow_authority::record_workflow_write`.
    (
        "workflow_hierarchical.rs",
        "set_workflow_portability",
        &[
            "WorkflowRepository::tenancy_of",
            "WorkflowRepository::set_portability",
            "epigraph_ingest_executor::caller_writes_group_now",
            "WorkflowRepository::stored_portability",
            "WorkflowRepository::lock_stored_portability",
            "claim_helper::begin_caller_workflow_tx",
            "workflow_authority::record_workflow_write",
        ],
    ),
    // stamped: `WorkflowRepository::stored_portability`, on the run's own viewer-stamped
    // transaction (`begin_as`) under the `workflows` forced row security.
    (
        "workflow_run.rs",
        "start_workflow_run",
        &["WorkflowRepository::stored_portability"],
    ),
    // resolves: `Viewer::resolve`. Raw pool: `Viewer::resolve` reads memberships on
    // `server.pool`.
    ("workflow_ingest.rs", "caller_viewer", &["Viewer::resolve"]),
    // no SQL: `embed_created_workflow_claims`, `store_workflow_goal_embedding`.
    (
        "workflow_ingest.rs",
        "do_ingest_workflow",
        &[
            "embed_created_workflow_claims",
            "store_workflow_goal_embedding",
        ],
    ),
    // write: `epigraph_ingest_executor::execute_workflow_ingest_plan`.
    (
        "workflow_ingest.rs",
        "do_ingest_workflow_via_pool",
        &["epigraph_ingest_executor::execute_workflow_ingest_plan"],
    ),
    // write: `WorkflowRepository::record_submitter`,
    // `epigraph_ingest_executor::record_caller_authorship`; opener:
    // `claim_helper::begin_caller_workflow_tx`; stamped: `WorkflowRepository::ingest_anchors`;
    // audit: `workflow_authority::audit_admin_workflow_write`,
    // `workflow_authority::record_caller_workflow_write`.
    // `workflow_authority::require_workflow_authority` now takes the viewer (its own entry).
    // write: `record_ingest_embed_opt_out`, the row's `embed_opt_out` on the ingest's own
    // transaction (migration 382), returning the row's one flag.
    // authority: `workflow_authority::plan_admin_act`, whether the token's own client
    // record still grants `claims:admin` to the caller, which the plan definers check
    // again on the write. It reads no content; untenanted: `oauth_clients`.
    (
        "workflow_ingest.rs",
        "execute_workflow_ingest_with_inserted",
        &[
            "WorkflowRepository::ingest_anchors",
            "WorkflowRepository::record_submitter",
            "claim_helper::begin_caller_workflow_tx",
            "claim_helper::begin_caller_workflow_tx",
            "epigraph_ingest_executor::record_caller_authorship",
            "record_ingest_embed_opt_out",
            "workflow_authority::audit_admin_workflow_write",
            "workflow_authority::plan_admin_act",
            "workflow_authority::record_caller_workflow_write",
        ],
    ),
    // no SQL: `embed_created_workflow_claims`, `store_workflow_goal_embedding`.
    (
        "workflow_ingest.rs",
        "improve_workflow_hierarchy",
        &[
            "embed_created_workflow_claims",
            "store_workflow_goal_embedding",
        ],
    ),
    // stamped: `WorkflowRepository::max_generation_by_canonical`.
    (
        "workflow_ingest.rs",
        "improve_workflow_hierarchy_via_pool",
        &["WorkflowRepository::max_generation_by_canonical"],
    ),
    // opener: `claim_helper::begin_caller_workflow_tx`, the caller's own stamp, rolled back
    // after the read. authority: `epigraph_ingest_executor::lineage_name_taken_conn`, whether
    // the ingest's canonical_name already names a lineage (a stamped head lookup and the
    // hidden-rows boolean), read so an ingest that cannot match sends no goal text to the
    // embedder (backlog 1e56802f); it answers one boolean and reports nothing. The match
    // itself is `workflows::matching_workflow`, handed the viewer.
    (
        "workflow_ingest.rs",
        "ingest_goal_match",
        &[
            "claim_helper::begin_caller_workflow_tx",
            "epigraph_ingest_executor::lineage_name_taken_conn",
        ],
    ),
    // stamped: `WorkflowRepository::max_generation_by_canonical`, on the caller's `read_as`
    // (a server with no ScopedPool is refused there; backlog 4cbd4192 removed the raw-pool
    // fallback).
    (
        "workflow_ingest.rs",
        "lineage_max_generation",
        &["WorkflowRepository::max_generation_by_canonical"],
    ),
    // write: `ClaimRepository::retire_for_workflow_deprecation`,
    // `WorkflowRepository::lock_lineages_for_deprecation`,
    // `WorkflowRepository::retire_if_live`; opener:
    // `claim_helper::begin_caller_workflow_tx`; stamped: `WorkflowRepository::canonical_names_of`,
    // `executed_structural_claims`, `lineage_descendants`, on the caller's transaction under the
    // `workflows` forced row security; authority: `WorkflowRepository::name_has_hidden_rows_conn`
    // (a boolean that refuses a name with hidden rows) and `refuse_a_live_row_left_behind`
    // (refuses unless the row now reads deprecated); audit:
    // `workflow_authority::record_workflow_write`.
    (
        "workflows.rs",
        "deprecate_hierarchical_workflow",
        &[
            "ClaimRepository::retire_for_workflow_deprecation",
            "WorkflowRepository::canonical_names_of",
            "WorkflowRepository::executed_structural_claims",
            "WorkflowRepository::lineage_descendants",
            "WorkflowRepository::lock_lineages_for_deprecation",
            "WorkflowRepository::name_has_hidden_rows_conn",
            "WorkflowRepository::retire_if_live",
            "claim_helper::begin_caller_workflow_tx",
            "refuse_a_live_row_left_behind",
            "workflow_authority::record_workflow_write",
        ],
    ),
    // write: `ClaimRepository::deprecate_claim_if_current`, `WorkflowRepository::retire_if_live`
    // (the root and each cascaded child); opener:
    // `claim_helper::begin_author_stamped_tx`; stamped: `WorkflowRepository::exists`; authority:
    // `refuse_a_live_row_left_behind` (refuses unless the row now reads deprecated).
    // `deprecate_hierarchical_workflow` now takes the viewer (its own entry).
    // no SQL: `EdgeRepository::db_now` (`SELECT now()`, the clock the flat
    // cascade judges a withdrawn lineage link on; it reads no table).
    (
        "workflows.rs",
        "deprecate_workflow",
        &[
            "ClaimRepository::deprecate_claim_if_current",
            "EdgeRepository::db_now",
            "WorkflowRepository::exists",
            "WorkflowRepository::retire_if_live",
            "claim_helper::begin_author_stamped_tx",
            "refuse_a_live_row_left_behind",
        ],
    ),
    // untenanted: `BehavioralExecutionRepository::rolling_success_rate`.
    (
        "workflows.rs",
        "enrich_workflow_result",
        &["BehavioralExecutionRepository::rolling_success_rate"],
    ),
    // stamped: `WorkflowRepository::search_hierarchical_by_text`; untenanted:
    // `BehavioralExecutionRepository::behavioral_affinity_hierarchical`.
    (
        "workflows.rs",
        "find_workflow_post_embed",
        &[
            "BehavioralExecutionRepository::behavioral_affinity_hierarchical",
            "WorkflowRepository::search_hierarchical_by_text",
        ],
    ),
    // stamped: `WorkflowRepository::max_generation_by_canonical`.
    (
        "workflows.rs",
        "hierarchical_workflow_result",
        &["WorkflowRepository::max_generation_by_canonical"],
    ),
    // opener: `claim_helper::begin_caller_workflow_tx`. Since backlog triage T85 (#1031) the
    // match itself (the head lookups, the hidden-row and caller-owner checks) runs in
    // `epigraph_ingest_executor::matching_workflow_conn`, which is handed the caller's viewer,
    // on that transaction, rolled back after the read.
    (
        "workflows.rs",
        "matching_workflow",
        &["claim_helper::begin_caller_workflow_tx"],
    ),
    // write: `BehavioralExecutionRepository::create` (since migration 240 on the author's stamped
    // transaction, the second opener: the run carries its workflow's tenancy),
    // `ClaimRepository::update_truth_value_conn`, `EvidenceRepository::create`; opener:
    // `claim_helper::begin_author_stamped_tx`; authority:
    // `foreign_attach::is_foreign_public_claim`. The dispatch probe is
    // `WorkflowRepository::viewer_reads_row` on the caller's `read_as` (backlog 4cbd4192 removed
    // the no-ScopedPool `WorkflowRepository::exists` fallback on `server.pool`). no row:
    // `workflow_outcome::lock_outcome_companion`, as in `do_report_hierarchical_outcome_as`.
    (
        "workflows.rs",
        "report_workflow_outcome",
        &[
            "BehavioralExecutionRepository::create",
            "ClaimRepository::update_truth_value_conn",
            "EvidenceRepository::create",
            "claim_helper::begin_author_stamped_tx",
            "claim_helper::begin_author_stamped_tx",
            "foreign_attach::is_foreign_public_claim",
            "workflow_outcome::lock_outcome_companion",
        ],
    ),
    // no SQL: `workflow_ingest::embed_created_workflow_claims`,
    // `workflow_ingest::store_workflow_goal_embedding`.
    (
        "workflows.rs",
        "store_workflow",
        &[
            "workflow_ingest::embed_created_workflow_claims",
            "workflow_ingest::store_workflow_goal_embedding",
        ],
    ),
    // untenanted: `EmbeddingSpaceRepository::list` reads `embedding_spaces`, the registry of
    // embedding spaces, which names no claim and no group.
    (
        "epigraph-service/src/spaces.rs",
        "resolve_space",
        &["EmbeddingSpaceRepository::list"],
    ),
];

/// The crate-root helpers a tool hands its viewer to (`claim_helper.rs`,
/// `maintenance.rs`, `write_identity.rs`, ..), keyed `src/<name>.rs` so they
/// cannot collide with a `tools/` file. Without them a tool's call that passes
/// the viewer into one would count as viewed with the helper's own body never
/// read. `server.rs` is left out: its `#[tool]` methods take `&self` and only
/// resolve the viewer and delegate to `src/tools/` (measured 2026-11-22).
///
/// The service crate's root files are read too, keyed
/// `epigraph-service/src/<name>.rs`: the tenancy entry points the tools hand
/// their viewer and their server to (`author_write_authority`, `read_as`,
/// `write_identity`) moved there from `claim_helper.rs`, `tools/viewer.rs` and
/// `server.rs` (backlog 30133ca8), and a scan of this crate alone would stop
/// reading their bodies. The service crate is read WITH its subdirectories,
/// keyed by their path (`epigraph-service/src/rulings_docket/record.rs`): a
/// core moved into a module directory would otherwise leave every lint here
/// without a word (backlog 3ed8be55). This crate's own `src/` stays one level
/// deep, since `src/tools/` is [`tool_files`]' and would be read twice.
fn root_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let roots = [
        (
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            "src",
            false,
        ),
        (
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/src"),
            "epigraph-service/src",
            true,
        ),
    ];
    for (dir, key, recurse) in roots {
        let mut dirs = vec![(dir, key.to_string())];
        while let Some((dir, key)) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if recurse && path.is_dir() {
                    let sub = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .expect("utf-8 dir name")
                        .to_string();
                    dirs.push((path, format!("{key}/{sub}")));
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("utf-8 file name")
                    .to_string();
                if key == "src" && name == "server.rs" {
                    continue;
                }
                out.push((
                    format!("{key}/{name}"),
                    std::fs::read_to_string(&path).expect("read src file"),
                ));
            }
        }
    }
    out.sort();
    out
}

fn measure_tools() -> (Measured, usize, usize, Population) {
    let mut out = Measured::new();
    let mut pop = Population::new();
    let (mut n_fns, mut n_calls) = (0, 0);
    for (file, src) in tool_files().into_iter().chain(root_files()) {
        let (f, c) = viewer_calls::measure_source(&file, &src, &TOOLS, &mut out, &mut pop);
        n_fns += f;
        n_calls += c;
    }
    (out, n_fns, n_calls, pop)
}

/// In a tool fn that holds a viewer, every database call whose arguments and
/// statement do not spend that viewer is named in [`REVIEWED_CALLS`] (backlog
/// ada8ee55).
#[test]
fn every_unviewed_database_call_in_a_viewer_tool_fn_is_reviewed() {
    let (measured, _, _, _) = measure_tools();
    let report = viewer_calls::drift(&measured, &viewer_calls::register(REVIEWED_CALLS));
    assert!(
        report.is_empty(),
        "viewer-holding MCP tool fns' unviewed database calls drifted from REVIEWED_CALLS.\n\
         A NEW call is a repo call, statement or helper handed the server, in a fn that \
         holds a viewer, with neither the viewer in its arguments nor a spend marker in \
         its statement: give it the viewer, or read it and register it with a reason \
         class. A GONE call must be removed from REVIEWED_CALLS.\n{report}"
    );
}

/// The population is the tool layer's viewer surface, not a corner of it.
#[test]
fn the_per_call_scanner_sees_the_whole_tool_viewer_surface() {
    let (measured, fns, calls, pop) = measure_tools();
    eprintln!(
        "population: {fns} viewer-holding tool fns, {calls} database calls, {} with an \
         unviewed call, {} unviewed calls",
        measured.len(),
        measured.values().map(Vec::len).sum::<usize>()
    );
    for (file, f) in [
        // The ten-statement enrichment read this file was written for.
        (
            "epigraph-service/src/recall_context.rs",
            "fetch_batched_context",
        ),
        // A viewer resolved in the body (`Viewer::resolve`), not a parameter.
        ("epigraph-service/src/recall.rs", "recall_audit_owner_group"),
        ("workflow_authority.rs", "stdio_workflow_authority"),
        // A viewer destructured from a struct (`let ReporterAuthority {
        // viewer, .. } = *self;`), not a parameter.
        ("workflow_authority.rs", "standing"),
    ] {
        assert!(
            pop.contains(&(file.to_string(), f.to_string())),
            "{file}::{f} holds a viewer and must be in the measured population"
        );
    }
    // A maintenance session (`admin_cascade_session`) and a raw-pool write are
    // database handles the scanner must see.
    let key = ("supersede.rs".to_string(), "unmark_duplicate".to_string());
    assert!(
        measured
            .get(&key)
            .is_some_and(|l| l.iter().any(|x| x == "maintenance::admin_cascade_session")),
        "the maintenance-session open in unmark_duplicate must be measured: {:?}",
        measured.get(&key)
    );
    // Floors about 2% under the measurement: a scanner regression that drops
    // fns with no unviewed call (which the register cannot see) fails here.
    // Removing real tool code can trip them too; re-measure and lower them in
    // the same change, with the new numbers.
    assert!(
        fns >= 206,
        "found {fns} viewer-holding tool fns; measured 211 on 2026-11-22 (199 under \
         src/tools/, 12 in the crate-root helpers)"
    );
    assert!(
        calls >= 773,
        "found {calls} database calls in them; measured 789 on 2026-11-22"
    );
}

fn tool_unviewed(src: &str) -> Measured {
    let mut out = Measured::new();
    viewer_calls::measure_source("fixture.rs", src, &TOOLS, &mut out, &mut Population::new());
    out
}

fn tool_labels(m: &Measured, f: &str) -> Vec<String> {
    m.get(&("fixture.rs".to_string(), f.to_string()))
        .cloned()
        .unwrap_or_default()
}

/// The defect the per-call register exists for, which the fn-level check
/// above cannot see: a viewer spent on one statement while the content read
/// beside it runs without it.
#[test]
fn the_per_call_register_sees_a_viewer_spent_on_the_wrong_statement() {
    let src = r##"
pub async fn content_beside_a_count(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    id: Uuid,
) -> Result<CallToolResult, McpError> {
    let mut read = server.read_as(viewer, "content_beside_a_count").await?;
    let sql = viewer.splice("SELECT count(*) FROM claims c WHERE true /* {VISIBILITY:c} */", 1);
    let n: i64 = sqlx::query_scalar(&sql).fetch_one(&mut *read).await?;
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(&server.pool)
        .await?;
    success_json(&(n, content))
}
"##;
    assert!(
        unspent_offenders(&viewer_taking_fns_in("fixture.rs", src)).is_empty(),
        "the fn-level check passes this fn: it spends its viewer once"
    );
    assert_eq!(
        tool_labels(&tool_unviewed(src), "content_beside_a_count"),
        vec!["sqlx::query_scalar(SELECT).fetch_one"],
        "the per-call scan reports exactly the unviewed content read"
    );
}

/// The tool layer's handle shapes: the server's pool, its stamped read, a
/// helper handed the server, a maintenance session, a transaction returned in
/// a tuple, and a viewer the fn resolves itself.
#[test]
fn the_per_call_scanner_reads_the_tool_layer_shapes() {
    let src = r##"
pub async fn handles(server: &EpiGraphMcpFull, viewer: &epigraph_db::visibility::Viewer, id: Uuid) -> R {
    let a = Repo::get(&server.pool, id).await?;
    let b = Repo::get_as(&server.pool, viewer, id).await?;
    let mut read = server.read_as(viewer, "handles").await?;
    let c = Repo::get(&mut *read, id).await?;
    let d = helper(server, id).await?;
    let e = helper_as(server, viewer, id).await?;
    let f = Repo::get_in(&mut *read, viewer.writable_groups()).await?;
    read.commit().await?;
    Ok((a, b, c, d, e, f))
}

pub async fn sessions(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> R {
    let (mut tx, actor, _) = begin_claim_act(server, viewer, id).await?;
    let g = Repo::write(&mut tx, id).await?;
    let session = crate::maintenance::admin_cascade_session(server).await;
    let h = Repo::cascade(&mut session, id).await?;
    Ok((g, h, actor))
}

pub async fn resolves_its_own(server: &EpiGraphMcpFull, caller: Uuid) -> R {
    let viewer = epigraph_db::visibility::Viewer::resolve(&server.pool, caller).await?;
    let i = Repo::get_as(&server.pool, &viewer, caller).await?;
    let j = Repo::get(&server.pool, caller).await?;
    Ok((i, j))
}

pub async fn holds_no_viewer(server: &EpiGraphMcpFull, id: Uuid) -> R {
    Repo::get(&server.pool, id).await
}
"##;
    let m = tool_unviewed(src);
    assert_eq!(
        tool_labels(&m, "handles"),
        vec!["Repo::get", "Repo::get", "Repo::get_in", "helper"],
        "a raw-pool read, a read on the stamped connection that does not pass the \
         viewer (stamping is not a spend), a helper handed the server, and a scalar \
         projection of the viewer are all unviewed"
    );
    assert_eq!(
        tool_labels(&m, "sessions"),
        vec![
            "Repo::cascade",
            "Repo::write",
            "maintenance::admin_cascade_session"
        ],
        "a transaction opened by a `begin*` helper (handed the viewer, so viewed) and \
         returned in a tuple, and a maintenance session opened from the server, are \
         connections; the session open is itself a call handed the server"
    );
    assert_eq!(
        tool_labels(&m, "resolves_its_own"),
        vec!["Repo::get", "Viewer::resolve"],
        "a fn that resolves its own viewer holds it: its calls are measured against it"
    );
    assert!(
        !m.contains_key(&("fixture.rs".to_string(), "holds_no_viewer".to_string())),
        "a fn that holds no viewer is not in the population"
    );
}

/// A viewer that arrives inside a struct and is destructured (`let Ctx {
/// server, viewer, .. } = *ctx;`) is held: the fn is in the population and the
/// destructured server's pool is a database handle.
#[test]
fn the_per_call_scanner_reads_a_viewer_destructured_from_a_struct() {
    let src = r##"
struct Ctx<'a> {
    server: &'a EpiGraphMcpFull,
    viewer: &'a epigraph_db::visibility::Viewer,
    #[allow(dead_code)]
    pub(crate) run_tag: &'a str,
}

async fn apply(ctx: &Ctx<'_>, id: Uuid) -> R {
    let Ctx { server, viewer, .. } = *ctx;
    let n = Repo::count_as(&server.pool, viewer).await?;
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(&server.pool)
        .await?;
    Ok((n, content))
}

async fn renamed(ctx: &Ctx<'_>, id: Uuid) -> R {
    let Ctx {
        server: s,
        viewer: v,
        ..
    } = *ctx;
    let c = Repo::get(&s.pool, id).await?;
    let d = Repo::get_as(&s.pool, v, id).await?;
    Ok((c, d))
}
"##;
    let m = tool_unviewed(src);
    assert_eq!(
        tool_labels(&m, "apply"),
        vec!["sqlx::query_scalar(SELECT).fetch_one"],
        "a destructured viewer is held, and the unviewed content read on the \
         destructured server's pool is reported"
    );
    assert_eq!(
        tool_labels(&m, "renamed"),
        vec!["Repo::get"],
        "a field bound under another name (`server: s`, `viewer: v`) is classified \
         by the field's declared type"
    );
}

/// `server.scoped` is a database handle (a helper handed it runs SQL), an
/// `Option` test on it is not a call, and a maintenance session returned by
/// the supersede helpers beside a deferral status is a connection.
#[test]
fn the_per_call_scanner_reads_the_scoped_pool_and_returned_maintenance_sessions() {
    let src = r##"
pub async fn audit_on_scoped(server: &EpiGraphMcpFull, viewer: &Viewer, principal: Option<Uuid>) -> R {
    let rows = Repo::list_as(&server.pool, viewer).await?;
    if server.scoped.is_some() {
        tracing::debug!("stamped");
    }
    let scoped = server.scoped.clone();
    write_audit(scoped.as_ref(), principal).await?;
    Ok(rows)
}

pub async fn cascade_after_gate(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> R {
    let mut tx = begin_claim_write(server, viewer).await?;
    let (mut session, deferred) = if id.is_nil() {
        (None, None)
    } else {
        let (session, status) =
            crate::tools::supersede::admin_session_or_deferral(server, &mut tx, &id).await?;
        (session, Some(status))
    };
    let report = match (session.as_mut(), deferred) {
        (Some(session), _) => Some(admin_cascade::apply_after(session.conn(), &id).await),
        (None, _) => None,
    };
    Ok(report)
}
"##;
    let m = tool_unviewed(src);
    assert_eq!(
        tool_labels(&m, "audit_on_scoped"),
        vec!["write_audit"],
        "a helper handed `server.scoped` is a database call; `scoped.is_some()` is not"
    );
    assert_eq!(
        tool_labels(&m, "cascade_after_gate"),
        vec![
            "admin_cascade::apply_after",
            "supersede::admin_session_or_deferral"
        ],
        "the session `admin_session_or_deferral` returns is a connection, so the \
         cascade run on it without the viewer is reported"
    );
}

/// The per-call marker counts `visibility = 'public'` only as a filter. In a
/// projection it hides no row; on another receiver `.splice(` is not this
/// fn's viewer.
#[test]
fn the_per_call_marker_counts_only_a_filtering_predicate() {
    let src = r##"
pub async fn projected(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> R {
    let _ = viewer;
    let row: (String, bool) = sqlx::query_as(
        "SELECT c.content, c.visibility = 'public' FROM claims c WHERE c.id = $1",
    )
    .bind(id)
    .fetch_one(&server.pool)
    .await?;
    Ok(row)
}

pub async fn filtered(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> R {
    let row: (String,) = sqlx::query_as(
        "SELECT c.content FROM claims c WHERE c.id = $1 \
         AND ($2::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($3))",
    )
    .bind(id)
    .bind(viewer.is_bypass())
    .fetch_one(&server.pool)
    .await?;
    Ok(row)
}
"##;
    let m = tool_unviewed(src);
    assert_eq!(
        tool_labels(&m, "projected"),
        vec!["sqlx::query_as(SELECT).fetch_one"],
        "a raw-pool content read whose only marker is a projected column is unviewed"
    );
    assert_eq!(
        tool_labels(&m, "filtered"),
        Vec::<String>::new(),
        "the marker in predicate position is a spend"
    );
}

/// Viewer-carrier structs (a struct with a `Viewer` field) are an exact,
/// reviewed set, and every fn that takes one as a parameter is in the
/// population. A carrier read through field access (`ctx.viewer`) rather than
/// destructured would not be: adding one fails here first.
#[test]
fn viewer_carrier_structs_are_reviewed() {
    let files: Vec<(String, String)> = tool_files().into_iter().chain(root_files()).collect();
    let mut carriers = Vec::new();
    for (file, src) in &files {
        let (code, _) = viewer_calls::views(src);
        for name in viewer_calls::viewer_carriers(&viewer_calls::struct_fields(&code)) {
            carriers.push((file.clone(), name));
        }
    }
    assert_eq!(
        carriers,
        vec![
            // Migration 363: a hierarchical outcome report's standing probe;
            // `ReporterStandingProbe::standing` destructures it.
            (
                "workflow_authority.rs".to_string(),
                "ReporterAuthority".to_string(),
            ),
        ],
        "the structs that carry a viewer into a tool fn changed; check that every fn \
         receiving one is measured (destructure it, or teach the scanner its access \
         shape), then update this list"
    );
    let (_, _, _, pop) = measure_tools();
    let takes_carrier = |h: &viewer_calls::FnHeader| {
        h.params.iter().any(|(_, ty)| {
            carriers
                .iter()
                .any(|(_, c)| ty.trim_start_matches('&').starts_with(c.as_str()))
        })
    };
    let mut takers = Vec::new();
    for (file, src) in &files {
        let (code, sql) = viewer_calls::views(src);
        for h in viewer_calls::fn_headers(&code, &sql) {
            if takes_carrier(&h) {
                takers.push((file.clone(), h.name.clone()));
                assert!(
                    pop.contains(&(file.clone(), h.name.clone())),
                    "{file}::{} takes a viewer-carrier struct but is not in the measured \
                     population",
                    h.name
                );
            }
        }
    }
    // No tool fn takes a carrier as a PARAMETER today: the one carrier is
    // `&self` of its own trait impl, which the header scan does not type. So
    // the scan is calibrated on a fixture (it still recognises a taker), and
    // the real carrier's destructuring fn is pinned in the population by name.
    assert_eq!(takers, Vec::<(String, String)>::new());
    let (code, sql) = viewer_calls::views(
        "async fn takes_one(ctx: &ReporterAuthority<'_>, n: i32) -> R { Ok(n) }\n\
         async fn takes_none(n: i32) -> R { Ok(n) }\n",
    );
    let seen: Vec<String> = viewer_calls::fn_headers(&code, &sql)
        .iter()
        .filter(|h| takes_carrier(h))
        .map(|h| h.name.clone())
        .collect();
    assert_eq!(
        seen,
        vec!["takes_one".to_string()],
        "the taker scan is blind"
    );
    assert!(
        pop.contains(&("workflow_authority.rs".to_string(), "standing".to_string())),
        "ReporterAuthority's destructuring fn must be in the measured population"
    );
}

/// Tool fns that bind a maintenance viewer beside another viewer. The per-call
/// check counts a call spent with ANY viewer a fn holds as viewed, so in such
/// a fn a statement spent with the maintenance viewer would pass for one
/// spent with the caller's.
fn maintenance_beside_another_viewer(file: &str, src: &str) -> Vec<String> {
    let (code, sql) = viewer_calls::views(src);
    let structs = viewer_calls::struct_fields(&code);
    viewer_calls::holders(&code, &sql, &TOOLS, &structs)
        .into_iter()
        .filter(|h| code[h.body.0..h.body.1].contains("maintenance_viewer(") && h.viewers.len() > 1)
        .map(|h| format!("{file}::{} holds {:?}", h.name, h.viewers))
        .collect()
}

/// No tool fn holds a maintenance viewer beside the caller's (measured
/// 2026-11-22: none does). If one must, split it, so the per-call register
/// stays a statement about the caller's viewer.
#[test]
fn no_tool_fn_holds_a_maintenance_viewer_beside_another() {
    let fixture = r##"
pub async fn both(server: &EpiGraphMcpFull, viewer: &Viewer) -> R {
    let admin = crate::maintenance::maintenance_viewer(server, SystemReason::X).await?;
    Repo::sweep_as(&server.pool, &admin).await
}
"##;
    assert_eq!(
        maintenance_beside_another_viewer("fixture.rs", fixture).len(),
        1,
        "the check sees a maintenance viewer bound beside the caller's"
    );
    let offenders: Vec<String> = tool_files()
        .into_iter()
        .chain(root_files())
        .flat_map(|(f, src)| maintenance_beside_another_viewer(&f, &src))
        .collect();
    assert!(offenders.is_empty(), "{offenders:#?}");
}
