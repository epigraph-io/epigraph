//! The route files that adopted the pagination convention take their page
//! size from `PageParams::limit`, not from a clamp of their own.
//!
//! Backlog 503d8712 (split 2/4 of 98d54f97). `routes/pagination.rs` holds the
//! one page-size rule: the requested `limit`, or the endpoint's default when
//! there is none, clamped into `[1, max]`. Before this change `claims.rs`,
//! `claims_query.rs` and `graph_layout.rs` each wrote that rule out again
//! (`.unwrap_or(default).clamp(..)`, and a private `clamp_limit` helper in
//! `graph_layout.rs`), so the rule could drift per file. Each endpoint keeps
//! its own default and max; only the clamp moved.
//!
//! What is checked, in each file of [`ADOPTERS`] under
//! `crates/epigraph-api/src/routes/`:
//!
//! * no expression both bounds a value (`.clamp(`, `.min(`, `.max(`,
//!   `cmp::min(` or `cmp::max(`) and mentions `limit` (any case), so a
//!   `MAX_PAGE_LIMIT` bound or a `q.limit` operand both count, including a
//!   method chain split over several lines;
//! * no `fn clamp_limit` helper;
//! * the file names `PageParams` (deleting the clamp is not adopting the rule).
//!
//! An expression here is the code between two of `;`, `{` and `}`, or a `,`
//! outside any parentheses, so a struct literal's `limit` field and its
//! `offset: x.max(0)` field are judged apart. Comment lines are skipped.
//! Static, no database. Known gap: a clamp on a variable bound elsewhere
//! (`if let Some(l) = q.limit { l.clamp(..) }`) does not mention `limit` in
//! its own expression and is not caught. Other route files are not checked
//! yet: adopting the rule in one adds it to [`ADOPTERS`].

use std::path::Path;

/// Route files (relative to `src/routes/`) whose page size comes from
/// `PageParams::limit`.
const ADOPTERS: &[&str] = &[
    "candidates.rs",
    "claims.rs",
    "claims_query.rs",
    "graph_layout.rs",
];

/// Calls that bound a value.
const BOUNDS: &[&str] = &[".clamp(", ".min(", ".max(", "cmp::min(", "cmp::max("];

/// A local page-size clamp: `(1-based line of the bounding call, expression)`.
fn local_limit_clamps(src: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut expr = String::new();
    let mut bound_lines: Vec<usize> = Vec::new();
    let mut close = |expr: &mut String, bound_lines: &mut Vec<usize>| {
        if !bound_lines.is_empty() && expr.to_ascii_lowercase().contains("limit") {
            out.push((bound_lines[0], expr.trim().to_string()));
        }
        expr.clear();
        bound_lines.clear();
    };
    // Parenthesis depth inside the current statement; a `,` at depth 0 ends
    // an expression (a struct-literal field, a match arm).
    let mut depth: usize = 0;
    for (i, line) in src.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for c in line.chars() {
            match c {
                ';' | '{' | '}' => {
                    close(&mut expr, &mut bound_lines);
                    depth = 0;
                }
                ',' if depth == 0 => close(&mut expr, &mut bound_lines),
                _ => {
                    if c == '(' {
                        depth += 1;
                    } else if c == ')' {
                        depth = depth.saturating_sub(1);
                    }
                    expr.push(c);
                    if BOUNDS.iter().any(|b| expr.ends_with(b)) {
                        bound_lines.push(i + 1);
                    }
                }
            }
        }
        expr.push('\n');
    }
    close(&mut expr, &mut bound_lines);
    out
}

fn code_mentions(src: &str, needle: &str) -> bool {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .any(|l| l.contains(needle))
}

#[test]
fn adopters_take_their_page_size_from_page_params() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes");
    let mut problems = Vec::new();
    for file in ADOPTERS {
        let src = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|e| panic!("read src/routes/{file}: {e}"));
        for (line, stmt) in local_limit_clamps(&src) {
            let stmt = stmt.split_whitespace().collect::<Vec<_>>().join(" ");
            problems.push(format!("  src/routes/{file}:{line}: local clamp: {stmt}"));
        }
        if code_mentions(&src, "fn clamp_limit") {
            problems.push(format!("  src/routes/{file}: defines fn clamp_limit"));
        }
        if !code_mentions(&src, "PageParams") {
            problems.push(format!("  src/routes/{file}: never names PageParams"));
        }
    }
    assert!(
        problems.is_empty(),
        "page-size rule written out locally in a pagination adopter:\n{}\n\nUse \
         routes/pagination.rs's PageParams::limit(default, max), keeping the endpoint's \
         own default and max.",
        problems.join("\n")
    );
}

/// Calibration: the scanner finds a one-line clamp, a chain split over lines,
/// a helper body, a `.min(` cap and a `cmp::min(` cap, and ignores comments,
/// bounds on other values and a struct literal's neighbouring field.
#[test]
fn the_scanner_is_not_vacuous() {
    let sample = r"
fn handler(q: Query) {
    // let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let page = q
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(MIN_PAGE_LIMIT, MAX_PAGE_LIMIT);
    let truth = q.min_truth.clamp(0.0, 1.0);
    let n = PageParams::default().limit(20, 100);
}

fn helper(limit: Option<i64>, default: i64) -> i64 {
    limit.unwrap_or(default).clamp(1, ATLAS_PAGE_MAX)
}

fn capped(params: Params) -> Self {
    let limit = params.limit.unwrap_or(100).min(500);
    let n = std::cmp::min(q.limit.unwrap_or(100), 500);
    Self {
        limit: PageParams { after: None, limit: Some(params.limit) }.limit(20, 100),
        offset: params.offset.max(0),
    }
}
";
    let lines: Vec<usize> = local_limit_clamps(sample)
        .into_iter()
        .map(|(l, _)| l)
        .collect();
    assert_eq!(lines, vec![4, 8, 14, 18, 19]);
    assert!(local_limit_clamps("let n = p.limit(DEFAULT_LIMIT, MAX_LIMIT);").is_empty());
}
