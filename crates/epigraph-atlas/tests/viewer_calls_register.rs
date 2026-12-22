//! The per-call viewer-spend register for `epigraph-atlas`, and the pin that
//! the crate issues no SQL (backlog f5b980b5).
//!
//! `atlas_flow` was covered by `epigraph-engine/tests/viewer_calls_register.rs`
//! and `epigraph-engine/tests/no_inline_sql_in_engine.rs`, which read only the
//! engine's own `src/`. This file keeps both checks on it here, with the same
//! per-call scanner (`epigraph-db/tests/viewer_calls/mod.rs`): every database
//! call in a viewer-holding fn is handed that viewer, with no exception, and
//! no statement is written outside `epigraph-db`. The per-call check asks only
//! whether a call is handed ONE of its fn's viewers, so no struct here may
//! carry a viewer and no fn may hold two.
//!
//! NOT carried over: a check that every macro binding a connection inside a
//! closure is on the surface. The crate has no such macro, so
//! `conn_closure_macros` is empty; add the check with the first one (the model
//! is `every_executor_macro_binding_a_closure_connection_is_on_the_surface` in
//! `epigraph-ingest-executor/tests/viewer_calls_register.rs`).

#[path = "../../epigraph-db/tests/viewer_calls/mod.rs"]
mod viewer_calls;

#[path = "../../epigraph-db/tests/lint_text/mod.rs"]
mod lint_text;

use std::path::{Path, PathBuf};

use viewer_calls::{Measured, Population, Surface};

/// The crate's database handles, for the per-call scanner: connection and
/// executor PARAMETERS (by type). It has no application handle.
const ATLAS: Surface = Surface {
    state_types: &[],
    pool_fields: &[],
    state_db_methods: &[],
    viewer_ctors: &["Viewer::resolve(", "Viewer::resolve_conn("],
    conn_ctors: &[],
    conn_closure_macros: &[],
    marker_spend: call_spends_viewer,
};

/// The per-call marker spend: the statement's live SQL (comments removed) puts
/// `visibility = 'public'` in predicate position. See
/// [`viewer_calls::predicate_spend`].
fn call_spends_viewer(region: &str) -> bool {
    let (_, live_sql) = lint_text::spend_views(region);
    viewer_calls::predicate_spend(&live_sql)
}

/// The ways to write a statement with sqlx. None may appear in this crate's
/// code: SQL lives in `crates/epigraph-db/src/repos/`.
const SQL_TOKENS: &[&str] = &["sqlx::query", "sqlx::raw_sql", "QueryBuilder", "query!("];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            walk(&path, root, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .expect("a path under src")
                .to_str()
                .expect("utf-8 path")
                .replace('\\', "/");
            out.push((rel, std::fs::read_to_string(&path).expect("read src file")));
        }
    }
}

/// Every `.rs` file under `src/`, keyed by its path relative to `src/`.
fn atlas_files() -> Vec<(String, String)> {
    let root = src_dir();
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

/// The SQL tokens in `src`'s code (comments and strings removed).
fn sql_tokens_in(src: &str) -> Vec<&'static str> {
    let (code, _) = viewer_calls::views(src);
    SQL_TOKENS
        .iter()
        .copied()
        .filter(|t| code.contains(t))
        .collect()
}

/// Every viewer-holding fn, by exact set (a new one is a reviewed diff here),
/// and no database call in any of them that does not spend its viewer.
#[test]
fn every_database_call_in_a_viewer_atlas_fn_is_handed_the_viewer() {
    let mut unviewed = Measured::new();
    let mut pop = Population::new();
    let mut calls = 0;
    for (file, src) in atlas_files() {
        let (_, c) = viewer_calls::measure_source(&file, &src, &ATLAS, &mut unviewed, &mut pop);
        calls += c;
    }
    let got: Vec<(&str, &str)> = pop.iter().map(|(f, n)| (f.as_str(), n.as_str())).collect();
    assert_eq!(
        got,
        vec![("atlas_flow.rs", "build_leaf_flow_edges")],
        "the crate's viewer-holding fns changed: review the new fn's calls"
    );
    assert_eq!(
        calls, 1,
        "build_leaf_flow_edges makes one read; the scanner saw another number"
    );
    assert!(
        unviewed.is_empty(),
        "a database call in a viewer-holding fn is not handed the viewer: {unviewed:?}"
    );
}

/// Two shapes the per-call check cannot judge, both absent today: a struct with
/// a viewer field (a fn receiving one is not in the population unless it
/// destructures it) and a fn holding two viewers (a call handed either one
/// counts as viewed).
#[test]
fn no_atlas_struct_carries_a_viewer_and_no_fn_holds_two() {
    for (file, src) in atlas_files() {
        let (code, sql) = viewer_calls::views(&src);
        let structs = viewer_calls::struct_fields(&code);
        assert_eq!(
            viewer_calls::viewer_carriers(&structs),
            Vec::<String>::new(),
            "{file}: a struct carries a viewer: check that every fn receiving one is measured"
        );
        for h in viewer_calls::holders(&code, &sql, &ATLAS, &structs) {
            assert!(
                h.viewers.len() < 2,
                "{file}::{} holds more than one viewer: {:?}",
                h.name,
                h.viewers
            );
        }
    }
}

/// The per-call check can fail: the real fn with its viewer handoff removed by a
/// one-word edit is reported.
#[test]
fn a_real_fn_whose_viewer_handoff_is_removed_is_reported() {
    let src = std::fs::read_to_string(src_dir().join("atlas_flow.rs")).expect("read atlas_flow.rs");
    let handoff = "AtlasFlowRepository::read_flow_inputs(conn, viewer, map, set)";
    assert!(src.contains(handoff), "the read is in the file");
    let mutated = src.replacen(
        handoff,
        "AtlasFlowRepository::read_flow_inputs(conn, map, set)",
        1,
    );
    let mut broken = Measured::new();
    viewer_calls::measure_source(
        "atlas_flow.rs",
        &mutated,
        &ATLAS,
        &mut broken,
        &mut Population::new(),
    );
    assert_eq!(
        broken
            .get(&(
                "atlas_flow.rs".to_string(),
                "build_leaf_flow_edges".to_string()
            ))
            .cloned()
            .unwrap_or_default(),
        vec!["AtlasFlowRepository::read_flow_inputs".to_string()],
        "the same read without the viewer is unviewed"
    );
}

#[test]
fn the_crate_issues_no_sql() {
    assert_eq!(
        sql_tokens_in("// sqlx::query\nfn f() { sqlx::query(\"SELECT 1\"); }"),
        vec!["sqlx::query"],
        "CALIBRATION: a statement in code is seen"
    );
    assert!(
        sql_tokens_in("// sqlx::query\nfn f() {}").is_empty(),
        "CALIBRATION: a comment is not a statement"
    );
    let offenders: Vec<(String, Vec<&str>)> = atlas_files()
        .into_iter()
        .map(|(file, src)| (file, sql_tokens_in(&src)))
        .filter(|(_, t)| !t.is_empty())
        .collect();
    assert!(
        offenders.is_empty(),
        "SQL belongs in crates/epigraph-db/src/repos/, not in epigraph-atlas: {offenders:?}"
    );
}
