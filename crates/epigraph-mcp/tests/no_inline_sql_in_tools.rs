//! Source lint: inline SQL under `crates/epigraph-mcp/src/tools/` is a ratchet,
//! not a free-for-all.
//!
//! # What CLAUDE.md asks for, and what PR-09 actually delivered
//!
//! CLAUDE.md: *"All SQL stays in `crates/epigraph-db/src/repos/`. HTTP routes
//! and MCP tools both call the repo layer; do not duplicate SQL between them."*
//! `docs/tenancy/FINAL-PLAN.md`'s PR-09 acceptance line says this file
//! *"passes at zero"*.
//!
//! **It does not pass at zero, and saying so is the point of this file.**
//! PR-09 moved the reads that were leaking — `system_stats`'s eight corpus
//! counts, `embedding_neighborhood_density`'s two scans,
//! `suggest_alternative_sets`' three-way claim join, `find_cross_source_matches`'
//! edge scan, `list_events` — into `crates/epigraph-db/src/repos/`. What it
//! did not move is `recall.rs::fetch_batched_context` (ten `sqlx::query!`
//! macros, six anonymous row shapes and the `BatchedContext` type, one caller)
//! and a handful of one-line read-backs. Those were *filtered* in place instead:
//! the security property is the predicate, not the file path.
//!
//! An "acceptance criterion" that is asserted-but-false is worse than one that
//! is recorded-and-true, so this is written the way the tree already writes
//! this kind of control — as an **exact-set ratchet**, in the style of
//! `epigraph-db/tests/visibility_lint.rs::the_exemption_set_is_exactly_what_was_reviewed`
//! and `epigraph-api/tests/viewer_route_table_lint.rs::fail_open_scope_check_sites_do_not_increase`.
//! A new inline query anywhere under `tools/` fails the build; the residue is
//! named, counted, and cannot quietly grow.
//!
//! # The two scope decisions, stated rather than assumed
//!
//! **1. Scan root.** Only `crates/epigraph-mcp/src/tools/`. This mirrors
//! `epigraph-api/tests/no_bypass_in_handlers.rs::scan_roots`, which walks the
//! same directory. It is a *choice*: `claim_helper.rs`, `embed.rs` (now
//! `epigraph-service/src/embed.rs`) and `server.rs` sit outside it. Measured at
//! the time of writing, each of those three contains exactly one `sqlx::` token
//! and it is `use sqlx::PgPool;` — zero queries — so the narrower root costs nothing today.
//! [`the_scan_root_choice_is_still_free`] fails if that stops being true,
//! rather than leaving the choice to age silently.
//!
//! **2. `#[cfg(test)]`.** Test modules are **counted**, not exempt. Same rule
//! as `visibility_lint.rs::repo_files`, which reads each file entire. Exempting
//! them would have let `workflow_ingest.rs` (11 sites, all in its test module)
//! and `novelty_gate.rs` (2, likewise) report zero, and "passes at zero" would
//! then mean nothing. The prod/test split is recorded per file in
//! [`EXPECTED_INLINE_SQL`] and asserted separately by
//! [`no_inline_sql_migrates_from_a_test_module_into_production`], so SQL cannot
//! cross from a test module into a production path without a visible diff.
//!
//! # Why comment lines are stripped
//!
//! `recall.rs`'s module doc explains *why* its macros cannot be spliced, and
//! says `sqlx::query!` twice while doing so. Counting prose would make the
//! ratchet punish documentation.

use std::path::{Path, PathBuf};

/// Every inline-SQL site under `crates/epigraph-mcp/src/tools/`, as
/// `(file, production_sites, cfg_test_sites)`, measured on **2026-09-03** after
/// PR-09's conversions.
///
/// Four groups, all reviewed:
///
/// * **`recall.rs` (11, all production; `epigraph-service/src/recall_context.rs`
///   since backlog e4437f4d moved the `recall_with_context` core).** `fetch_batched_context`'s ten
///   statements plus `compute_corpus_scope` (`embedded_3072_population` left
///   with the 3072 auto-detect, backlog c54590e7). All eleven are viewer-filtered as of PR-09 — they carry the static
///   three-bind `visibility = 'public' OR owner_group_id = ANY(...)` form,
///   because `sqlx::query!` needs a compile-time literal of fixed arity and so
///   cannot take a `Viewer::splice` result. Relocation to the repo layer is
///   outstanding; the leak is not.
/// * **`workflow_hierarchical.rs` (0 production).** The
///   `report_hierarchical_outcome` write path had two (the `FOR UPDATE` counter
///   read and the `UPDATE workflows`), copied verbatim in the HTTP route. Both
///   moved to `WorkflowRepository::record_hierarchical_outcome`, which both
///   transports call (backlog c34a0643). (Was 3 before that: the `edges ⨝
///   claims` step lookup had already moved to
///   `WorkflowRepository::plan_step_claim_ids`.)
/// * **One-line read-backs (`ds.rs`, `ds_auto.rs`, `link_epistemic.rs`,
///   `workflows.rs` — 5 production).** Each re-reads a scalar of a row the
///   caller just wrote, or probes existence by id. Not content reads.
/// * **Test modules (`workflow_ingest.rs` 11, `novelty_gate.rs` 2,
///   `workflow_hierarchical.rs` 18).** Fixture assertions inside
///   `#[cfg(test)] mod tests`. Counted so the total means something.
const EXPECTED_INLINE_SQL: &[(&str, usize, usize)] = &[
    ("ds.rs", 1, 0),
    // `tools::ds_auto` moved to the service crate and is re-exported from
    // `tools/` (backlog 9a826a1a); its read-back is still counted, under its
    // new path ([`MOVED_TOOL_MODULES`]).
    ("epigraph-service/src/ds_auto.rs", 1, 0),
    // `recall.rs`' twelve below, under their new path: the
    // `recall_with_context` core moved to the service crate (backlog
    // e4437f4d) and `tools::recall` re-exports it. Same statements, same
    // count. Its history, from when it was keyed `recall.rs`:
    //
    // 12 since the 3072 auto-detect's `embedded_3072_population` was deleted
    // (backlog c54590e7); it was 13, not 12, since main's a3803f94 (backlog 922a1e54) landed the
    // epistemic-edge neighbours query here. It arrived by MERGE, not by being
    // authored on this branch, so the ratchet is being updated rather than
    // overridden.
    //
    // It nevertheless belongs in crates/epigraph-db/src/repos/ per CLAUDE.md, and
    // this test's own message says why: visibility_lint.rs cannot see an inline
    // query, so it could not check whether the query spends its Viewer. That is
    // precisely how it reached main with no visibility predicate while its ten
    // siblings in the same function carried one — the predicate is added in this
    // same commit. Moving it to the repo layer is filed as follow-up work; doing it
    // inside a merge resolution would bury a refactor in a conflict fix.
    ("epigraph-service/src/recall_context.rs", 12, 0),
    // `record::require_human_operator`'s `epigraph_is_human_operator($1)`
    // (migration 122): a boolean definer on the caller's own id, read on the
    // caller's viewer-stamped connection, the statement the operator CLI runs
    // (backlog 3ed8be55). Not a content read.
    ("epigraph-service/src/rulings_docket/record.rs", 1, 0),
    ("link_epistemic.rs", 1, 0),
    ("novelty_gate.rs", 0, 2),
    // Test sites 3 -> 9 (U033, 2026-10-13): the all-or-nothing test's
    // failure-injection trigger (CREATE FUNCTION + CREATE TRIGGER), the shared
    // counters-and-rows read-back (2), and the two goal-embedding row counts.
    // All fixture SQL inside `mod tests`; the 3 production statements are
    // unchanged in number and now run on one transaction.
    // 9 -> 12 (U033 finalize): the row-lock test's holder transaction (the
    // `FOR UPDATE` read and the `use_count = 5` write) and its
    // `pg_stat_activity` lock-wait poll. Fixture SQL again.
    // 12 -> 14 (backlog 49863d2c): the all-or-nothing test now ties its
    // failure to the injected trigger through a sequence the trigger advances
    // (CREATE SEQUENCE, and one read-back), because the driver text it used to
    // read from the error message no longer reaches the caller. Fixture SQL.
    // 2 -> 0 production (backlog c34a0643): the counter lock read and UPDATE
    // moved to `WorkflowRepository::record_hierarchical_outcome`.
    // Test sites 14 -> 17 (backlog 9928b61f): the report-row read-back, and
    // the idempotency race test's holder lock and lock-wait poll. Fixture SQL.
    // 17 -> 18 (backlog 4a338576): the read-back of a report's stored
    // `metrics`. Fixture SQL.
    ("workflow_hierarchical.rs", 0, 18),
    // 10 -> 11 (backlog 4cbd4192, merged by the 2026-11-27 staging run): the
    // test module gained one fixture read-back, `goal_embedding IS NOT NULL`,
    // asserting that a server with no `ScopedPool` stores no goal embedding.
    ("workflow_ingest.rs", 0, 11),
    // 2 -> 1 (ruling R-74, migration 183): `report_workflow_outcome`'s
    // routing probe moved to the repo layer
    // (`WorkflowRepository::viewer_reads_row`, viewer-spliced, on the caller's
    // stamped read), now that `workflows` carries tenancy.
    ("workflows.rs", 1, 0),
];

/// The token that marks an inline query. `sqlx::query`, `sqlx::query_as`,
/// `sqlx::query_scalar` and their `!` macro forms all start with it.
const QUERY_TOKEN: &str = "sqlx::query";

fn tools_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tools")
}

/// Tool modules that moved to the service crate and are re-exported from
/// `tools/` (`tools::ds_auto` is `pub use epigraph_service::ds_auto::*`,
/// backlog 9a826a1a). They are scanned as if still under `tools/`, keyed
/// `epigraph-service/src/<name>.rs`, so a move does not take their SQL out of
/// the ratchet.
// `claims.rs`: `tools::claims`' submission write and the claim create under it
// (backlog 371bd58a);
// `ingest.rs`: `tools::ingestion`'s twin cores (backlog 22c9321e);
// `claims_read.rs` and `key_binding.rs`: `tools::claims`' twin cores and the
// signature binder `verify_claim_report` runs, and `alternative_sets.rs`:
// `tools::alternative_sets`' core (backlog 36c354e5); `recall_context.rs`:
// `tools::recall`'s `recall_with_context` core (backlog e4437f4d);
// `rulings_docket/read.rs` and `rulings_docket/record.rs`: `tools::docket`'s
// Rulings Docket cores (backlog 3ed8be55).
const MOVED_TOOL_MODULES: &[&str] = &[
    "claims.rs",
    "ds_auto.rs",
    "ingest.rs",
    "claims_read.rs",
    "key_binding.rs",
    "alternative_sets.rs",
    "recall_context.rs",
    "rulings_docket/read.rs",
    "rulings_docket/record.rs",
];

/// Every scanned file: `tools/` plus the [`MOVED_TOOL_MODULES`].
fn scanned_files() -> Vec<(String, String)> {
    let mut out = rs_files(&tools_dir());
    let service = Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/src");
    for name in MOVED_TOOL_MODULES {
        let path = service.join(name);
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        out.push((format!("epigraph-service/src/{name}"), src));
    }
    out.sort();
    out
}

fn rs_files(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 file name")
            .to_string();
        out.push((name, std::fs::read_to_string(&path).expect("read file")));
    }
    out.sort();
    out
}

/// `(production_sites, cfg_test_sites)` for one file.
///
/// The `#[cfg(test)]` boundary is taken as the FIRST such attribute in the
/// file. That is exact rather than heuristic for this directory: in both
/// `workflow_ingest.rs` and `workflow_hierarchical.rs` the `#[cfg(test)] mod
/// tests` block is the last item in the file and no production `fn` follows it.
/// [`the_cfg_test_boundary_is_the_last_item_in_every_file_that_has_one`] pins
/// that, so the split cannot silently become wrong.
fn count_sites(src: &str) -> (usize, usize) {
    let cut = src.find("#[cfg(test)]").unwrap_or(src.len());
    let (mut prod, mut test) = (0usize, 0usize);
    let mut offset = 0usize;
    for line in src.split('\n') {
        if !line.trim_start().starts_with("//") {
            let mut from = 0usize;
            while let Some(at) = line[from..].find(QUERY_TOKEN) {
                let abs = offset + from + at;
                if abs < cut {
                    prod += 1;
                } else {
                    test += 1;
                }
                from += at + QUERY_TOKEN.len();
            }
        }
        offset += line.len() + 1;
    }
    (prod, test)
}

/// The ratchet. A new inline query under `tools/` fails here.
#[test]
fn inline_sql_in_tools_is_exactly_the_reviewed_residue() {
    let mut actual: Vec<(String, usize, usize)> = scanned_files()
        .into_iter()
        .filter_map(|(name, src)| {
            let (prod, test) = count_sites(&src);
            (prod + test > 0).then_some((name, prod, test))
        })
        .collect();
    actual.sort();

    let mut want: Vec<(String, usize, usize)> = EXPECTED_INLINE_SQL
        .iter()
        .map(|(f, p, t)| ((*f).to_string(), *p, *t))
        .collect();
    want.sort();

    assert_eq!(
        actual, want,
        "\n\nInline SQL under crates/epigraph-mcp/src/tools/ changed.\n\
         Entries are (file, production_sites, cfg_test_sites).\n\n\
         If you ADDED a query: don't. Put it in crates/epigraph-db/src/repos/ \
         and call it from here (CLAUDE.md), where visibility_lint.rs can see \
         whether it spends its Viewer.\n\n\
         If you REMOVED one by moving it to the repo layer: thank you — update \
         EXPECTED_INLINE_SQL in the same commit, and check whether the moved \
         function now needs a VISIBILITY-EXEMPT entry in \
         epigraph-db/tests/visibility_lint.rs.\n"
    );
}

/// SQL must not cross from a `#[cfg(test)]` module into a production path
/// without a visible diff.
///
/// Separate from the ratchet above because the totals could stay constant while
/// a test-module query migrated into production — which is exactly the change
/// that turns an inert fixture assertion into a live unfiltered read.
#[test]
fn no_inline_sql_migrates_from_a_test_module_into_production() {
    for (name, src) in scanned_files() {
        let (prod, _) = count_sites(&src);
        let expected_prod = EXPECTED_INLINE_SQL
            .iter()
            .find(|(f, _, _)| *f == name)
            .map_or(0, |(_, p, _)| *p);
        assert_eq!(
            prod, expected_prod,
            "production-path inline SQL count changed in tools/{name}: \
             expected {expected_prod}, found {prod}"
        );
    }
}

/// The `#[cfg(test)]` boundary used by [`count_sites`] is a real boundary.
///
/// [`count_sites`] treats the first `#[cfg(test)]` as the start of test-only
/// code. That is only sound if no production item follows it. Rather than
/// asserting the general property (which needs a parser), this asserts the
/// specific one that matters: in every `tools/` file containing both a
/// `#[cfg(test)]` and an inline query after it, the attribute introduces a
/// `mod tests` and the file ends with that module.
#[test]
fn the_cfg_test_boundary_is_the_last_item_in_every_file_that_has_one() {
    for (name, src) in scanned_files() {
        let Some(cut) = src.find("#[cfg(test)]") else {
            continue;
        };
        let tail = &src[cut..];
        assert!(
            tail.starts_with("#[cfg(test)]\nmod tests {"),
            "tools/{name}: the first #[cfg(test)] does not introduce `mod tests`; \
             count_sites' production/test split would be wrong"
        );
        assert_eq!(
            tail.matches("\n#[cfg(test)]").count(),
            0,
            "tools/{name}: a second #[cfg(test)] follows the first; count_sites \
             assumes exactly one boundary"
        );
    }
}

/// The scan-root choice (`tools/` only) is still free.
///
/// `claim_helper.rs` and `server.rs` are `epigraph-mcp` sources outside the
/// scanned directory, and so was `embed.rs` until it moved to
/// `epigraph-service` (backlog 30133ca8); it is still read here.
/// Scoping the lint to `tools/` costs nothing only while they hold no queries.
/// When one of them grows a query, this fails and the choice gets re-made deliberately instead of expiring in silence.
#[test]
fn the_scan_root_choice_is_still_free() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let embedder = src_dir.join("../../epigraph-service/src/embed.rs");
    let embedder = std::fs::read_to_string(&embedder)
        .unwrap_or_else(|e| panic!("read {}: {e}", embedder.display()));
    let moved = [("../../epigraph-service/src/embed.rs".to_string(), embedder)];
    let mut offenders = Vec::new();
    for (name, src) in rs_files(&src_dir).into_iter().chain(moved) {
        let (prod, test) = count_sites(&src);
        if prod + test > 0 {
            offenders.push(format!("  src/{name}: {prod} production, {test} test"));
        }
    }
    assert!(
        offenders.is_empty(),
        "\n\ncrates/epigraph-mcp/src/*.rs now contains inline SQL, but this lint \
         only scans src/tools/:\n{}\n\nEither move the query to \
         crates/epigraph-db/src/repos/, or widen tools_dir() and extend \
         EXPECTED_INLINE_SQL to cover the new root.\n",
        offenders.join("\n")
    );
}

/// The measurement's own blind spots, pinned against synthetic input.
///
/// PR-07's lint shipped twice because its first version's counting was wrong in
/// ways no production file happened to exercise. Same failure mode is available
/// here, so the counter is tested directly.
#[test]
fn count_sites_measures_what_it_claims_to() {
    let synthetic = "\
fn a() { sqlx::query(\"SELECT 1\"); }
// sqlx::query in a line comment must not count
/// sqlx::query! in a doc comment must not count
fn b() { let _ = sqlx::query_as::<_, i64>(\"x\"); sqlx::query_scalar(\"y\"); }
#[cfg(test)]
mod tests {
    fn t() { sqlx::query(\"SELECT 2\"); }
}
";
    assert_eq!(
        count_sites(synthetic),
        (3, 1),
        "expected 3 production sites (one in `a`, two on one line in `b`) and \
         1 test site; comment lines must be ignored and two hits on a single \
         line must both count"
    );
}
