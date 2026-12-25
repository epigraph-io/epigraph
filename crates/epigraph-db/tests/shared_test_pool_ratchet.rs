//! **A test that uses a database gets a private one.**
//!
//! `#[sqlx::test]` creates a database per test, migrates it, and fails when the
//! server cannot be reached. A test that opens `DATABASE_URL` itself shares one
//! database with every other such test, so it can pass or fail on rows another
//! test left behind, and it decides for itself what an unreachable server
//! means. Two checks stop new ones (backlog d69abba9):
//!
//! * [`RETIRED_HELPERS`], the shared-pool constructor and its macro, are named
//!   by no code under `crates/` or the workspace's `tests/`.
//! * [`DATABASE_URL_READERS`] is the exact count, per file, of reads of
//!   `DATABASE_URL` in test code. Exact both ways: a new read fails, and so
//!   does a row left behind when one is removed. Counts only go down.
//!
//! **What is not a read.** A read in a function that also names
//! `current_database` or `get_database` is how a test reaches its OWN private
//! database over a second connection, with the server's address taken from the
//! environment and the database name from the test's pool; those are not
//! counted. Nor is setting or removing the variable for a child process
//! (`Command::env`, `env_remove`) or for this one (`set_var`).
//!
//! **What this cannot see.** A read whose variable name is built at run time, a
//! shared database named by some other variable, and a new test that calls a
//! helper whose read is already counted. Text only: no database.
//!
//! # What to write instead
//!
//! `#[sqlx::test(migrations = "../../migrations")] async fn x(pool: PgPool)`.
//! For a second pool on the same database use `pool.connect_options()`; for a
//! URL to hand to a child process use `viewer_fixture::database_url_for`.

mod rust_source;

use rust_source::{find_ident, line_of, repo_root, rs_files, Source, END};
use std::collections::{BTreeMap, BTreeSet};

/// The shared-pool constructor and its macro. No code may name either.
const RETIRED_HELPERS: &[&str] = &["test_pool_or_skip", "try_test_pool"];

/// `(file, reads)`: test code that reads `DATABASE_URL` and does not derive a
/// private database from it.
///
/// A debt register, not a permission slip: convert a row and delete it. Most
/// rows build an application whose requests never reach the database, or were
/// written before `#[sqlx::test]` was the rule here.
const DATABASE_URL_READERS: &[(&str, usize)] = &[
    ("crates/epigraph-api/src/routes/experiment_loop.rs", 1),
    (
        "crates/epigraph-api/tests/admin_scope_promotions_test.rs",
        2,
    ),
    ("crates/epigraph-api/tests/admin_stats_scope_test.rs", 1),
    ("crates/epigraph-api/tests/agent_mutation_auth_test.rs", 25),
    (
        "crates/epigraph-api/tests/api_signing_key_admission_watch.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/bp_apply_plausibility_bounds.rs",
        1,
    ),
    ("crates/epigraph-api/tests/claim_history_cycle_test.rs", 1),
    (
        "crates/epigraph-api/tests/claim_provenance_label_test.rs",
        1,
    ),
    ("crates/epigraph-api/tests/claims_by_labels.rs", 1),
    ("crates/epigraph-api/tests/claims_by_labels_cursor.rs", 3),
    ("crates/epigraph-api/tests/claims_list_filter_params.rs", 1),
    ("crates/epigraph-api/tests/claims_page_size_over_http.rs", 3),
    (
        "crates/epigraph-api/tests/claims_query_is_current_filter.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/community_membership_scope_test.rs",
        2,
    ),
    (
        "crates/epigraph-api/tests/content_hash_override_verification_test.rs",
        6,
    ),
    (
        "crates/epigraph-api/tests/content_summary_multibyte_http.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/create_claim_derived_from_evidence.rs",
        4,
    ),
    (
        "crates/epigraph-api/tests/create_claim_label_overwrite.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/create_claim_missing_scope_403.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/create_claim_tenancy_boundary.rs",
        3,
    ),
    ("crates/epigraph-api/tests/dedup_admin_scope_test.rs", 3),
    ("crates/epigraph-api/tests/dedup_endpoint_test.rs", 1),
    ("crates/epigraph-api/tests/dedup_negative_test.rs", 4),
    ("crates/epigraph-api/tests/edge_event_privacy.rs", 2),
    ("crates/epigraph-api/tests/edge_signing_http_writers.rs", 1),
    (
        "crates/epigraph-api/tests/embedding_neighborhood_density_test.rs",
        1,
    ),
    ("crates/epigraph-api/tests/entities_scope_test.rs", 6),
    ("crates/epigraph-api/tests/events_unified_test.rs", 4),
    ("crates/epigraph-api/tests/evidence_claim_edge_http.rs", 1),
    (
        "crates/epigraph-api/tests/evidence_content_hash_override_test.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/evidence_content_oracle_test.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/evidence_update_content_hash_test.rs",
        1,
    ),
    ("crates/epigraph-api/tests/experiment_author_binding.rs", 1),
    ("crates/epigraph-api/tests/experiment_hypothesis_gate.rs", 1),
    ("crates/epigraph-api/tests/graph_routes_test.rs", 2),
    ("crates/epigraph-api/tests/handler_audit_tests.rs", 1),
    ("crates/epigraph-api/tests/health_belief_modes.rs", 1),
    (
        "crates/epigraph-api/tests/hypothesis_ownership_from_principal.rs",
        4,
    ),
    ("crates/epigraph-api/tests/hypothesize_cluster_test.rs", 2),
    (
        "crates/epigraph-api/tests/integration/lineage_integration_tests.rs",
        2,
    ),
    (
        "crates/epigraph-api/tests/label_shell_variable_rejection.rs",
        1,
    ),
    ("crates/epigraph-api/tests/link_hierarchical_test.rs", 7),
    ("crates/epigraph-api/tests/oauth_authorization_code.rs", 2),
    ("crates/epigraph-api/tests/oauth_http.rs", 1),
    ("crates/epigraph-api/tests/openapi_paths_test.rs", 1),
    ("crates/epigraph-api/tests/papers_doi_canonical_test.rs", 1),
    ("crates/epigraph-api/tests/patch_claim_http_test.rs", 7),
    ("crates/epigraph-api/tests/policies_auth_test.rs", 13),
    ("crates/epigraph-api/tests/post_claims_dedup_409.rs", 1),
    ("crates/epigraph-api/tests/pr07_acceptance_http.rs", 1),
    ("crates/epigraph-api/tests/public_router_allowlist.rs", 6),
    ("crates/epigraph-api/tests/rate_limit_keying.rs", 1),
    ("crates/epigraph-api/tests/read_path_authz_test.rs", 1),
    (
        "crates/epigraph-api/tests/resource_metadata_challenge.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/routes/semantic_search_tests.rs",
        1,
    ),
    ("crates/epigraph-api/tests/routes/submit_packet_tests.rs", 3),
    (
        "crates/epigraph-api/tests/single_spend_viewer_handlers.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/supersede_route_regenerates_factors.rs",
        1,
    ),
    (
        "crates/epigraph-api/tests/supersede_route_retired_source_inert.rs",
        2,
    ),
    ("crates/epigraph-api/tests/supersede_scope_check_test.rs", 7),
    ("crates/epigraph-api/tests/tenant_isolation_http.rs", 6),
    ("crates/epigraph-api/tests/theme_kmeans_retired.rs", 1),
    ("crates/epigraph-api/tests/undedup_route_test.rs", 8),
    ("crates/epigraph-api/tests/unit_interval_params_http.rs", 1),
    ("crates/epigraph-api/tests/unversioned_alias_twins.rs", 3),
    (
        "crates/epigraph-api/tests/update_claim_ownership_test.rs",
        4,
    ),
    (
        "crates/epigraph-api/tests/update_labels_ownership_test.rs",
        4,
    ),
    (
        "crates/epigraph-api/tests/versioning_belief_cascade_test.rs",
        3,
    ),
    ("crates/epigraph-api/tests/webhook_boot_hydration.rs", 1),
    ("crates/epigraph-api/tests/webhook_dispatcher_wiring.rs", 1),
    ("crates/epigraph-api/tests/webhook_secret_at_rest.rs", 4),
    ("crates/epigraph-api/tests/webhook_suppression_log.rs", 1),
    ("crates/epigraph-api/tests/webhook_tenancy.rs", 6),
    ("crates/epigraph-api/tests/webhook_url_policy_test.rs", 3),
    ("crates/epigraph-api/tests/webhooks_auth_test.rs", 5),
    (
        "crates/epigraph-api/tests/workflow_cascade_supersedes_test.rs",
        1,
    ),
    ("crates/epigraph-api/tests/workflow_deprecate_test.rs", 1),
    ("crates/epigraph-api/tests/workflow_evolve_step_test.rs", 11),
    (
        "crates/epigraph-api/tests/workflow_find_hierarchical_resolve_test.rs",
        7,
    ),
    ("crates/epigraph-api/tests/write_gate_evidence_http.rs", 1),
    (
        "crates/epigraph-api/tests/write_gate_reads_are_viewer_filtered.rs",
        2,
    ),
    ("crates/epigraph-cli/tests/atlas_nightly.rs", 1),
    ("crates/epigraph-engine/tests/integration_live.rs", 1),
    (
        "crates/epigraph-jobs/tests/cluster_graph_neighborhoods_test.rs",
        4,
    ),
    ("crates/epigraph-mcp/tests/designed_refusal_logging.rs", 1),
];

/// `(repo-relative path, text)` of every Rust file under `crates/` and `tests/`.
fn tree() -> Vec<(String, String)> {
    let root = repo_root();
    let mut out = Vec::new();
    for dir in ["crates", "tests"] {
        for path in rs_files(&root.join(dir)) {
            let rel = path.strip_prefix(&root).expect("under the root");
            let rel = rel.to_string_lossy().replace('\\', "/");
            out.push((rel, std::fs::read_to_string(&path).expect("read source")));
        }
    }
    out
}

/// Lines of `text` whose code names a retired helper.
fn retired_uses(text: &str) -> Vec<usize> {
    if !RETIRED_HELPERS.iter().any(|h| text.contains(h)) {
        return Vec::new();
    }
    let source = Source::read(text);
    let mut out: Vec<usize> = RETIRED_HELPERS
        .iter()
        .flat_map(|h| find_ident(&source.code, h))
        .map(|at| line_of(text, at))
        .collect();
    out.sort_unstable();
    out
}

/// Whether every item of `path` is test code (an integration test or a bench),
/// as opposed to a crate's `src`, where only `#[cfg(test)]` items are.
fn is_test_file(path: &str) -> bool {
    match path.strip_prefix("crates/").and_then(|p| p.split_once('/')) {
        Some((_, rest)) => rest.starts_with("tests/") || rest.starts_with("benches/"),
        None => path.starts_with("tests/"),
    }
}

/// The files of `tree` under a crate's `src` that hold a whole test module,
/// declared `#[cfg(test)] mod x;` in another file, and the modules below them.
fn test_module_files(tree: &[(String, String)]) -> BTreeSet<String> {
    // Directory (or file stem) prefixes a test module's code lives under.
    let mut stems = Vec::new();
    for (path, text) in tree {
        if is_test_file(path) || !text.contains("test") {
            continue;
        }
        let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
        let stem = file.strip_suffix(".rs").unwrap_or(file);
        for name in Source::read(text).test_reachable_files() {
            stems.push(match stem {
                "lib" | "main" | "mod" => format!("{dir}/{name}"),
                // A binary's root file declares modules beside itself.
                _ if dir.ends_with("/src/bin") => format!("{dir}/{name}"),
                _ => format!("{dir}/{stem}/{name}"),
            });
        }
    }
    tree.iter()
        .map(|(path, _)| path)
        .filter(|path| {
            stems.iter().any(|stem| {
                path.strip_prefix(stem.as_str())
                    .is_some_and(|rest| rest == ".rs" || rest.starts_with('/'))
            })
        })
        .cloned()
        .collect()
}

/// [`shared_reads`] of every file of `tree` that has one.
fn all_shared_reads(tree: &[(String, String)]) -> BTreeMap<String, Vec<usize>> {
    let modules = test_module_files(tree);
    tree.iter()
        .map(|(path, text)| {
            let all_tests = is_test_file(path) || modules.contains(path);
            (path.clone(), shared_reads(all_tests, text))
        })
        .filter(|(_, lines)| !lines.is_empty())
        .collect()
}

/// Lines of `text` where test code reads `DATABASE_URL` for a shared database.
/// `all_tests` says the whole file is test code.
fn shared_reads(all_tests: bool, text: &str) -> Vec<usize> {
    // Two pieces, so that this constant is not one the scan reports.
    const NAME: &str = concat!("DATABASE", "_URL");
    if !text.contains(NAME) {
        return Vec::new();
    }
    let source = Source::read(text);
    let in_tests = source.test_reachable();
    let mut out = Vec::new();
    for at in find_ident(&source.strings, NAME) {
        // The whole literal, not part of a sentence.
        let opens = source.code[..at].last() == Some(&b'"');
        if !opens || source.strings.get(at + NAME.len()) != Some(&END) {
            continue;
        }
        if !all_tests && !in_tests.iter().any(|r| r.contains(&at)) {
            continue;
        }
        let before: String = source.code[..at - 1]
            .iter()
            .rev()
            .filter(|b| !b.is_ascii_whitespace())
            .take(16)
            .map(|b| *b as char)
            .collect();
        let item = source.item_range_at(at);
        // `env::var("..")`, `env::var_os("..")`, `env!("..")`,
        // `option_env!("..")`, written reversed; or a constant that holds the
        // name for a read elsewhere.
        // Not `set_var("..")` or `remove_var("..")`.
        let read = ["(rav", "(so_rav", "(!vne", "(!vne_noitpo"]
            .iter()
            .any(|r| {
                before.strip_prefix(r).is_some_and(|rest| {
                    !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                })
            });
        let named =
            before.starts_with('=') && item.as_ref().is_some_and(|(_, n)| n.starts_with("const "));
        if !read && !named {
            continue;
        }
        let private = item.is_some_and(|(range, _)| {
            ["current_database", "get_database"].iter().any(|n| {
                !find_ident(&source.code[range.clone()], n).is_empty()
                    || !find_ident(&source.strings[range.clone()], n).is_empty()
            })
        });
        if !private {
            out.push(line_of(text, at));
        }
    }
    out
}

#[test]
fn no_test_uses_the_shared_pool_helpers() {
    let found: Vec<String> = tree()
        .iter()
        .flat_map(|(path, text)| {
            retired_uses(text)
                .into_iter()
                .map(move |line| format!("{path}:{line}"))
        })
        .collect();
    assert!(
        found.is_empty(),
        "these lines name a retired shared-pool helper. Give the test its own \
         database with `#[sqlx::test(migrations = ..)]` and take `pool: PgPool` \
         as its argument:\n  {}",
        found.join("\n  ")
    );
}

#[test]
fn test_reads_of_the_database_url_are_exactly_the_registered_ones() {
    let found = all_shared_reads(&tree());
    let registered: BTreeMap<&str, usize> = DATABASE_URL_READERS.iter().copied().collect();
    assert_eq!(
        registered.len(),
        DATABASE_URL_READERS.len(),
        "a file is listed twice in DATABASE_URL_READERS"
    );
    let mut wrong = Vec::new();
    for (path, lines) in &found {
        let allowed = registered.get(path.as_str()).copied().unwrap_or(0);
        if lines.len() > allowed {
            wrong.push(format!(
                "{path}: {} read(s) at line(s) {lines:?}, {allowed} registered. Use \
                 `#[sqlx::test]`; for a second connection use `pool.connect_options()`. \
                 Do not raise the number.",
                lines.len()
            ));
        }
    }
    for (path, count) in &registered {
        let now = found.get(*path).map_or(0, Vec::len);
        if now < *count {
            wrong.push(format!(
                "{path}: {count} registered, {now} left. Lower the row, or delete it at 0."
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "test code reads DATABASE_URL other than as DATABASE_URL_READERS says:\n  {}",
        wrong.join("\n  ")
    );
}

/// The walk reaches the crates and the workspace tests, and the scan still
/// finds the reads that derive a private database, so an empty result above is
/// a measurement and not a scan that stopped reading.
#[test]
fn the_scan_is_not_vacuous() {
    let tree = tree();
    for part in [
        "crates/epigraph-api/src/",
        "crates/epigraph-api/tests/",
        "crates/epigraph-engine/tests/",
        "crates/epigraph-mcp/tests/",
        "tests/",
    ] {
        assert!(
            tree.iter().any(|(p, _)| p.starts_with(part)),
            "no file read under {part}"
        );
    }
    let fixture = "crates/epigraph-db/tests/viewer_fixture.rs";
    let (_, text) = tree
        .iter()
        .find(|(p, _)| p == fixture)
        .expect("the fixture is in the tree");
    assert!(shared_reads(true, text).is_empty());
    let shared = text
        .replace("current_database", "x")
        .replace("get_database", "x");
    assert!(
        !shared_reads(true, &shared).is_empty(),
        "{fixture} reads DATABASE_URL, and no longer deriving a private \
         database from it must count"
    );
}

#[test]
fn a_read_counts_unless_it_derives_a_private_database() {
    const TEST: &str = "crates/epigraph-x/tests/a.rs";
    const SRC: &str = "crates/epigraph-x/src/a.rs";
    let cases: &[(&str, &str, usize)] = &[
        (TEST, r#"fn a() { std::env::var("DATABASE_URL").ok(); }"#, 1),
        (TEST, r#"fn a() { env::var_os("DATABASE_URL"); }"#, 1),
        (
            TEST,
            r#"fn a() { env::var(  "DATABASE_URL",); env::var("DATABASE_URL"); }"#,
            2,
        ),
        (TEST, r#"fn a() { option_env!("DATABASE_URL"); }"#, 1),
        (
            TEST,
            r#"const U: &str = "DATABASE_URL"; fn a() { env::var(U); }"#,
            1,
        ),
        // Another function's private derivation does not excuse this one.
        (
            TEST,
            r#"fn a() { q("SELECT current_database()"); } fn b() { var("DATABASE_URL"); }"#,
            1,
        ),
        (
            TEST,
            r#"fn a() { q("SELECT current_database()"); var("DATABASE_URL"); }"#,
            0,
        ),
        // Nor does a comment that names it.
        (
            TEST,
            "fn a() { var(\"DATABASE_URL\"); } // current_database\n",
            1,
        ),
        (
            TEST,
            "fn a() { /* current_database */ var(\"DATABASE_URL\"); }",
            1,
        ),
        // Not reads.
        (
            TEST,
            r#"fn a() { env::set_var("DATABASE_URL", "x"); env::remove_var("DATABASE_URL"); }"#,
            0,
        ),
        (
            TEST,
            r#"fn a() { cmd.env("DATABASE_URL", url).env_remove("DATABASE_URL"); }"#,
            0,
        ),
        (TEST, r#"fn a() { panic!("DATABASE_URL is unset") }"#, 0),
        (TEST, r#"// env::var("DATABASE_URL")"#, 0),
        (TEST, r#"fn a() { env::var("TEST_DATABASE_URL"); }"#, 0),
        // A crate's own code reads it to serve; its test module may not.
        (SRC, r#"fn a() { env::var("DATABASE_URL"); }"#, 0),
        (
            SRC,
            r#"#[cfg(test)] mod t { fn a() { env::var("DATABASE_URL"); } }"#,
            1,
        ),
        (
            SRC,
            r#"#[cfg(test)] mod t { fn a() {} } fn b() { env::var("DATABASE_URL"); }"#,
            0,
        ),
    ];
    for (path, text, want) in cases {
        let tree = [(path.to_string(), text.to_string())];
        let found = all_shared_reads(&tree)
            .values()
            .map(Vec::len)
            .sum::<usize>();
        assert_eq!(found, *want, "{path}: {text}");
    }
}

/// A test module kept in its own file is test code; its neighbour is not.
#[test]
fn a_test_module_in_its_own_file_counts() {
    let read = r#"fn a() { env::var("DATABASE_URL"); }"#;
    let file = |path: &str, text: &str| (path.to_string(), text.to_string());
    let tree = [
        file(
            "crates/x/src/lib.rs",
            "#[cfg(test)]\nmod a_tests;\nmod a_tests_not;\nmod b;",
        ),
        file("crates/x/src/a_tests.rs", read),
        file("crates/x/src/a_tests/deeper.rs", read),
        file("crates/x/src/a_tests_not.rs", read),
        file(
            "crates/x/src/b.rs",
            "#[cfg(all(test, feature = \"db\"))]\npub(crate) mod t;",
        ),
        file("crates/x/src/b/t.rs", read),
        file("crates/x/src/t.rs", read),
    ];
    let found: Vec<String> = all_shared_reads(&tree).into_keys().collect();
    assert_eq!(
        found,
        [
            "crates/x/src/a_tests.rs",
            "crates/x/src/a_tests/deeper.rs",
            "crates/x/src/b/t.rs",
        ]
    );
}

#[test]
fn a_retired_helper_counts_in_code_only() {
    assert_eq!(retired_uses("let p = test_pool_or_skip!();"), [1]);
    assert_eq!(retired_uses("\nuse common::try_test_pool;"), [2]);
    assert!(retired_uses("// test_pool_or_skip!()\n\"try_test_pool\"").is_empty());
    assert!(retired_uses("fn try_test_pool_v2() {}").is_empty());
}
