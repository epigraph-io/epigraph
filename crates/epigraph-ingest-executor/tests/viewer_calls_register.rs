//! The per-call viewer-spend register for `epigraph-ingest-executor` (backlog
//! 37e68f5b).
//!
//! `epigraph-db/tests/visibility_lint.rs` (the repo layer) and
//! `epigraph-mcp/tests/tool_viewer_is_spent.rs` (the MCP tools) each name, per
//! viewer-holding fn, every database call that does not spend the fn's viewer
//! (backlog ada8ee55). Neither followed a call into this crate: the workflow
//! ingest walk, the store-time workflow match and the frozen-plan read are
//! handed the caller's viewer by both transports, and their own bodies were
//! read by no register. This file measures every viewer-holding fn under
//! `src/` with the same scanner (`epigraph-db/tests/viewer_calls/mod.rs`) and
//! asserts its unviewed calls against an exact, reviewed register.
//!
//! The walk takes its caller as an `Option<&Viewer>` (`None` only for the
//! caller-less fixture entry point); the scanner reads an optional viewer as a
//! viewer, so the walk is in the population.

#[path = "../../epigraph-db/tests/viewer_calls/mod.rs"]
mod viewer_calls;

#[path = "../../epigraph-db/tests/lint_text/mod.rs"]
mod lint_text;

use std::path::{Path, PathBuf};

use viewer_calls::{Measured, Population, Surface};

/// The executor's database handles, for the per-call scanner: its pool,
/// connection, transaction and executor PARAMETERS (by type), and the
/// connections a body opens on them. It has no application handle.
const EXECUTOR: Surface = Surface {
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

/// Every database call in a viewer-holding executor fn that does not spend
/// the fn's viewer, as measured and reviewed on **2026-11-26** (backlog
/// 37e68f5b).
///
/// Asserted as an exact multiset per fn. The comment above each entry is the
/// review, by reason class:
///
/// * **system** — the workflow-ingest system agent deciding its OWN write
///   authority: its `agents` row (untenanted), its own memberships read on a
///   connection stamped from its own viewer, and the one provisioning of its
///   own personal group. No caller's row is read.
/// * **stamped** — a `workflows` or `edges` read on the transaction stamped
///   from the AUTHOR (the caller on every request path: MCP
///   `begin_caller_workflow_tx`, REST `begin_caller_workflow_tx`), where
///   forced row security (migration 183 for `workflows`) carries the tenancy.
///   Each returns ids, a tenancy pair or a flag the walk decides on; what the
///   caller is TOLD about rows it did not write is read through its viewer
///   (`tenancy_of_conn`, `row_as_viewer`, `tenancy_as_viewer`).
/// * **authority** — decides whether the caller may write: hidden rows under a
///   name (`epigraph_workflow_name_has_hidden_rows`, one boolean), whether it
///   writes a group NOW (`owner::caller_writes_group_now`, the live membership
///   definer), the owner a new lineage takes (`owner::resolve_caller_owner`,
///   `default_decl_for_author`), the stamp's own view of reused claims'
///   tenancy (`tenancy_on_session_conn`), refusing before any write.
/// * **untenanted** — `agents` (an author's name-derived agent, the registry
///   of system agents, the system agent itself).
/// * **write** — the walk's inserts and updates on the author-stamped
///   transaction, whose `WITH CHECK` is the authority (the `workflows` row,
///   claims, edges, an author agent, a revived deprecation, the claims'
///   properties), each keyed on a deterministic id.
/// * **session** — the walk's savepoint.
///
/// No entry reads content into a response without the viewer: the review
/// found nothing to fix. `workflow_plan.rs::frozen_plan`, the fix sketch's
/// example, hands the viewer to its one repo read and so has no entry. Do not
/// add an entry to make the build pass.
const REVIEWED_CALLS: &[(&str, &str, &[&str])] = &[
    // system
    (
        "system_agent.rs",
        "system_agent_write_authority",
        &[
            "AgentRepository::ensure_personal_group",
            "Memberships::count_own_revoked_rows_conn",
            "Memberships::visible_personal_group_conn",
            "get_or_create_system_agent",
        ],
    ),
    // stamped: the `executes` targets of a row on the author's stamp decide
    // the idempotency gate; the caller is told only how many of them it reads
    // through its viewer (`tenancy_of_conn`).
    (
        "workflow.rs",
        "already_ingested_result",
        &["sqlx::query_scalar(SELECT).fetch_all"],
    ),
    // The ingest walk on the author-stamped transaction:
    // * write: `create_public_name_node_conn` (a public author's node) under
    //   `lock_identities_conn`, `create_with_id_or_readable_twin_conn`,
    //   `lock_new_claims` (their dedup locks), the three edge inserts,
    //   `insert_root`, `revive_deprecation_retired`,
    //   the `UPDATE claims` of the step properties;
    // * authority: `refuse_lineage_outside_view`, `caller_writes_group_now`
    //   (twice), `resolve_caller_owner`, `default_decl_for_author`,
    //   `tenancy_on_session_conn`;
    // * stamped: `find_root_by_canonical` (twice), `resolve_ingest_parent`,
    //   `inherited_generation_tenancy` (ids and tenancy pairs of the lineage);
    // * untenanted: `get_by_public_key`, `registered_agent_ids`,
    //   `get_or_create_system_agent`;
    // * public only: `public_name_node_conn` (before and under the lock) asks
    //   its marks of public rows alone, so no caller's groups change which
    //   node a public plan credits;
    // * the refill of an existing public row (migration 414): stamped
    //   `WorkflowRepository::tenancy_of` (the row's own tenancy, on the stamp
    //   that just wrote or found it), authority
    //   `session_admits_group_write_conn` (the stamp's write set, one
    //   boolean), viewed `ClaimRepository::tenancy_of_conn` (handed the
    //   caller's viewer through the `Some(viewer)` binding of `caller`), and
    //   write `create_plan_members_by_definer_signed_conn` (the definer
    //   re-checks the caller's authority);
    // * a link out of a reused claim (migration 482): authority
    //   `link_sources_not_written` (which of the plan's claims the stamp does
    //   not write for, ids only), and write `create_plan_claim_link_signed_conn`
    //   (its definer re-checks the caller's authority);
    // * a link that says what a reviewer rejected (reviewed 2026-12-30): write
    //   `rejected_link_restated`, one INSERT into `security_events` attributed
    //   to the session principal. It reads nothing; the links it records come
    //   from `rejected_beside`, which is handed the caller's viewer.
    (
        "workflow.rs",
        "execute_plan",
        &[
            "AgentRepository::get_by_public_key",
            "ClaimRepository::create_with_id_or_readable_twin_conn",
            "ClaimRepository::default_decl_for_author",
            "ClaimRepository::lock_new_claims",
            "ClaimRepository::tenancy_of_conn",
            "ClaimRepository::tenancy_on_session_conn",
            "EdgeRepository::create_if_absent_including_retracted_signed_conn",
            "EdgeRepository::create_if_absent_including_retracted_signed_conn",
            "EdgeRepository::create_if_absent_including_retracted_signed_conn",
            "EdgeRepository::create_plan_claim_link_signed_conn",
            "EdgeRepository::create_plan_members_by_definer_signed_conn",
            "EdgeRepository::link_sources_not_written",
            "GroupMembershipRepository::session_admits_group_write_conn",
            "IngestAuthorRepository::create_public_name_node_conn",
            "IngestAuthorRepository::lock_identities_conn",
            "IngestAuthorRepository::public_name_node_conn",
            "IngestAuthorRepository::public_name_node_conn",
            "SecurityEventRepository::rejected_link_restated",
            "SystemAgentRepository::registered_agent_ids",
            "WorkflowRepository::find_root_by_canonical",
            "WorkflowRepository::find_root_by_canonical",
            "WorkflowRepository::insert_root",
            "WorkflowRepository::resolve_ingest_parent",
            "WorkflowRepository::tenancy_of",
            "get_or_create_system_agent",
            "inherited_generation_tenancy",
            "owner::caller_writes_group_now",
            "owner::caller_writes_group_now",
            "owner::resolve_caller_owner",
            "refuse_lineage_outside_view",
            "revive_deprecation_retired",
            "sqlx::query(UPDATE).execute",
        ],
    ),
    // stamped: `group_name_node_conn` (a group's own author node by its scoped
    // key, `agents` under 405's `agents_identity` on the walk's stamped
    // transaction), before and under the lock; write (locks):
    // `lock_identities_conn`, it reads nothing; write:
    // `create_group_name_node_conn` (405's `agents_scoped_row_writable` admits
    // only a group the stamp writes).
    (
        "workflow.rs",
        "group_author_nodes",
        &[
            "IngestAuthorRepository::create_group_name_node_conn",
            "IngestAuthorRepository::group_name_node_conn",
            "IngestAuthorRepository::group_name_node_conn",
            "IngestAuthorRepository::lock_identities_conn",
        ],
    ),
    // untenanted: the name a public agent was registered under, compared with
    // the plan's own spelling and never output. The credit read beside it
    // (`asserted_in_group_conn`) is viewed.
    (
        "workflow.rs",
        "claims_crediting",
        &["IngestAuthorRepository::registered_name_conn"],
    ),
    // session
    (
        "workflow.rs",
        "execute_workflow_ingest_plan_in_group",
        &[
            "sqlx::query(RELEASE).execute",
            "sqlx::query(RELEASE).execute",
            "sqlx::query(ROLLBACK).execute",
            "sqlx::query(SAVEPOINT).execute",
        ],
    ),
    // On the caller-stamped transaction (both transports'
    // `begin_caller_workflow_tx`):
    // * stamped: `head_by_canonical` returns a head's id, which the match then
    //   reads through the viewer (`row_as_viewer`, `tenancy_as_viewer`) before
    //   it reports anything;
    // * authority: `name_has_hidden_rows_conn`, `resolve_caller_owner`, and
    //   `lineage_name_taken_conn` (the same two reads on the caller's own
    //   name, one boolean: whether the name is taken, readable or not; since
    //   2026-12-05 the helper both `ingest_workflow` transports also call,
    //   backlog 1e56802f).
    (
        "workflow_match.rs",
        "matching_workflow_conn",
        &[
            "WorkflowRepository::head_by_canonical",
            "WorkflowRepository::name_has_hidden_rows_conn",
            "lineage_name_taken_conn",
            "owner::resolve_caller_owner",
        ],
    ),
];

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
fn executor_files() -> Vec<(String, String)> {
    let root = src_dir();
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    assert!(
        out.iter().any(|(f, _)| f == "workflow.rs"),
        "expected the executor's source tree, found {:?}",
        out.iter().map(|(f, _)| f).collect::<Vec<_>>()
    );
    out
}

fn measure_executor() -> (Measured, usize, usize, Population) {
    let mut out = Measured::new();
    let mut pop = Population::new();
    let (mut n_fns, mut n_calls) = (0, 0);
    for (file, src) in executor_files() {
        let (f, c) = viewer_calls::measure_source(&file, &src, &EXECUTOR, &mut out, &mut pop);
        n_fns += f;
        n_calls += c;
    }
    (out, n_fns, n_calls, pop)
}

/// In an executor fn that holds a viewer, every database call whose arguments
/// and statement do not spend that viewer is named in [`REVIEWED_CALLS`]
/// (backlog 37e68f5b).
#[test]
fn every_unviewed_database_call_in_a_viewer_executor_fn_is_reviewed() {
    let (measured, _, _, _) = measure_executor();
    let report = viewer_calls::drift(&measured, &viewer_calls::register(REVIEWED_CALLS));
    assert!(
        report.is_empty(),
        "viewer-holding executor fns' unviewed database calls drifted from \
         REVIEWED_CALLS.\nA NEW call is a statement, repo call or helper handed a \
         database handle, in a fn that holds a viewer, with neither the viewer in its \
         arguments nor a spend marker in its statement: give it the viewer, or read it \
         and register it with a reason class. A GONE call must be removed from \
         REVIEWED_CALLS.\n{report}"
    );
}

/// The population is the executor's whole viewer surface. It is small, so it
/// is asserted as an exact set: a fn that starts or stops holding a viewer is
/// a reviewed diff here.
#[test]
fn the_per_call_scanner_sees_the_whole_executor_viewer_surface() {
    let (measured, fns, calls, pop) = measure_executor();
    eprintln!(
        "population: {fns} viewer-holding executor fns, {calls} database calls, {} with an \
         unviewed call, {} unviewed calls",
        measured.len(),
        measured.values().map(Vec::len).sum::<usize>()
    );
    let got: Vec<(&str, &str)> = pop.iter().map(|(f, n)| (f.as_str(), n.as_str())).collect();
    assert_eq!(
        got,
        vec![
            // A viewer resolved in the body (`Viewer::resolve`).
            ("system_agent.rs", "system_agent_write_authority"),
            // The walk's two `Option<&Viewer>` fns.
            ("workflow.rs", "already_ingested_result"),
            // A group plan's authors.
            ("workflow.rs", "claims_crediting"),
            ("workflow.rs", "execute_plan"),
            ("workflow.rs", "execute_workflow_ingest_plan_in_group"),
            ("workflow.rs", "group_author_nodes"),
            // No database handle: in the population, with no calls.
            ("workflow.rs", "require_caller_writes_group"),
            // One call, viewed (`tenancy_of_conn(conn, caller, ..)`).
            ("workflow.rs", "reused_with_another_tenancy"),
            ("workflow_match.rs", "matching_workflow_conn"),
            ("workflow_plan.rs", "frozen_plan"),
            // One call, viewed (`plan_gap_edges(conn, viewer, ..)`).
            ("workflow_plan.rs", "plan_gaps"),
        ],
        "the executor's viewer-holding fns changed: review the new fn's calls"
    );
    // Floor at the measurement: a scanner regression that stops recognising
    // calls in the fns above fails here. 47 on 2026-11-26; 46 since
    // 2026-12-05, when `matching_workflow_conn`'s two name reads became one
    // `lineage_name_taken_conn` call (backlog 1e56802f).
    assert!(
        calls >= 46,
        "found {calls} database calls in them; measured 46 on 2026-12-05"
    );
}

/// No macro under `src/` binds a connection to a closure parameter, so
/// [`EXECUTOR`] lists none: the scanner sees a call inside such a closure only
/// when the macro is on the surface (the engine's `repair_with_audit!`). A
/// new one must be added there.
#[test]
fn every_executor_macro_binding_a_closure_connection_is_on_the_surface() {
    let mut found: Vec<String> = executor_files()
        .iter()
        .flat_map(|(_, src)| viewer_calls::closure_conn_macros(&viewer_calls::views(src).0))
        .collect();
    found.sort();
    let want: Vec<String> = EXECUTOR
        .conn_closure_macros
        .iter()
        .map(|m| (*m).to_string())
        .collect();
    assert_eq!(
        found, want,
        "an executor macro takes a closure-shaped argument (`|$x:ident|`): if it binds a \
         connection to it, add it to EXECUTOR.conn_closure_macros"
    );
}

/// The one struct under `src/` that carries a viewer is the system agent's
/// authority, which this crate BUILDS and returns (`system_agent_write_authority`)
/// and no fn here takes: its callers (the MCP and REST workflow writes) stamp
/// their transaction with `authority.viewer`. A fn here that took it and read
/// `authority.viewer` would be outside the population.
#[test]
fn the_viewer_carrier_structs_are_reviewed() {
    let files = executor_files();
    let mut carriers = Vec::new();
    for (file, src) in &files {
        let (code, _) = viewer_calls::views(src);
        for name in viewer_calls::viewer_carriers(&viewer_calls::struct_fields(&code)) {
            carriers.push((file.clone(), name));
        }
    }
    assert_eq!(
        carriers,
        vec![(
            "system_agent.rs".to_string(),
            "SystemAgentAuthority".to_string()
        )],
        "the structs that carry a viewer changed; check that every fn receiving one is \
         measured, then update this list"
    );
    let mut takers = Vec::new();
    for (file, src) in &files {
        let (code, sql) = viewer_calls::views(src);
        for h in viewer_calls::fn_headers(&code, &sql) {
            if h.params.iter().any(|(_, ty)| {
                carriers.iter().any(|(_, c)| {
                    let bare = ty.trim_start_matches('&').trim_start_matches("mut");
                    bare == c.as_str() || bare.ends_with(&format!("::{c}"))
                })
            }) {
                takers.push(format!("{file}::{}", h.name));
            }
        }
    }
    assert_eq!(
        takers,
        Vec::<String>::new(),
        "a fn here now takes a viewer-carrier struct: measure it (destructure the viewer, \
         or teach the scanner its access shape)"
    );
}

/// A real executor fn whose viewer handoff is removed by a one-word edit is
/// reported: `frozen_plan`, the fix sketch's example, hands the viewer to its
/// one repo read.
#[test]
fn the_per_call_scanner_reports_a_real_fn_whose_viewer_handoff_is_removed() {
    let src =
        std::fs::read_to_string(src_dir().join("workflow_plan.rs")).expect("read workflow_plan.rs");
    let key = ("workflow_plan.rs".to_string(), "frozen_plan".to_string());
    let mut clean = Measured::new();
    viewer_calls::measure_source(
        "workflow_plan.rs",
        &src,
        &EXECUTOR,
        &mut clean,
        &mut Population::new(),
    );
    assert!(
        !clean.contains_key(&key),
        "frozen_plan hands the viewer to its read: {:?}",
        clean.get(&key)
    );
    let handoff = "WorkflowRepository::frozen_plan(conn, viewer, workflow_id)";
    assert!(src.contains(handoff), "the read is in the file");
    let mutated = src.replacen(
        handoff,
        "WorkflowRepository::frozen_plan(conn, workflow_id)",
        1,
    );
    let mut broken = Measured::new();
    viewer_calls::measure_source(
        "workflow_plan.rs",
        &mutated,
        &EXECUTOR,
        &mut broken,
        &mut Population::new(),
    );
    assert_eq!(
        broken.get(&key).cloned().unwrap_or_default(),
        vec!["WorkflowRepository::frozen_plan".to_string()],
        "the same read without the viewer is unviewed"
    );
}

/// An optional viewer (`Option<&Viewer>`, the walk's caller-or-none) puts its
/// fn in the population: a content read beside it that does not take it is
/// reported, and one that does is viewed.
#[test]
fn an_optional_viewer_parameter_is_measured() {
    let src = r##"
async fn walk(
    conn: &mut sqlx::PgConnection,
    caller: Option<&epigraph_db::visibility::Viewer>,
    id: Uuid,
) -> R {
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
    let seen = match caller {
        Some(caller) => ClaimRepository::tenancy_of_conn(&mut *conn, caller, &[id]).await?,
        None => Vec::new(),
    };
    Ok((content, seen))
}
"##;
    let mut out = Measured::new();
    let mut pop = Population::new();
    viewer_calls::measure_source("fixture.rs", src, &EXECUTOR, &mut out, &mut pop);
    assert!(
        pop.contains(&("fixture.rs".to_string(), "walk".to_string())),
        "a fn holding an `Option<&Viewer>` is in the population"
    );
    assert_eq!(
        out.get(&("fixture.rs".to_string(), "walk".to_string()))
            .cloned()
            .unwrap_or_default(),
        vec!["sqlx::query_scalar(SELECT).fetch_one".to_string()],
        "the content read is unviewed; the read handed `caller` is viewed"
    );
}
