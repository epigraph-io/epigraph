//! The workflow portability marker (backlog 893cb6d6) through the MCP tools,
//! on the application role with real tokens: the owning team sets it with
//! `set_workflow_portability`, and `find_workflow`,
//! `find_workflow_hierarchical`, `list_workflows` and `start_workflow_run`
//! filter on it. Unmarked is host-bound, and so is every flat workflow claim.
//!
//! * `the_owning_team_sets_the_marker`: a writer of the owner group stores,
//!   replaces and clears it (other metadata keys kept; one provenance row per
//!   write); a malformed marker and an unknown id are refused; a caller with
//!   no authority over the workflow is refused with nothing written; and the
//!   recorded SUBMITTER of a row owned by a group it does not write (admitted
//!   by the gate's submitter arm) is refused with nothing written instead of
//!   being told a marker was stored.
//! * `find_workflow_hierarchical_filters_and_keeps_head_flags_true`: every
//!   returned row passes the filter, and with resolve_to_latest a portable
//!   generation under an unmarked head is returned flagged as NOT the head,
//!   with the head's generation, while the head itself is left out.
//! * `list_workflows_filters_lineages_and_flat_claims`: a lineage is tested
//!   on its live generation, "portable" lists no flat claim (and the walk ends
//!   with a null cursor), "host-bound" lists them.
//! * `find_workflow_filters_both_stores`: "portable" returns only the portable
//!   hierarchical workflow, "host-bound" the flat claim and the unmarked one.
//! * `start_workflow_run_refuses_what_the_filter_does_not_admit`: by
//!   canonical_name the live head is tested and never replaced by an older
//!   portable generation; nothing is written on a refusal.
//!
//! # Verified to fail
//!
//! On the old code neither the tool nor any `portability` parameter existed.
//! Measured by mutation, each restored after: removing the `matched == 0`
//! refusal makes the submitter-arm call report success and
//! `the_owning_team_sets_the_marker` fails; removing the `rows.retain` in
//! `find_workflow_hierarchical` returns the unmarked head under "portable"
//! and `find_workflow_hierarchical_filters_and_keeps_head_flags_true` fails;
//! making `flat_admitted` always true fails both
//! `list_workflows_filters_lineages_and_flat_claims` and
//! `find_workflow_filters_both_stores`; removing the check in
//! `start_workflow_run` fails
//! `start_workflow_run_refuses_what_the_filter_does_not_admit`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{
    FindWorkflowHierarchicalParams, FindWorkflowParams, ListWorkflowsParams,
    SetWorkflowPortabilityParams, StartWorkflowRunParams,
};
use sqlx::PgPool;
use uuid::Uuid;

const GOAL: &str = "portability tool probe";

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

/// Generation `generation` of the PUBLIC lineage `name`, submitted by
/// `submitter`, owned by `group`, with `marker` (if any) and one public step.
async fn generation_of(
    pool: &PgPool,
    name: &str,
    generation: i32,
    submitter: Uuid,
    group: Uuid,
    marker: Option<&str>,
) -> Uuid {
    let id = Uuid::new_v4();
    let mut metadata = serde_json::json!({
        "epigraph_submitted_by": submitter.to_string(),
        "use_count": 3,
    });
    if let Some(m) = marker {
        metadata["portability"] = serde_json::json!(m);
    }
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id, \
                                metadata) \
         VALUES ($1, $2, $3, $4, 'public', $5, $6)",
    )
    .bind(id)
    .bind(name)
    .bind(generation)
    .bind(format!("{GOAL} {name}"))
    .bind(group)
    .bind(&metadata)
    .execute(pool)
    .await
    .expect("workflow row");
    let step = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, $2, $3, 0.8, $4, true, 'public', $5, '{\"level\": 2}'::jsonb)",
    )
    .bind(step)
    .bind(format!("portability step {step}"))
    .bind(step.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(pool)
    .await
    .expect("step claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', \
                 '{\"plan_index\": 0, \"level\": 2}'::jsonb)",
    )
    .bind(id)
    .bind(step)
    .execute(pool)
    .await
    .expect("executes edge");
    id
}

async fn metadata_of(pool: &PgPool, id: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT metadata FROM workflows WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("metadata")
}

async fn caller_writes(pool: &PgPool, id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'workflows.caller_write' AND details->>'workflow_id' = $1::text \
            AND details->>'action' = 'set_workflow_portability'",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("provenance rows")
}

async fn set(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &epigraph_auth::AuthContext,
    workflow_id: Uuid,
    portability: Option<&str>,
) -> Result<serde_json::Value, String> {
    epigraph_mcp::tools::workflow_hierarchical::set_workflow_portability(
        server,
        viewer,
        SetWorkflowPortabilityParams {
            workflow_id: workflow_id.to_string(),
            portability: portability.map(str::to_string),
        },
        Some(auth),
    )
    .await
    .map(|out| first_text(&out))
    .map_err(|e| e.message.to_string())
}

const SCOPES: [&str; 2] = ["claims:read", "claims:write"];

#[sqlx::test(migrations = "../../migrations")]
async fn the_owning_team_sets_the_marker(pool: PgPool) {
    let (owner, owner_auth, owner_view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, owner).await;
    let wf = generation_of(&pool, "port-set", 0, owner, group, None).await;
    let server = app_role_server(&pool).await;

    let out = set(&server, &owner_view, &owner_auth, wf, Some("portable"))
        .await
        .expect("the owner-group writer marks it");
    assert_eq!(out["portability"], "portable", "{out}");
    assert_eq!(out["previous_portability"], serde_json::Value::Null);
    let md = metadata_of(&pool, wf).await;
    assert_eq!(md["portability"], "portable");
    assert_eq!(md["use_count"], 3, "other keys are kept: {md}");
    assert_eq!(md["epigraph_submitted_by"], owner.to_string());

    let out = set(&server, &owner_view, &owner_auth, wf, Some("host:x"))
        .await
        .expect("replaced");
    assert_eq!(out["previous_portability"], "portable");
    let out = set(&server, &owner_view, &owner_auth, wf, None)
        .await
        .expect("cleared");
    assert_eq!(out["portability"], serde_json::Value::Null);
    assert_eq!(out["previous_portability"], "host:x");
    let md = metadata_of(&pool, wf).await;
    assert!(md.get("portability").is_none(), "{md}");
    assert_eq!(caller_writes(&pool, wf).await, 3, "one provenance row each");

    for bad in ["host-bound", "Portable", "host:", "anything"] {
        let err = set(&server, &owner_view, &owner_auth, wf, Some(bad))
            .await
            .expect_err("a malformed marker");
        assert!(err.contains("is not a marker"), "{bad}: {err}");
    }
    let err = set(&server, &owner_view, &owner_auth, Uuid::new_v4(), None)
        .await
        .expect_err("an unknown id");
    assert!(err.contains("no hierarchical workflow"), "{err}");

    // A caller with no authority over the workflow.
    let (_stranger, stranger_auth, stranger_view) = seed_caller(&pool, &SCOPES).await;
    let err = set(
        &server,
        &stranger_view,
        &stranger_auth,
        wf,
        Some("portable"),
    )
    .await
    .expect_err("a stranger is refused");
    assert!(!err.is_empty());
    assert!(metadata_of(&pool, wf).await.get("portability").is_none());

    // The recorded submitter of a row owned by ANOTHER group it does not
    // write: the gate admits it on the submitter arm, the owner-scoped
    // UPDATE matches nothing, and the call is refused with nothing written.
    let (other, _other_auth, _other_view) = seed_caller(&pool, &SCOPES).await;
    let other_group = personal_group_of(&pool, other).await;
    let foreign = generation_of(&pool, "port-foreign", 0, owner, other_group, None).await;
    let err = set(&server, &owner_view, &owner_auth, foreign, Some("portable"))
        .await
        .expect_err("not a writer of the owner group");
    assert!(err.contains("owner group (its owning team)"), "{err}");
    assert!(metadata_of(&pool, foreign)
        .await
        .get("portability")
        .is_none());
    assert_eq!(caller_writes(&pool, foreign).await, 0);
}

async fn find_h(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    resolve: bool,
    portability: Option<&str>,
) -> Result<Vec<serde_json::Value>, String> {
    epigraph_mcp::tools::workflow_hierarchical::find_workflow_hierarchical(
        server,
        viewer,
        FindWorkflowHierarchicalParams {
            query: GOAL.to_string(),
            limit: Some(50),
            resolve_to_latest: Some(resolve),
            min_truth: Some(0.0),
            portability: portability.map(str::to_string),
        },
    )
    .await
    .map(|out| {
        first_text(&out)["workflows"]
            .as_array()
            .expect("workflows")
            .clone()
    })
    .map_err(|e| e.message.to_string())
}

fn ids_of(rows: &[serde_json::Value]) -> std::collections::BTreeSet<String> {
    rows.iter()
        .map(|r| r["workflow_id"].as_str().expect("id").to_string())
        .collect()
}

fn set_of(ids: &[Uuid]) -> std::collections::BTreeSet<String> {
    ids.iter().map(Uuid::to_string).collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn find_workflow_hierarchical_filters_and_keeps_head_flags_true(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let a0 = generation_of(&pool, "port-a", 0, agent, group, Some("portable")).await;
    let a1 = generation_of(&pool, "port-a", 1, agent, group, None).await;
    let b0 = generation_of(&pool, "port-b", 0, agent, group, Some("host:x")).await;
    let c0 = generation_of(&pool, "port-c", 0, agent, group, None).await;
    let server = app_role_server(&pool).await;

    for resolve in [false, true] {
        let all = find_h(&server, &view, resolve, None).await.expect("all");
        assert_eq!(ids_of(&all), set_of(&[a0, a1, b0, c0]), "resolve={resolve}");
        let bound = find_h(&server, &view, resolve, Some("host-bound"))
            .await
            .expect("host-bound");
        assert_eq!(ids_of(&bound), set_of(&[a1, b0, c0]), "resolve={resolve}");
        let host = find_h(&server, &view, resolve, Some("host:x"))
            .await
            .expect("host:x");
        assert_eq!(ids_of(&host), set_of(&[b0]));
        assert_eq!(host[0]["portability"], "host:x");
    }

    let plain = find_h(&server, &view, false, Some("portable"))
        .await
        .expect("portable");
    assert_eq!(ids_of(&plain), set_of(&[a0]));
    assert_eq!(plain[0]["portability"], "portable");

    let resolved = find_h(&server, &view, true, Some("portable"))
        .await
        .expect("portable, resolved");
    assert_eq!(
        ids_of(&resolved),
        set_of(&[a0]),
        "the unmarked head is not returned under \"portable\": {resolved:?}"
    );
    assert_eq!(resolved[0]["is_lineage_head"], false, "{resolved:?}");
    assert_eq!(resolved[0]["lineage_head_generation"], 1);

    let err = find_h(&server, &view, false, Some("host"))
        .await
        .expect_err("a malformed filter");
    assert!(err.contains("portability filter"), "{err}");
}

async fn list(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    cursor: Option<String>,
    limit: i64,
    portability: Option<&str>,
) -> serde_json::Value {
    first_text(
        &epigraph_mcp::tools::workflow_hierarchical::list_workflows(
            server,
            viewer,
            ListWorkflowsParams {
                limit: Some(limit),
                cursor,
                include_deprecated: Some(false),
                portability: portability.map(str::to_string),
            },
        )
        .await
        .expect("list_workflows"),
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn list_workflows_filters_lineages_and_flat_claims(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    // la: live generation 0 is portable; its newer generation 1 is retired.
    let la0 = generation_of(&pool, "port-la", 0, agent, group, Some("portable")).await;
    let la1 = generation_of(&pool, "port-la", 1, agent, group, None).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE id = $1")
        .bind(la1)
        .execute(&pool)
        .await
        .expect("retire");
    // lb: portable generation 0 under a LIVE unmarked generation 1.
    generation_of(&pool, "port-lb", 0, agent, group, Some("portable")).await;
    let lb1 = generation_of(&pool, "port-lb", 1, agent, group, None).await;
    let lc0 = generation_of(&pool, "port-lc", 0, agent, group, Some("portable")).await;
    let flat = seed_workflow_claim(&pool, "portability flat probe", &["one step"]).await;
    let server = app_role_server(&pool).await;

    let page = list(&server, &view, None, 200, Some("portable")).await;
    let entries = page["workflows"].as_array().expect("entries");
    let got: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|e| {
            (
                e["store"].as_str().unwrap(),
                e["live_workflow_id"].as_str().unwrap_or(""),
                e["portability"].as_str().unwrap_or(""),
            )
        })
        .collect();
    let (la0s, lc0s) = (la0.to_string(), lc0.to_string());
    assert_eq!(
        got,
        [
            ("hierarchical", la0s.as_str(), "portable"),
            ("hierarchical", lc0s.as_str(), "portable"),
        ],
        "{page}"
    );
    assert_eq!(entries[0]["workflow_id"], la1.to_string(), "still the head");
    assert_eq!(page["next_cursor"], serde_json::Value::Null);

    // Paged, a filter that skips the flat store ends the walk at the last
    // lineage page.
    let first = list(&server, &view, None, 1, Some("portable")).await;
    assert_eq!(first["workflows"][0]["live_workflow_id"], la0.to_string());
    let cursor = first["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_string();
    let second = list(&server, &view, Some(cursor), 1, Some("portable")).await;
    assert_eq!(second["workflows"][0]["live_workflow_id"], lc0.to_string());
    let tail = second["next_cursor"].as_str().map(str::to_string);
    if let Some(c) = tail {
        let third = list(&server, &view, Some(c), 1, Some("portable")).await;
        assert_eq!(
            third["workflows"].as_array().map(Vec::len),
            Some(0),
            "{third}"
        );
        assert_eq!(third["next_cursor"], serde_json::Value::Null);
    }

    let bound = list(&server, &view, None, 200, Some("host-bound")).await;
    let bound = bound["workflows"].as_array().expect("entries");
    assert!(bound
        .iter()
        .any(|e| e["live_workflow_id"] == lb1.to_string() && e["portability"].is_null()));
    assert!(bound
        .iter()
        .any(|e| e["store"] == "flat" && e["workflow_id"] == flat.to_string()));
    assert!(!bound
        .iter()
        .any(|e| e["live_workflow_id"] == la0.to_string()));

    let all = list(&server, &view, None, 200, None).await;
    assert!(all["workflows"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["workflow_id"] == flat.to_string() && e["portability"].is_null()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn find_workflow_filters_both_stores(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let portable = generation_of(&pool, "port-fa", 0, agent, group, Some("portable")).await;
    let unmarked = generation_of(&pool, "port-fb", 0, agent, group, None).await;
    let flat = seed_workflow_claim(&pool, &format!("{GOAL} flat"), &["a flat step"]).await;
    let server = app_role_server(&pool).await;

    let find = |p: Option<&'static str>| {
        let (server, view) = (&server, &view);
        async move {
            let out = epigraph_mcp::tools::workflows::find_workflow(
                server,
                view,
                FindWorkflowParams {
                    goal: GOAL.to_string(),
                    min_truth: Some(0.0),
                    limit: Some(20),
                    portability: p.map(str::to_string),
                },
            )
            .await
            .map_err(|e| e.message.to_string())?;
            let body = first_text(&out);
            let rows = body
                .as_array()
                .cloned()
                .or_else(|| body["workflows"].as_array().cloned())
                .unwrap_or_default();
            Ok::<_, String>(rows)
        }
    };

    let all = find(None).await.expect("unfiltered");
    assert_eq!(
        ids_of(&all),
        set_of(&[portable, unmarked, flat]),
        "CALIBRATION: both stores answer the goal: {all:?}"
    );
    let only = find(Some("portable")).await.expect("portable");
    assert_eq!(ids_of(&only), set_of(&[portable]), "{only:?}");
    assert_eq!(only[0]["portability"], "portable");
    let bound = find(Some("host-bound")).await.expect("host-bound");
    assert_eq!(ids_of(&bound), set_of(&[unmarked, flat]), "{bound:?}");
    let err = find(Some("everywhere")).await.expect_err("malformed");
    assert!(err.contains("portability filter"), "{err}");
}

async fn start(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    workflow_id: Option<Uuid>,
    canonical_name: Option<&str>,
    portability: Option<&str>,
) -> Result<serde_json::Value, String> {
    epigraph_mcp::tools::workflow_run::start_workflow_run(
        server,
        viewer,
        StartWorkflowRunParams {
            workflow_id: workflow_id.map(|w| w.to_string()),
            canonical_name: canonical_name.map(str::to_string),
            portability: portability.map(str::to_string),
        },
    )
    .await
    .map(|out| first_text(&out))
    .map_err(|e| e.message.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
async fn start_workflow_run_refuses_what_the_filter_does_not_admit(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let g0 = generation_of(&pool, "port-run", 0, agent, group, Some("portable")).await;
    let g1 = generation_of(&pool, "port-run", 1, agent, group, None).await;
    let server = app_role_server(&pool).await;
    let runs = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM workflow_runs")
            .fetch_one(&pool)
            .await
            .expect("runs")
    };

    let err = start(&server, &view, None, Some("port-run"), Some("portable"))
        .await
        .expect_err("the live head is unmarked");
    assert!(err.contains("unmarked (host-bound)"), "{err}");
    assert!(err.contains(&g1.to_string()), "the head is tested: {err}");
    assert_eq!(runs().await, 0, "nothing written");

    let run = start(&server, &view, Some(g0), None, Some("portable"))
        .await
        .expect("the portable generation by id");
    assert_eq!(run["workflow_id"], g0.to_string());
    assert_eq!(run["portability"], "portable");

    let run = start(&server, &view, None, Some("port-run"), Some("host-bound"))
        .await
        .expect("the unmarked head under host-bound");
    assert_eq!(run["workflow_id"], g1.to_string());
    assert_eq!(run["portability"], serde_json::Value::Null);

    let err = start(&server, &view, Some(g1), None, Some("host:x"))
        .await
        .expect_err("host:x does not admit an unmarked row");
    assert!(err.contains("no run was started"), "{err}");
    assert_eq!(runs().await, 2);

    let run = start(&server, &view, None, Some("port-run"), None)
        .await
        .expect("no filter");
    assert_eq!(run["workflow_id"], g1.to_string());
}
