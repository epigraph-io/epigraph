//! The workflow portability marker (backlog 893cb6d6) through the MCP tools,
//! on the application role with real tokens: the owning team sets it with
//! `set_workflow_portability`, and `find_workflow`,
//! `find_workflow_hierarchical`, `list_workflows` and `start_workflow_run`
//! filter on it. Unmarked is host-bound, and so is every flat workflow claim.
//!
//! * `the_owning_team_sets_the_marker`: a writer of the owner group stores
//!   (with the `wfd1` of the plan it marks), replaces and clears it (other
//!   metadata keys kept; one provenance row per write, whose before value is
//!   the one replaced); a malformed marker and an unknown id are refused; a
//!   caller with no authority over the workflow is refused by the gate with
//!   nothing written, and so is the recorded SUBMITTER of a row owned by a
//!   group it does not write (the submitter grants nothing); and a live
//!   `claims:admin` token, which the gate admits on its audited arm, is
//!   refused by the setter's own check with nothing written instead of being
//!   told a marker was stored.
//! * `the_owning_team_rule_does_not_rest_on_row_security`: the same admin
//!   token is refused on a login that skips row security, where the owner
//!   group's own writer is admitted.
//! * `the_audited_before_value_is_read_under_the_row_lock`: a marker another
//!   transaction commits while the setter waits for the row is the value the
//!   setter reports, and audits, as replaced.
//! * `find_workflow_hierarchical_filters_and_keeps_head_flags_true`: every
//!   returned row passes the filter, and with resolve_to_latest a portable
//!   generation under an unmarked head is returned flagged as NOT the head,
//!   with the head's generation, while the head itself is left out.
//! * `find_workflow_hierarchical_text_search_filters_before_the_limit` and its
//!   `_embedding_search_` twin: with limit 1 the portable row is returned
//!   although an unmarked row ranks before it.
//! * `list_workflows_filters_lineages_and_flat_claims`: a lineage is tested
//!   on its live generation, "portable" lists no flat claim (and the walk ends
//!   with a null cursor), "host-bound" lists them.
//! * `find_workflow_filters_both_stores`: "portable" returns only the portable
//!   hierarchical workflow, "host-bound" the flat claim and the unmarked one.
//!   `find_workflow_filters_both_stores_by_embedding` is the same for the two
//!   searches that run when the goal has an embedding.
//! * `start_workflow_run_refuses_what_the_filter_does_not_admit`: by
//!   canonical_name the live head is tested and never replaced by an older
//!   portable generation; nothing is written on a refusal.
//! * `a_marker_counts_only_for_the_plan_it_was_set_on` (the review's
//!   finding): after `add_step` edits the marked generation in place,
//!   `start_workflow_run` under "portable" refuses it (and admits it under
//!   "host-bound") until the owning team marks it again; so does an
//!   `executes` edge re-pointed directly, and a marker stored without a digest.
//! * `a_plan_with_no_digest_cannot_be_marked`: a plan with an unindexed edge
//!   has no `wfd1`, so marking it is refused with nothing written; clearing
//!   still works.
//! * `an_ingest_stores_no_caller_supplied_marker`: `ingest_workflow` drops a
//!   marker (and a digest) from the caller's metadata, so it is not stored,
//!   listed or runnable as portable, even beside the plan's own `wfd1`
//!   computed ahead of the ingest. The REST twin is
//!   `epigraph-api/tests/workflow_ingest_group_tenancy.rs`'s
//!   `a_rest_ingest_stores_no_caller_supplied_portability_marker`.
//! * `a_new_generation_starts_unmarked`: neither inherited from a marked
//!   parent nor carried over in a copy of the parent's stored metadata.
//!
//! # Verified to fail
//!
//! On the old code neither the tool nor any `portability` parameter existed.
//! Measured by mutation, each restored after:
//!
//! The setter's owner refusal has three guards: the explicit owner-group
//! check, the empty owner-scoped locking read and the `matched == 0` refusal.
//! Removing the explicit check alone lets the admin token mark the foreign row
//! on the exempt login and
//! `the_owning_team_rule_does_not_rest_on_row_security` fails;
//! `the_owning_team_sets_the_marker` stays green, because on the application
//! role any one guard refuses. It fails once all three are gone (the locking
//! read replaced by the plain one). Dropping `FOR UPDATE` reports the value
//! read before the rival committed and
//! `the_audited_before_value_is_read_under_the_row_lock` fails.
//!
//! Passing no filter to the two searches of `find_workflow_hierarchical` fails
//! both `_filters_before_the_limit` tests (no row is left); dropping the
//! filter from `find_workflow`'s two embedding searches fails
//! `find_workflow_filters_both_stores_by_embedding`. Removing the
//! `rows.retain` in `find_workflow_hierarchical` returns the unmarked head under "portable"
//! and `find_workflow_hierarchical_filters_and_keeps_head_flags_true` fails;
//! making `flat_admitted` always true fails both
//! `list_workflows_filters_lineages_and_flat_claims` and
//! `find_workflow_filters_both_stores`; removing the check in
//! `start_workflow_run` fails
//! `start_workflow_run_refuses_what_the_filter_does_not_admit`. Counting the
//! stored marker for a run whatever its digest (the code before the review's
//! fix) fails `a_marker_counts_only_for_the_plan_it_was_set_on` at the
//! refusal after `add_step`; storing an empty digest for a plan with none
//! fails `a_plan_with_no_digest_cannot_be_marked` at its refusal. Before
//! ingest dropped the keys, `an_ingest_stores_no_caller_supplied_marker` failed
//! with the self-digested marker stored, listed AND run as portable, and
//! `a_new_generation_starts_unmarked` with generation 2 carrying generation
//! 0's marker.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::step_ops::AddStepParams;
use epigraph_mcp::types::{
    FindWorkflowHierarchicalParams, FindWorkflowParams, ListWorkflowsParams,
    SetWorkflowPortabilityParams, StartWorkflowRunParams,
};
use sqlx::PgPool;
use uuid::Uuid;

const GOAL: &str = "portability tool probe";

async fn app_role_pools(pool: &PgPool) -> (PgPool, ScopedPool) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    (fixture::downgraded_pool(pool, "epigraph_app").await, scoped)
}

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let (plain, scoped) = app_role_pools(pool).await;
    build_scoped_test_server(plain, scoped)
}

/// [`app_role_server`] whose embedder answers `vector` for every text. The key
/// only makes it a non-mock embedder; the generator replaces the provider, so
/// nothing leaves the process.
async fn app_role_server_embedding(pool: &PgPool, vector: Vec<f32>) -> EpiGraphMcpFull {
    let (plain, scoped) = app_role_pools(pool).await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0xA7u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), Some("unused".to_string()))
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(move |_text: &str| Ok(vector.clone())));
    EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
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
    let wfd1 = out["wfd1"].as_str().expect("the marked plan's digest");
    assert!(wfd1.starts_with("wfd1:"), "{out}");
    let md = metadata_of(&pool, wf).await;
    assert_eq!(md["portability"], "portable");
    assert_eq!(md["portability_wfd1"], wfd1, "stored with its plan: {md}");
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
    assert!(md.get("portability_wfd1").is_none(), "{md}");
    assert_eq!(caller_writes(&pool, wf).await, 3, "one provenance row each");
    // The audit row's before value is the one its UPDATE replaced.
    let last: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'workflows.caller_write' AND details->>'workflow_id' = $1::text \
          ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(wf)
    .fetch_one(&pool)
    .await
    .expect("the last provenance row");
    assert_eq!(last["write"]["portability_before"], "host:x", "{last}");
    assert_eq!(
        last["write"]["portability_after"],
        serde_json::Value::Null,
        "{last}"
    );
    assert!(
        last["write"]["portability_wfd1_before"]
            .as_str()
            .is_some_and(|d| d.starts_with("wfd1:")),
        "{last}"
    );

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
    assert!(
        err.contains("is not a live writer (or admin) of the workflow's owner group")
            && err.contains("Nothing was written"),
        "refused by the workflow authority gate: {err}"
    );
    assert!(metadata_of(&pool, wf).await.get("portability").is_none());

    // The recorded submitter of a row owned by ANOTHER group it does not
    // write: the submitter grants nothing, so the gate refuses it.
    let (other, _other_auth, _other_view) = seed_caller(&pool, &SCOPES).await;
    let other_group = personal_group_of(&pool, other).await;
    let foreign = generation_of(&pool, "port-foreign", 0, owner, other_group, None).await;
    let err = set(&server, &owner_view, &owner_auth, foreign, Some("portable"))
        .await
        .expect_err("not a writer of the owner group");
    assert!(
        err.contains("is not a live writer (or admin) of the workflow's owner group"),
        "{err}"
    );

    // A live claims:admin token: the gate admits it on the audited arm, the
    // setter's owner-group check refuses it, and nothing is written.
    let (admin_auth, admin_view) = granted_server_admin(&server, &pool).await;
    let err = set(&server, &admin_view, &admin_auth, foreign, Some("portable"))
        .await
        .expect_err("the admin arm does not write the owner group");
    assert!(err.contains("owner group (its owning team)"), "{err}");
    assert!(metadata_of(&pool, foreign)
        .await
        .get("portability")
        .is_none());
    assert_eq!(caller_writes(&pool, foreign).await, 0);
}

/// The owning-team rule where row security does not apply: `build_test_server`
/// runs on the fixture's superuser login, which skips 237's UPDATE policy, so
/// only the setter's own owner-group check can refuse.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owning_team_rule_does_not_rest_on_row_security(pool: PgPool) {
    let exempt: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&pool)
    .await
    .expect("the login");
    assert!(exempt, "CALIBRATION: this login skips row security");

    let (owner, owner_auth, owner_view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, owner).await;
    let own = generation_of(&pool, "port-exempt-own", 0, owner, group, None).await;
    let (other, _auth, _view) = seed_caller(&pool, &SCOPES).await;
    let other_group = personal_group_of(&pool, other).await;
    let foreign = generation_of(&pool, "port-exempt-foreign", 0, owner, other_group, None).await;
    let server = build_test_server(pool.clone());

    set(&server, &owner_view, &owner_auth, own, Some("portable"))
        .await
        .expect("CALIBRATION: a writer of the owner group marks its row on this login");

    // The one caller the gate admits without the owner group: the audited
    // claims:admin arm.
    let (admin_auth, admin_view) = granted_server_admin(&server, &pool).await;
    let err = set(&server, &admin_view, &admin_auth, foreign, Some("portable"))
        .await
        .expect_err("the admin arm does not write the owner group");
    assert!(err.contains("owner group (its owning team)"), "{err}");
    assert!(metadata_of(&pool, foreign)
        .await
        .get("portability")
        .is_none());
    assert_eq!(caller_writes(&pool, foreign).await, 0);
}

/// The value the audit row calls "before" is read under the row lock: a
/// marker change that commits while the setter waits for the row is the one
/// it reports as replaced.
#[sqlx::test(migrations = "../../migrations")]
async fn the_audited_before_value_is_read_under_the_row_lock(pool: PgPool) {
    let (owner, auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, owner).await;
    let wf = generation_of(&pool, "port-lock", 0, owner, group, Some("host:old")).await;
    let server = app_role_server(&pool).await;

    let mut rival = pool.begin().await.expect("rival transaction");
    sqlx::query(
        "UPDATE workflows SET metadata = metadata || '{\"portability\": \"host:rival\"}'::jsonb \
          WHERE id = $1",
    )
    .bind(wf)
    .execute(&mut *rival)
    .await
    .expect("the rival's uncommitted marker");

    let release = async {
        let mut waiting = false;
        for _ in 0..200 {
            waiting = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&pool)
            .await
            .expect("lock waiters");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        rival.commit().await.expect("the rival commits");
        waiting
    };
    let (out, waited) = tokio::join!(set(&server, &view, &auth, wf, Some("portable")), release);
    assert!(waited, "CALIBRATION: the setter waited for the rival's row");
    let out = out.expect("marked after the rival");
    assert_eq!(out["previous_portability"], "host:rival", "{out}");
    let before: String = sqlx::query_scalar(
        "SELECT details->'write'->>'portability_before' FROM security_events \
          WHERE event_type = 'workflows.caller_write' AND details->>'workflow_id' = $1::text",
    )
    .bind(wf)
    .fetch_one(&pool)
    .await
    .expect("the provenance row");
    assert_eq!(before, "host:rival");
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

/// A unit query vector, and one at cosine similarity 0.8 to it: above the
/// tool's 0.5 floor, and further away than the query vector itself.
fn near_and_far() -> (Vec<f32>, Vec<f32>) {
    let mut near = vec![0.0_f32; 1536];
    near[0] = 1.0;
    let mut far = vec![0.0_f32; 1536];
    far[0] = 0.8;
    far[1] = 0.6;
    (near, far)
}

async fn embed_goal(pool: &PgPool, id: Uuid, vector: &[f32]) {
    epigraph_db::WorkflowRepository::set_goal_embedding(pool, id, vector)
        .await
        .expect("goal embedding");
}

/// `find_workflow_hierarchical` for ONE row: its `search_path` and ids.
async fn find_one_h(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    query: &str,
    portability: Option<&str>,
) -> (String, std::collections::BTreeSet<String>) {
    let out = epigraph_mcp::tools::workflow_hierarchical::find_workflow_hierarchical(
        server,
        viewer,
        FindWorkflowHierarchicalParams {
            query: query.to_string(),
            limit: Some(1),
            resolve_to_latest: Some(false),
            min_truth: Some(0.0),
            portability: portability.map(str::to_string),
        },
    )
    .await
    .expect("find_workflow_hierarchical");
    let body = first_text(&out);
    (
        body["search_path"]
            .as_str()
            .expect("search_path")
            .to_string(),
        ids_of(body["workflows"].as_array().expect("workflows")),
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn find_workflow_hierarchical_text_search_filters_before_the_limit(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    // The text search returns the newest row first, so the portable row is last.
    let portable = generation_of(&pool, "port-lim-a", 0, agent, group, Some("portable")).await;
    let first = generation_of(&pool, "port-lim-b", 0, agent, group, None).await;
    sqlx::query("UPDATE workflows SET created_at = created_at - interval '1 day' WHERE id = $1")
        .bind(portable)
        .execute(&pool)
        .await
        .expect("an older portable row");
    let server = app_role_server(&pool).await;

    assert_eq!(
        find_one_h(&server, &view, GOAL, None).await,
        ("ilike".to_string(), set_of(&[first])),
        "CALIBRATION: unfiltered, an unmarked row takes the only place"
    );
    assert_eq!(
        find_one_h(&server, &view, GOAL, Some("portable")).await,
        ("ilike".to_string(), set_of(&[portable]))
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn find_workflow_hierarchical_embedding_search_filters_before_the_limit(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let (near, far) = near_and_far();
    let nearest = generation_of(&pool, "port-emb-a", 0, agent, group, None).await;
    embed_goal(&pool, nearest, &near).await;
    let portable = generation_of(&pool, "port-emb-b", 0, agent, group, Some("portable")).await;
    embed_goal(&pool, portable, &far).await;

    let server = app_role_server_embedding(&pool, near).await;

    let query = "xyzzy matches no text";
    assert_eq!(
        find_one_h(&server, &view, query, None).await,
        ("embedding".to_string(), set_of(&[nearest])),
        "CALIBRATION: unfiltered, the nearer unmarked row takes the only place"
    );
    assert_eq!(
        find_one_h(&server, &view, query, Some("portable")).await,
        ("embedding".to_string(), set_of(&[portable]))
    );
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
                    space: None,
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

/// The legs `find_workflow` runs when it HAS a query embedding (the normal
/// production path): no later step filters their rows, so each must apply the
/// filter itself. The goal matches no text, so no text fallback can answer.
#[sqlx::test(migrations = "../../migrations")]
async fn find_workflow_filters_both_stores_by_embedding(pool: PgPool) {
    let (agent, _auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let (near, _far) = near_and_far();
    let portable = generation_of(&pool, "port-ea", 0, agent, group, Some("portable")).await;
    let unmarked = generation_of(&pool, "port-eb", 0, agent, group, None).await;
    let flat = seed_workflow_claim(&pool, "embedding flat", &["a flat step"]).await;
    embed_goal(&pool, portable, &near).await;
    embed_goal(&pool, unmarked, &near).await;
    let literal = epigraph_db::pgvector_literal(&near);
    sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = $1")
        .bind(flat)
        .bind(&literal)
        .execute(&pool)
        .await
        .expect("flat embedding");
    let server = app_role_server(&pool).await;

    let mut seen = Vec::new();
    for portability in [None, Some("portable"), Some("host-bound")] {
        let out = epigraph_mcp::tools::workflows::__test_only::find_workflow_with_pgvec(
            &server,
            &view,
            FindWorkflowParams {
                space: None,
                goal: "xyzzy matches no text".to_string(),
                min_truth: Some(0.0),
                limit: Some(20),
                portability: portability.map(str::to_string),
            },
            Some(literal.clone()),
        )
        .await
        .expect("find_workflow");
        seen.push(ids_of(first_text(&out).as_array().expect("rows")));
    }
    assert_eq!(
        seen,
        [
            set_of(&[portable, unmarked, flat]),
            set_of(&[portable]),
            set_of(&[unmarked, flat]),
        ],
        "[unfiltered, portable, host-bound]; portable={portable} unmarked={unmarked} flat={flat}"
    );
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
    let (agent, auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let g0 = generation_of(&pool, "port-run", 0, agent, group, None).await;
    let g1 = generation_of(&pool, "port-run", 1, agent, group, None).await;
    let server = app_role_server(&pool).await;
    set(&server, &view, &auth, g0, Some("portable"))
        .await
        .expect("the owning team marks generation 0");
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

/// Generation 0 of the PUBLIC lineage `name` with a phase (`plan_index` 0)
/// and one step under it (`plan_index` 1), the shape `add_step` extends.
async fn phased_generation(pool: &PgPool, name: &str, submitter: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id, \
                                metadata) \
         VALUES ($1, $2, 0, $3, 'public', $4, $5)",
    )
    .bind(id)
    .bind(name)
    .bind(format!("{GOAL} {name}"))
    .bind(group)
    .bind(serde_json::json!({ "epigraph_submitted_by": submitter.to_string() }))
    .execute(pool)
    .await
    .expect("workflow row");
    for (index, level) in [(0, 1), (1, 2)] {
        let claim = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, properties) \
             VALUES ($1, $2, $3, 0.8, $4, true, 'public', $5, jsonb_build_object('level', $6))",
        )
        .bind(claim)
        .bind(format!("portability level-{level} item {claim}"))
        .bind(claim.as_bytes().repeat(2))
        .bind(submitter)
        .bind(group)
        .bind(level)
        .execute(pool)
        .await
        .expect("plan claim");
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes', \
                     jsonb_build_object('plan_index', $3, 'level', $4))",
        )
        .bind(id)
        .bind(claim)
        .bind(index)
        .bind(level)
        .execute(pool)
        .await
        .expect("executes edge");
    }
    id
}

async fn run_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workflow_runs")
        .fetch_one(pool)
        .await
        .expect("runs")
}

/// The review's finding: `add_step` edits the head generation's plan in
/// place, so a marker that outlived the edit would hand a harness that asked
/// for "portable" a plan with a step nobody marked. The marker is bound to the
/// `wfd1` of the plan it was set on, and `start_workflow_run` counts it only
/// for that plan, whatever changed the plan (`add_step` here, then a cascade's
/// re-point of an `executes` edge written directly), and a marker stored
/// without a digest (no tool stores one; the row is seeded directly) never
/// counts for a run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_marker_counts_only_for_the_plan_it_was_set_on(pool: PgPool) {
    let (agent, auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let name = "port-bound";
    let wf = phased_generation(&pool, name, agent, group).await;
    let server = app_role_server(&pool).await;

    let marked = set(&server, &view, &auth, wf, Some("portable"))
        .await
        .expect("the owning team marks it");
    let run = start(&server, &view, None, Some(name), Some("portable"))
        .await
        .expect("the marked plan runs under \"portable\"");
    assert_eq!(
        run["wfd1"], marked["wfd1"],
        "the plan that was marked: {run}"
    );
    assert_eq!(run["portability"], "portable");
    assert_eq!(run_count(&pool).await, 1);

    // An in-place edit of the marked generation.
    let added = epigraph_mcp::tools::step_ops::add_step(
        &server,
        &view,
        AddStepParams {
            canonical_name: name.to_string(),
            step_text: "send the result with the host-only chat tool".to_string(),
            position: None,
        },
        Some(&auth),
    )
    .await
    .unwrap_or_else(|e| panic!("CALIBRATION: the owner adds a step: {}", e.message));
    assert_eq!(first_text(&added)["workflow_id"], wf.to_string());
    assert_eq!(
        metadata_of(&pool, wf).await["portability"],
        "portable",
        "PRECONDITION: the stored marker outlives the edit"
    );

    let err = start(&server, &view, None, Some(name), Some("portable"))
        .await
        .expect_err("the edited plan is not the plan that was marked");
    assert!(
        err.contains("does not match the plan you would lock")
            && err.contains("no run was started"),
        "{err}"
    );
    assert_eq!(run_count(&pool).await, 1, "nothing written");
    let run = start(&server, &view, Some(wf), None, Some("host-bound"))
        .await
        .expect("the edited plan is host-bound");
    assert_eq!(run["portability"], serde_json::Value::Null, "{run}");
    assert_ne!(run["wfd1"], marked["wfd1"]);

    // Marked again by its owning team, the edited plan runs as portable.
    let remarked = set(&server, &view, &auth, wf, Some("portable"))
        .await
        .expect("marked again");
    assert_eq!(remarked["previous_portability"], "portable");
    assert_eq!(remarked["wfd1"], run["wfd1"], "bound to the edited plan");
    start(&server, &view, None, Some(name), Some("portable"))
        .await
        .expect("the re-marked plan runs");

    // A cascade-shaped edit no tool of the owning team made: one `executes`
    // edge re-pointed onto another claim.
    let other = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, 'a re-pointed step', $2, 0.8, $3, true, 'public', $4, \
                 '{\"level\": 2}'::jsonb)",
    )
    .bind(other)
    .bind(other.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .execute(&pool)
    .await
    .expect("the other claim");
    let moved = sqlx::query(
        "UPDATE edges SET target_id = $2 \
          WHERE source_id = $1 AND relationship = 'executes' \
            AND (properties->>'plan_index')::int = 1",
    )
    .bind(wf)
    .bind(other)
    .execute(&pool)
    .await
    .expect("re-point")
    .rows_affected();
    assert_eq!(moved, 1, "CALIBRATION: the one edge");
    let err = start(&server, &view, Some(wf), None, Some("portable"))
        .await
        .expect_err("a re-pointed plan is not the plan that was marked");
    assert!(
        err.contains("does not match the plan you would lock"),
        "{err}"
    );

    // A marker stored without a digest, seeded directly.
    let undigested =
        generation_of(&pool, "port-no-digest", 0, agent, group, Some("portable")).await;
    let err = start(&server, &view, Some(undigested), None, Some("portable"))
        .await
        .expect_err("an undigested marker does not count for a run");
    assert!(err.contains("stored without a plan digest"), "{err}");
}

/// A plan with no `wfd1` as the caller reads it cannot be marked: there is
/// nothing to bind the marker to. Clearing needs no digest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_with_no_digest_cannot_be_marked(pool: PgPool) {
    let (agent, auth, view) = seed_caller(&pool, &SCOPES).await;
    let group = personal_group_of(&pool, agent).await;
    let wf = generation_of(&pool, "port-undigested", 0, agent, group, None).await;
    let unindexed = sqlx::query(
        "UPDATE edges SET properties = properties - 'plan_index' \
          WHERE source_id = $1 AND relationship = 'executes'",
    )
    .bind(wf)
    .execute(&pool)
    .await
    .expect("unindex")
    .rows_affected();
    assert_eq!(unindexed, 1, "CALIBRATION: the one edge");
    let server = app_role_server(&pool).await;

    let err = set(&server, &view, &auth, wf, Some("portable"))
        .await
        .expect_err("no digest to bind the marker to");
    assert!(err.contains("has no wfd1 digest"), "{err}");
    let md = metadata_of(&pool, wf).await;
    assert!(
        md.get("portability").is_none() && md.get("portability_wfd1").is_none(),
        "nothing written: {md}"
    );
    assert_eq!(caller_writes(&pool, wf).await, 0);

    let out = set(&server, &view, &auth, wf, None)
        .await
        .expect("clearing needs no digest");
    assert_eq!(out["portability"], serde_json::Value::Null);
    assert_eq!(out["wfd1"], serde_json::Value::Null);
}

/// An `ingest_workflow` extraction of `name` as a client sends it: one phase
/// with one step reading `step`, `metadata` and `tags` as given. Its goal
/// carries [`GOAL`], so the finder helpers match it.
fn ingest_extraction(
    name: &str,
    step: &str,
    metadata: serde_json::Value,
    tags: &[&str],
) -> epigraph_ingest::workflow::WorkflowExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"canonical_name": name, "goal": format!("{GOAL} {name}"),
                   "generation": 0, "tags": tags, "metadata": metadata},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": format!("{name} phase"), "steps": [
            {"compound": step, "rationale": "ordered", "operations": [], "generality": [],
             "confidence": 0.8}]}],
        "relationships": []
    }))
    .expect("the extraction")
}

/// The `wfd1` a caller computes for its own extraction BEFORE it ingests it:
/// every input is the caller's (names, texts, and ids derived from both).
fn wfd1_ahead(extraction: &epigraph_ingest::workflow::WorkflowExtraction) -> String {
    let plan = epigraph_ingest::workflow::builder::build_ingest_plan(extraction);
    epigraph_ingest::workflow::frozen_plan::wfd1(
        &extraction.source.canonical_name,
        extraction.source.generation,
        plan.claims
            .iter()
            .map(|c| epigraph_ingest::workflow::frozen_plan::DigestItem {
                level: u32::from(c.level),
                claim_id: c.id,
                content: &c.content,
            }),
    )
}

/// What the tools make of `wf`'s marker: (stored marker, stored digest,
/// `find_workflow_hierarchical` lists it as portable, `list_workflows` does,
/// `start_workflow_run` runs it as portable).
async fn as_portable(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    wf: Uuid,
) -> (
    Option<serde_json::Value>,
    Option<serde_json::Value>,
    bool,
    bool,
    bool,
) {
    let md = metadata_of(pool, wf).await;
    let found = find_h(server, viewer, false, Some("portable"))
        .await
        .expect("the finder runs");
    let listed = list(server, viewer, None, 50, Some("portable")).await;
    let listed = listed["workflows"]
        .as_array()
        .unwrap_or_else(|| panic!("a workflows array: {listed}"))
        .clone();
    let names =
        |rows: &[serde_json::Value]| rows.iter().any(|r| r.to_string().contains(&wf.to_string()));
    (
        md.get("portability").cloned(),
        md.get("portability_wfd1").cloned(),
        names(&found),
        names(&listed),
        start(server, viewer, Some(wf), None, Some("portable"))
            .await
            .is_ok(),
    )
}

/// Only `set_workflow_portability` writes the marker: `ingest_workflow` drops
/// both keys from the caller's `source.metadata` (every other key is kept), so
/// a supplied marker is not stored, not listed and not runnable as portable,
/// even with the plan's own `wfd1` computed ahead of the ingest beside it.
/// Marked by the owning team afterwards, the same row is all three.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_stores_no_caller_supplied_marker(pool: PgPool) {
    let (_agent, auth, view) = seed_caller(&pool, &SCOPES).await;
    let server = app_role_server(&pool).await;

    for (name, digested, tags) in [
        ("port-self-digested", true, &[][..]),
        ("port-self-marked", false, &["tagged"][..]),
    ] {
        let mut metadata = serde_json::json!({"portability": "portable", "owner_team": "infra"});
        let ahead = wfd1_ahead(&ingest_extraction(name, "one step", metadata.clone(), tags));
        if digested {
            metadata["portability_wfd1"] = serde_json::json!(ahead);
        }
        let out = epigraph_mcp::tools::workflow_ingest::ingest_workflow(
            &server,
            &view,
            serde_json::from_value(serde_json::json!({
                "extraction": ingest_extraction(name, "one step", metadata, tags),
                "embed": false,
            }))
            .expect("the tool's parameters"),
            Some(&auth),
        )
        .await
        .unwrap_or_else(|e| panic!("{name} is ingested, not refused: {}", e.message));
        let out = first_text(&out);
        let wf = Uuid::parse_str(out["workflow_id"].as_str().expect("id")).expect("uuid");
        let md = metadata_of(&pool, wf).await;
        assert_eq!(md["owner_team"], "infra", "other keys are kept: {md}");

        let run = start(&server, &view, Some(wf), None, None)
            .await
            .expect("the plan runs with no filter");
        assert_eq!(
            run["wfd1"], ahead,
            "CALIBRATION: the digest computed ahead is the stored plan's"
        );

        assert_eq!(
            as_portable(&pool, &server, &view, wf).await,
            (None, None, false, false, false),
            "{name}: (marker, digest, found, listed, runs) as portable"
        );

        // POSITIVE CONTROL: only the marker kept it out.
        set(&server, &view, &auth, wf, Some("portable"))
            .await
            .expect("the owning team marks it");
        assert_eq!(
            as_portable(&pool, &server, &view, wf).await,
            (
                Some(serde_json::json!("portable")),
                Some(serde_json::json!(ahead)),
                true,
                true,
                true
            ),
            "{name}: marked by its owning team"
        );
    }
}

/// A NEW GENERATION starts unmarked: the parent's marker was set on the
/// parent's plan. Nothing copies it (generation 1, whose ingest supplies no
/// metadata, under a marked generation 0), and a client that carries the
/// parent's stored metadata into its extraction does not either (generation
/// 2). The marked generation keeps its marker.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_starts_unmarked(pool: PgPool) {
    let (_agent, auth, view) = seed_caller(&pool, &SCOPES).await;
    let server = app_role_server(&pool).await;
    let name = "port-lineage";

    let out = epigraph_mcp::tools::workflow_ingest::ingest_workflow(
        &server,
        &view,
        serde_json::from_value(serde_json::json!({
            "extraction": ingest_extraction(name, "step v0", serde_json::json!({}), &[]),
            "embed": false,
        }))
        .expect("the tool's parameters"),
        Some(&auth),
    )
    .await
    .unwrap_or_else(|e| panic!("generation 0: {}", e.message));
    let g0 = Uuid::parse_str(first_text(&out)["workflow_id"].as_str().expect("id")).expect("uuid");
    set(&server, &view, &auth, g0, Some("portable"))
        .await
        .expect("the owning team marks generation 0");
    let parents = metadata_of(&pool, g0).await;
    assert!(
        parents.get("portability").is_some() && parents.get("portability_wfd1").is_some(),
        "CALIBRATION: both keys are there to copy: {parents}"
    );

    for (generation, step, metadata) in [
        (1, "step v1", serde_json::json!({})),
        (2, "step v2", parents.clone()),
    ] {
        let out = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy(
            &server,
            &view,
            serde_json::from_value(serde_json::json!({
                "parent_canonical_name": name,
                "extraction": ingest_extraction(name, step, metadata, &[]),
            }))
            .expect("the tool's parameters"),
            Some(&auth),
        )
        .await
        .unwrap_or_else(|e| panic!("generation {generation}: {}", e.message));
        let out = first_text(&out);
        assert_eq!(out["new_generation"], generation, "{out}");
        let id = Uuid::parse_str(out["workflow_id"].as_str().expect("id")).expect("uuid");
        assert_eq!(
            as_portable(&pool, &server, &view, id).await,
            (None, None, false, false, false),
            "generation {generation}: (marker, digest, found, listed, runs) as portable"
        );
        let err = start(&server, &view, None, Some(name), Some("portable"))
            .await
            .expect_err("the live head is the new, unmarked generation");
        assert!(err.contains("unmarked (host-bound)"), "{err}");
    }

    assert_eq!(metadata_of(&pool, g0).await, parents, "untouched");
    start(&server, &view, Some(g0), None, Some("portable"))
        .await
        .expect("the marked generation still runs as portable");
}
