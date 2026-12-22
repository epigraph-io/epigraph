//! Backlog 222289f3: the stdio workflow mutation tools (`add_step`,
//! `delete_step`, `improve_workflow_hierarchy`, `deprecate_workflow`,
//! `evolve_step`, and since backlog 893cb6d6 `set_workflow_portability`) check the stdio caller's authority over the TARGET lineage,
//! as their HTTP twins check theirs.
//!
//! Before this change `tools::workflow_authority::require_workflow_authority`
//! returned an unchecked grant for every stdio call, and the writes run on the
//! workflow-ingest system agent's stamp, which writes every group the system
//! agent was made a writer of. So a stdio agent that could not even READ a
//! group-private lineage (every read of it answered "not found") could add a
//! step to it, soft-delete its steps, mint its next generation, or deprecate
//! it; the REST twins refused the same outsider.
//!
//! The rule on stdio, decided on the stdio identity (this server's agent):
//!
//! * the caller must READ the row on its OWN stamp; a row it cannot read is
//!   refused without its id;
//! * it must be a live writer of the row's OWNER GROUP to edit, and a live
//!   admin of it to retire (`delete_step`, `deprecate_workflow`), on public and
//!   group rows alike. The recorded submitter and its operator are no arm
//!   (ownership P1), and there is no admin arm without a token;
//! * every admitted write records one `workflows.caller_write` row naming the
//!   acting agent, with `transport = "stdio"` and no token.
//!
//! Every pool the servers hold is `epigraph_app` (a superuser pool bypasses
//! the row security the read check relies on); seeding runs on the superuser
//! pool. Two stdio servers share the database: `member` (a writer of the
//! team group, the lineage's submitter) and `outsider` (no membership).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_db::{GroupRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::evolve_step::EvolveStepParams;
use epigraph_mcp::tools::step_ops::{AddStepParams, DeleteStepParams};
use epigraph_mcp::types::{
    DeprecateWorkflowParams, ImproveWorkflowHierarchyParams, IngestWorkflowParams,
    LinkHierarchicalParams, SetWorkflowPortabilityParams,
};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const MEMBER_SEED: u8 = 0x5A;
const OUTSIDER_SEED: u8 = 0x5B;

async fn app_role_server(pool: &PgPool, seed: u8) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
}

/// The stdio viewer and agent id of `server` (what a stdio `#[tool]` body
/// resolves with no token).
async fn stdio(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    seed: u8,
) -> (epigraph_db::visibility::Viewer, Uuid) {
    let viewer = tools::viewer::request_viewer(server, None)
        .await
        .expect("the stdio viewer");
    let key = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32])
        .expect("signer")
        .public_key();
    let agent = sqlx::query_scalar::<_, Uuid>("SELECT id FROM agents WHERE public_key = $1")
        .bind(key.as_slice())
        .fetch_one(pool)
        .await
        .expect("the stdio agent");
    (viewer, agent)
}

fn extraction(name: &str, step: &str) -> epigraph_ingest::workflow::WorkflowExtraction {
    serde_json::from_value(json!({
        "source": {"canonical_name": name, "goal": format!("workflow-plan goal for {name}"),
                   "generation": 0, "metadata": {}},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": format!("{name} phase"),
                    "steps": [{"compound": step, "rationale": "r",
                               "operations": [], "generality": [], "confidence": 0.8}]}],
        "relationships": []
    }))
    .expect("extraction")
}

async fn ingest(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    name: &str,
    group: Option<Uuid>,
) {
    let mut params = json!({ "extraction": extraction(name, &format!("{name} step")) });
    if let Some(g) = group {
        params["tenancy"] = json!({"visibility": "group", "owner_group_id": g});
    }
    let params: IngestWorkflowParams = serde_json::from_value(params).expect("params");
    tools::workflow_ingest::ingest_workflow(server, viewer, params, None)
        .await
        .expect("the stdio ingest");
}

/// [`ingest`] with the explicit PUBLIC tenancy, owned by the caller's own
/// default group (an undeclared ingest would be private to it).
async fn ingest_public(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    name: &str,
) {
    let group =
        common::default_owner_group(pool, viewer.principal().expect("the stdio agent")).await;
    let params = json!({
        "extraction": extraction(name, &format!("{name} step")),
        "tenancy": {"visibility": "public", "owner_group_id": group},
    });
    let params: IngestWorkflowParams = serde_json::from_value(params).expect("params");
    tools::workflow_ingest::ingest_workflow(server, viewer, params, None)
        .await
        .expect("the stdio ingest");
}

/// A team group whose writers are the workflow-ingest system agent and
/// `member`; `outsider` holds nothing in it.
async fn team_group(pool: &PgPool, member: Uuid) -> Uuid {
    let system = {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_ingest_executor::get_or_create_system_agent(&mut conn)
            .await
            .expect("the system agent")
    };
    let (admin, _) = fixture::seed_agent_with_group(pool, "stdio-authority-admin").await;
    let g = Uuid::new_v4();
    GroupRepository::create_with_admin(
        pool,
        g,
        Some("stdio-authority team group"),
        &format!("did:epigraph:test:stdio-authority:{g}"),
        blake3::hash(g.as_bytes()).as_bytes(),
        None,
        admin,
    )
    .await
    .expect("the team group");
    for agent in [system, member] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(g)
        .bind(agent)
        .execute(pool)
        .await
        .expect("writer row");
    }
    g
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    rows: Vec<(i32, f64)>,
    executes: i64,
    step_truths: Vec<f64>,
    claims: i64,
    caller_writes: i64,
}

/// Everything a mutation of `name` could change, read on the superuser pool.
async fn snapshot(pool: &PgPool, name: &str) -> Snapshot {
    let rows: Vec<(i32, f64)> = sqlx::query_as(
        "SELECT generation, truth_value FROM workflows WHERE canonical_name = $1 \
          ORDER BY generation",
    )
    .bind(name)
    .fetch_all(pool)
    .await
    .expect("rows");
    let executes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges e JOIN workflows w ON w.id = e.source_id \
          WHERE w.canonical_name = $1 AND e.relationship = 'executes'",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("executes");
    let step_truths: Vec<f64> = sqlx::query_scalar(
        "SELECT c.truth_value FROM claims c JOIN edges e ON e.target_id = c.id \
           JOIN workflows w ON w.id = e.source_id \
          WHERE w.canonical_name = $1 AND e.relationship = 'executes' ORDER BY c.id",
    )
    .bind(name)
    .fetch_all(pool)
    .await
    .expect("step truths");
    let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(pool)
        .await
        .expect("claims");
    let caller_writes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'workflows.caller_write'",
    )
    .fetch_one(pool)
    .await
    .expect("caller writes");
    Snapshot {
        rows,
        executes,
        step_truths,
        claims,
        caller_writes,
    }
}

async fn head(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM workflows WHERE canonical_name = $1 ORDER BY generation DESC LIMIT 1",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("head")
}

async fn step_of(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    sqlx::query_as(
        "SELECT c.id, c.step_lineage_id FROM claims c JOIN edges e ON e.target_id = c.id \
           JOIN workflows w ON w.id = e.source_id \
          WHERE w.canonical_name = $1 AND e.relationship = 'executes' \
            AND c.step_lineage_id IS NOT NULL LIMIT 1",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("a step")
}

fn add(name: &str, text: &str) -> AddStepParams {
    AddStepParams {
        canonical_name: name.to_string(),
        step_text: text.to_string(),
        position: None,
    }
}

fn improve(name: &str, text: &str) -> ImproveWorkflowHierarchyParams {
    ImproveWorkflowHierarchyParams {
        parent_canonical_name: name.to_string(),
        extraction: extraction(name, text),
    }
}

fn deprecate(id: Uuid) -> DeprecateWorkflowParams {
    DeprecateWorkflowParams {
        workflow_id: id.to_string(),
        reason: "stdio authority".to_string(),
        cascade: Some(false),
    }
}

fn evolve(parent: Uuid, content: &str) -> EvolveStepParams {
    EvolveStepParams {
        parent_id: parent.to_string(),
        canonical_name: None,
        step_index: None,
        step_lineage_id: String::new(),
        content: content.to_string(),
        edge_type: "revises".to_string(),
        rationale: Some("stdio authority".to_string()),
        level: Some(2),
    }
}

/// Every stdio mutation tool, run by `server` as its stdio agent against
/// lineage `name`: `Some(message)` if refused, `None` if admitted, in the
/// order add_step, delete_step, improve_workflow_hierarchy, evolve_step,
/// deprecate_workflow.
async fn every_tool(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    name: &str,
    tag: &str,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Vec<(&'static str, Option<String>)> {
    let (step, lineage) = step_of(pool, name).await;
    let wf = head(pool, name).await;
    let refused = |r: Result<rmcp::model::CallToolResult, rmcp::ErrorData>| match r {
        Ok(out) if out.is_error == Some(true) => Some(format!("{out:?}")),
        Ok(_) => None,
        Err(e) => Some(e.message.to_string()),
    };
    vec![
        // First, while the plan is as ingested; clearing needs no plan digest,
        // so the outcome is the authority rule's alone.
        (
            "set_workflow_portability",
            refused(
                tools::workflow_hierarchical::set_workflow_portability(
                    server,
                    viewer,
                    SetWorkflowPortabilityParams {
                        workflow_id: wf.to_string(),
                        portability: None,
                    },
                    auth,
                )
                .await,
            ),
        ),
        (
            "add_step",
            refused(
                tools::step_ops::add_step(server, viewer, add(name, &format!("{tag} add")), auth)
                    .await,
            ),
        ),
        (
            "delete_step",
            refused(
                tools::step_ops::delete_step(
                    server,
                    viewer,
                    DeleteStepParams {
                        canonical_name: name.to_string(),
                        step_lineage_id: lineage.to_string(),
                    },
                    auth,
                )
                .await,
            ),
        ),
        (
            "improve_workflow_hierarchy",
            refused(
                tools::workflow_ingest::improve_workflow_hierarchy(
                    server,
                    viewer,
                    improve(name, &format!("{tag} improved step")),
                    auth,
                )
                .await,
            ),
        ),
        (
            "evolve_step",
            refused(
                tools::evolve_step::evolve_step(
                    server,
                    viewer,
                    evolve(step, &format!("{tag} evolved")),
                    auth,
                )
                .await,
            ),
        ),
        (
            "deprecate_workflow",
            refused(
                tools::workflows::deprecate_workflow(server, viewer, deprecate(wf), auth).await,
            ),
        ),
    ]
}

/// The F0 shape: a GROUP-PRIVATE lineage the stdio outsider cannot read.
/// Every stdio mutation tool is refused with nothing written, and no refusal
/// names the hidden workflow's id. CALIBRATION: the member (the lineage's
/// submitter, a writer of the group) runs the same tools over stdio and is
/// admitted, so each refusal is the authority check and not a broken fixture.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_outsider_cannot_mutate_a_group_private_lineage(pool: PgPool) {
    let member_server = app_role_server(&pool, MEMBER_SEED).await;
    let outsider_server = app_role_server(&pool, OUTSIDER_SEED).await;
    let (member_viewer, member) = stdio(&pool, &member_server, MEMBER_SEED).await;
    let (outsider_viewer, outsider) = stdio(&pool, &outsider_server, OUTSIDER_SEED).await;
    assert_ne!(member, outsider);
    // A public ingest provisions the system agent before the group is made.
    ingest(&member_server, &member_viewer, "stdio-auth-warmup", None).await;
    let g = team_group(&pool, member).await;
    let member_viewer = tools::viewer::request_viewer(&member_server, None)
        .await
        .expect("the member's viewer, now in the group");
    let name = "stdio-auth-private";
    ingest(&member_server, &member_viewer, name, Some(g)).await;
    let wf = head(&pool, name).await;
    let row: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("the row");
    assert_eq!(
        row,
        ("group".to_string(), g),
        "the fixture's lineage is private"
    );

    let before = snapshot(&pool, name).await;
    let outcomes = every_tool(
        &pool,
        &outsider_server,
        &outsider_viewer,
        name,
        "outsider",
        None,
    )
    .await;
    let admitted: Vec<&str> = outcomes
        .iter()
        .filter(|(_, o)| o.is_none())
        .map(|(t, _)| *t)
        .collect();
    assert!(
        admitted.is_empty(),
        "every stdio tool must refuse a non-member of the lineage's group; admitted: \
         {admitted:?}; all outcomes: {outcomes:?}"
    );
    for (tool, outcome) in &outcomes {
        let Some(message) = outcome else {
            unreachable!()
        };
        // `deprecate_workflow` and `set_workflow_portability` take the id as
        // their parameter and echo it (the unknown-id answer, word for word).
        assert!(
            matches!(*tool, "deprecate_workflow" | "set_workflow_portability")
                || !message.contains(&wf.to_string()),
            "{tool}: the refusal must not name the hidden workflow: {message}"
        );
    }
    assert_eq!(
        snapshot(&pool, name).await,
        before,
        "the refused stdio calls wrote nothing"
    );

    // The HTTP twin (the same tools over the authenticated transport): a
    // non-member token is refused by every tool as well, nothing written.
    let (_http, http_token, http_viewer) = common::seed_caller(&pool, &["claims:write"]).await;
    let outcomes = every_tool(
        &pool,
        &outsider_server,
        &http_viewer,
        name,
        "http outsider",
        Some(&http_token),
    )
    .await;
    assert!(
        outcomes.iter().all(|(_, o)| o.is_some()),
        "every HTTP tool refuses a non-member too: {outcomes:?}"
    );
    assert_eq!(
        snapshot(&pool, name).await,
        before,
        "nothing written over HTTP"
    );

    // A WRITER of the group is refused the two retirements (ownership P1:
    // delete_step and deprecate_workflow need an owner-group ADMIN), nothing
    // written.
    let outcomes = every_tool(&pool, &member_server, &member_viewer, name, "writer", None).await;
    for (tool, outcome) in &outcomes {
        if matches!(*tool, "delete_step" | "deprecate_workflow") {
            let message = outcome
                .as_deref()
                .unwrap_or_else(|| panic!("stdio {tool} admitted a plain writer"));
            assert!(
                message.contains("a live admin of the workflow's owner group"),
                "stdio {tool}: refused by the admin gate: {message}"
            );
        }
    }
    // security_events is append-only: the calibration below reads only the
    // rows written after this point.
    let earlier: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM security_events WHERE event_type = 'workflows.caller_write'",
    )
    .fetch_all(&pool)
    .await
    .expect("the writer's caller writes");

    // CALIBRATION: as an ADMIN of the group the member is admitted by every
    // tool (deprecate runs last, after the others), and each admitted write is
    // recorded.
    let n = sqlx::query(
        "UPDATE group_memberships SET role = 'admin' \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(g)
    .bind(member)
    .execute(&pool)
    .await
    .expect("promote the member")
    .rows_affected();
    assert_eq!(n, 1, "CALIBRATION: one live membership promoted");
    let member_viewer = tools::viewer::request_viewer(&member_server, None)
        .await
        .expect("the admin's viewer");
    // A fresh lineage in the same group: the writer's run above already
    // revised the first one's step.
    let fresh = "stdio-auth-private-admin";
    ingest(&member_server, &member_viewer, fresh, Some(g)).await;
    let outcomes = every_tool(&pool, &member_server, &member_viewer, fresh, "member", None).await;
    for (tool, outcome) in &outcomes {
        assert_eq!(
            outcome, &None,
            "stdio {tool} by the member, an admin of the group"
        );
    }
    let rows: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'workflows.caller_write' \
            AND NOT (id = ANY($1)) ORDER BY created_at, id",
    )
    .bind(&earlier)
    .fetch_all(&pool)
    .await
    .expect("caller writes");
    let actions: Vec<&str> = rows.iter().filter_map(|d| d["action"].as_str()).collect();
    for tool in [
        "set_workflow_portability",
        "add_step",
        "delete_step",
        "evolve_step",
        "deprecate_workflow",
    ] {
        assert!(actions.contains(&tool), "{tool} recorded: {actions:?}");
    }
    assert!(
        actions.contains(&"workflow_ingest"),
        "the new generation is recorded against its lineage head: {actions:?}"
    );
    for d in &rows {
        assert_eq!(d["acting_agent"], member.to_string(), "{d}");
        assert_eq!(d["transport"], "stdio", "{d}");
        assert_eq!(d["arm"], "owner_group_writer", "{d}");
        assert_eq!(d["control"], "admin", "{d}");
        assert!(d["client_id"].is_null() && d["token_jti"].is_null(), "{d}");
    }
}

/// A PUBLIC lineage submitted by another stdio agent: the outsider reads it,
/// but is no member of its owner group, so every stdio mutation tool refuses
/// it, as the REST twins do.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_non_submitter_cannot_mutate_a_public_lineage(pool: PgPool) {
    let member_server = app_role_server(&pool, MEMBER_SEED).await;
    let outsider_server = app_role_server(&pool, OUTSIDER_SEED).await;
    let (member_viewer, member) = stdio(&pool, &member_server, MEMBER_SEED).await;
    let (outsider_viewer, _outsider) = stdio(&pool, &outsider_server, OUTSIDER_SEED).await;
    let name = "stdio-auth-public";
    ingest_public(&pool, &member_server, &member_viewer, name).await;
    let submitter: Option<String> = sqlx::query_scalar(
        "SELECT metadata->>'epigraph_submitted_by' FROM workflows WHERE canonical_name = $1",
    )
    .bind(name)
    .fetch_one(&pool)
    .await
    .expect("submitter");
    assert_eq!(
        submitter,
        Some(member.to_string()),
        "a stdio ingest records its agent"
    );

    let before = snapshot(&pool, name).await;
    let outcomes = every_tool(
        &pool,
        &outsider_server,
        &outsider_viewer,
        name,
        "outsider",
        None,
    )
    .await;
    let admitted: Vec<&str> = outcomes
        .iter()
        .filter(|(_, o)| o.is_none())
        .map(|(t, _)| *t)
        .collect();
    assert!(
        admitted.is_empty(),
        "every stdio tool must refuse a non-submitter; admitted: {admitted:?}; all \
         outcomes: {outcomes:?}"
    );
    for (tool, outcome) in &outcomes {
        let Some(message) = outcome else {
            unreachable!()
        };
        assert!(
            message.contains("of the workflow's owner group"),
            "{tool}: refused by the owner-group rule, not for another reason: {message}"
        );
    }
    assert_eq!(snapshot(&pool, name).await, before, "nothing written");
}

/// The lineage's `name` ingested by the member into a fresh team group `g`,
/// as in the first test; returns `(g, member's agent id)`.
async fn private_lineage(
    pool: &PgPool,
    member_server: &EpiGraphMcpFull,
    name: &str,
) -> (Uuid, Uuid) {
    let (member_viewer, member) = stdio(pool, member_server, MEMBER_SEED).await;
    ingest(
        member_server,
        &member_viewer,
        &format!("{name}-warmup"),
        None,
    )
    .await;
    let g = team_group(pool, member).await;
    let member_viewer = tools::viewer::request_viewer(member_server, None)
        .await
        .expect("the member's viewer, now in the group");
    ingest(member_server, &member_viewer, name, Some(g)).await;
    let row: (String, Uuid) = sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM workflows WHERE canonical_name = $1",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("the row");
    assert_eq!(row, ("group".to_string(), g), "CALIBRATION: private");
    (g, member)
}

/// Every refusal of `outcomes`, insisting that none was admitted.
fn all_refused(outcomes: &[(&'static str, Option<String>)]) -> Vec<(&'static str, String)> {
    outcomes
        .iter()
        .map(|(tool, outcome)| match outcome {
            Some(message) => (*tool, message.clone()),
            None => panic!("{tool} was admitted; all outcomes: {outcomes:?}"),
        })
        .collect()
}

/// The group-write half of the stdio arm. The lineage's own SUBMITTER, a
/// writer of its group when it ingested, is demoted to READER: it still
/// reads the row, so only the "writes the owner group" check stands between
/// it and a write that lands in the group on the system agent's stamp. Every
/// tool refuses with that check's text. Then its membership is REVOKED: it no
/// longer reads the row, and every tool refuses without naming it. Nothing is
/// written either time. CALIBRATION: as a writer again it is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_submitter_who_no_longer_writes_the_group_is_refused(pool: PgPool) {
    let member_server = app_role_server(&pool, MEMBER_SEED).await;
    let name = "stdio-auth-demoted";
    let (g, member) = private_lineage(&pool, &member_server, name).await;
    let wf = head(&pool, name).await;
    let before = snapshot(&pool, name).await;

    let n = sqlx::query(
        "UPDATE group_memberships SET role = 'reader' \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(g)
    .bind(member)
    .execute(&pool)
    .await
    .expect("demote")
    .rows_affected();
    assert_eq!(n, 1, "CALIBRATION: one live membership demoted");
    let viewer = tools::viewer::request_viewer(&member_server, None)
        .await
        .expect("the reader's viewer");
    let outcomes = every_tool(&pool, &member_server, &viewer, name, "reader", None).await;
    for (tool, message) in all_refused(&outcomes) {
        assert!(
            message.contains("of the workflow's owner group")
                && message.contains(&g.to_string())
                && message.contains(&member.to_string()),
            "{tool}: refused by the group-write check: {message}"
        );
    }
    assert_eq!(
        snapshot(&pool, name).await,
        before,
        "the reader wrote nothing"
    );

    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(g)
    .bind(member)
    .execute(&pool)
    .await
    .expect("revoke");
    let viewer = tools::viewer::request_viewer(&member_server, None)
        .await
        .expect("the revoked agent's viewer");
    let outcomes = every_tool(&pool, &member_server, &viewer, name, "revoked", None).await;
    for (tool, message) in all_refused(&outcomes) {
        assert!(
            matches!(tool, "deprecate_workflow" | "set_workflow_portability")
                || !message.contains(&wf.to_string()),
            "{tool}: the refusal must not name the now-hidden workflow: {message}"
        );
        let expected = match tool {
            // Workflow writes run on the CALLER's own stamp, so the hidden
            // row reads as absent before the gate is reached: the executor's
            // unknown-name answer (the bare name, as for any unknown name),
            // and the generation lookup's.
            "add_step" | "delete_step" => name,
            "improve_workflow_hierarchy" => "no workflow with canonical_name",
            // Resolves its target on the caller's view first, and the hidden
            // step reads as absent.
            "evolve_step" => "not found",
            // Reads the row on the caller's stamp before the gate: the
            // unknown-id answer.
            "set_workflow_portability" => "no hierarchical workflow with id",
            _ => "can read",
        };
        assert!(
            message.contains(expected),
            "{tool}: refused as a row the caller cannot read ({expected:?}): {message}"
        );
    }
    assert_eq!(
        snapshot(&pool, name).await,
        before,
        "the revoked agent wrote nothing"
    );

    // CALIBRATION: a writer again, the same agent is admitted (add_step).
    let n = sqlx::query(
        "UPDATE group_memberships SET revoked_at = NULL, role = 'writer' \
          WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(g)
    .bind(member)
    .execute(&pool)
    .await
    .expect("re-admit as a writer")
    .rows_affected();
    assert_eq!(n, 1, "CALIBRATION: the one membership row");
    let viewer = tools::viewer::request_viewer(&member_server, None)
        .await
        .expect("the writer's viewer");
    tools::step_ops::add_step(&member_server, &viewer, add(name, "writer again add"), None)
        .await
        .unwrap_or_else(|e| panic!("CALIBRATION: the writer adds: {}", e.message));
}

/// The refusal every tool must give a server with no declared signer.
const NEEDS_DECLARED_SIGNER: &str = "over stdio needs a declared signer identity (--agent-key)";

/// Every tool refused `server`'s stdio agent on lineage `name`, and nothing
/// of `name` (nor any claim or provenance row) changed. With `readable`, the
/// agent reads the row, so each refusal must be the declared-signer rule's;
/// a row it cannot read may be answered by a tool's own not-found first.
async fn refused_for_no_declared_signer(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    name: &str,
    tag: &str,
    readable: bool,
) {
    let before = snapshot(pool, name).await;
    let outcomes = every_tool(pool, server, viewer, name, tag, None).await;
    for (tool, message) in all_refused(&outcomes) {
        if !readable {
            continue;
        }
        assert!(
            message.contains(NEEDS_DECLARED_SIGNER),
            "{tool} on {name}: the refusal must be the declared-signer rule's: {message}"
        );
        assert!(message.contains("Nothing was written"), "{tool}: {message}");
    }
    assert_eq!(
        snapshot(pool, name).await,
        before,
        "{name}: nothing written"
    );
}

/// Backlog a37edb42 (operator ruling): a stdio server with NO declared signer
/// identity (no `--agent-key`, so its agent is generated per process) is
/// refused EVERY mutation of an existing workflow, with nothing written
/// (row counts, step truths, claims and `workflows.caller_write` rows
/// unchanged):
///
/// * a group-private lineage it cannot read;
/// * a PUBLIC lineage another agent submitted. FAILS before the fix: that
///   server was admitted there with a WARN and the write recorded as
///   `arm = undeclared_signer`;
/// * a lineage its OWN agent submitted. FAILS before the fix: admitted
///   through the submitter arm;
/// * a new generation of that lineage (`ingest_workflow`) and a
///   `link_hierarchical` between two existing workflows, which take the same
///   check. FAILS before the fix: the new generation was admitted.
///
/// CALIBRATION: the declared member server then mutates the same public
/// lineage, so each refusal is the rule and not a broken fixture.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_server_without_a_declared_signer_cannot_mutate_any_workflow(pool: PgPool) {
    let member_server = app_role_server(&pool, MEMBER_SEED).await;
    let outsider_server = app_role_server(&pool, OUTSIDER_SEED)
        .await
        .with_generated_signer_identity();
    let (outsider_viewer, outsider) = stdio(&pool, &outsider_server, OUTSIDER_SEED).await;
    let name = "stdio-auth-undeclared";
    let (_g, member) = private_lineage(&pool, &member_server, name).await;
    assert_ne!(member, outsider);
    refused_for_no_declared_signer(
        &pool,
        &outsider_server,
        &outsider_viewer,
        name,
        "private",
        false,
    )
    .await;

    // A PUBLIC lineage the member submitted.
    let (member_viewer, _) = stdio(&pool, &member_server, MEMBER_SEED).await;
    let public = "stdio-auth-undeclared-public";
    ingest_public(&pool, &member_server, &member_viewer, public).await;
    refused_for_no_declared_signer(
        &pool,
        &outsider_server,
        &outsider_viewer,
        public,
        "public",
        true,
    )
    .await;

    // A lineage the undeclared server's own agent submitted: creating a NEW
    // workflow is not a mutation of an existing one and stays open.
    let own = "stdio-auth-undeclared-own";
    ingest_public(&pool, &outsider_server, &outsider_viewer, own).await;
    let submitter: Option<String> = sqlx::query_scalar(
        "SELECT metadata->>'epigraph_submitted_by' FROM workflows WHERE canonical_name = $1",
    )
    .bind(own)
    .fetch_one(&pool)
    .await
    .expect("the own lineage");
    assert_eq!(
        submitter,
        Some(outsider.to_string()),
        "CALIBRATION: the undeclared server's agent is the submitter"
    );
    refused_for_no_declared_signer(&pool, &outsider_server, &outsider_viewer, own, "own", true)
        .await;

    // The other writes that take the same authority check: a NEW GENERATION
    // of its own lineage (`ingest_workflow` with a lineage head), and a
    // `link_hierarchical` between two existing workflows. FAILS before the
    // fix: the submitter arm admitted the new generation.
    let before = (snapshot(&pool, own).await, snapshot(&pool, public).await);
    let owner_group = common::default_owner_group(&pool, outsider).await;
    let next: IngestWorkflowParams = serde_json::from_value(json!({
        "extraction": {
            "source": {"canonical_name": own, "goal": format!("workflow-plan goal for {own}"),
                       "generation": 1, "metadata": {}},
            "thesis_derivation": "TopDown",
            "phases": [{"title": "Body", "summary": format!("{own} next phase"),
                        "steps": [{"compound": format!("{own} next step"), "rationale": "r",
                                   "operations": [], "generality": [], "confidence": 0.8}]}],
            "relationships": []
        },
        "tenancy": {"visibility": "public", "owner_group_id": owner_group},
    }))
    .expect("next-generation params");
    let generation =
        tools::workflow_ingest::ingest_workflow(&outsider_server, &outsider_viewer, next, None)
            .await;
    let (own_head, public_head) = (head(&pool, own).await, head(&pool, public).await);
    let linked = tools::link_hierarchical::do_link_hierarchical(
        &outsider_server,
        &outsider_viewer,
        LinkHierarchicalParams {
            source_claim_id: own_head.to_string(),
            target_claim_id: public_head.to_string(),
            relationship: "depends_on".to_string(),
            source_type: Some("workflow".to_string()),
            target_type: Some("workflow".to_string()),
            ..Default::default()
        },
        None,
    )
    .await;
    for (tool, outcome) in [
        ("ingest_workflow (generation 1)", generation),
        ("link_hierarchical", linked),
    ] {
        let message = match outcome {
            Ok(out) if out.is_error == Some(true) => format!("{out:?}"),
            Ok(out) => panic!("{tool}: admitted a server with no declared signer: {out:?}"),
            Err(e) => e.message.to_string(),
        };
        assert!(
            message.contains(NEEDS_DECLARED_SIGNER),
            "{tool}: the refusal must be the declared-signer rule's: {message}"
        );
    }
    assert_eq!(
        (snapshot(&pool, own).await, snapshot(&pool, public).await),
        before,
        "no generation and no link written"
    );
    let links: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'depends_on'",
    )
    .bind(own_head)
    .bind(public_head)
    .fetch_one(&pool)
    .await
    .expect("the depends_on edge");
    assert_eq!(links, 0, "link_hierarchical wrote no edge");

    let acted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'workflows.caller_write' \
          AND details->>'acting_agent' = $1",
    )
    .bind(outsider.to_string())
    .fetch_one(&pool)
    .await
    .expect("caller writes");
    assert_eq!(acted, 0, "no write by the undeclared server was recorded");

    tools::step_ops::add_step(
        &member_server,
        &member_viewer,
        add(public, "declared member add"),
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("CALIBRATION: the declared submitter adds: {}", e.message));
}

/// The host-keyed (separate-signing-key, "rung 0") identity: the agent's
/// IDENTITY public key, and the random SIGNING key registered for it.
const RUNG0_IDENTITY_SEED: u8 = 0x5C;
const RUNG0_SIGNING_SEED: u8 = 0x5D;
/// A server with neither a rung-0 pair nor `--agent-key`.
const NEITHER_SEED: u8 = 0x5E;

/// A stdio server in the separate-signing-key mode (`main::select_signer`
/// rung 0), built as `main`'s stdio path builds it: the identity is
/// registered for the signing key the way a keyed host registers it (migration
/// 161's `epigraph_register_agent_identity`, on the attestor role), the boot
/// check (`signing_identity::check_signing_key`) admits the pair, and the
/// server signs with the signing key and is named by the identity key. Rung 0
/// selects `identity_declared = true` (bin unit test
/// `separate_keys_sign_with_the_signing_key_and_name_the_identity`), so
/// `main` does NOT mark it generated; this fixture repeats that composition
/// (it cannot run `main`).
/// No `--agent-key`: `select_signer` refuses one beside the pair. Returns the
/// server and the agent registered under the identity key.
async fn rung0_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    use epigraph_db::{AgentIdentityRepository, IdentityRegistration, PromptFile};
    let identity = epigraph_crypto::AgentSigner::from_bytes(&[RUNG0_IDENTITY_SEED; 32])
        .expect("identity key")
        .public_key();
    let signing =
        epigraph_crypto::AgentSigner::from_bytes(&[RUNG0_SIGNING_SEED; 32]).expect("signing key");
    let reg = IdentityRegistration {
        identity_pubkey: identity,
        parent_agent_id: None,
        model: "test-model-rung0".to_string(),
        prompt_hash: blake3::hash(&identity).to_hex().to_string(),
        group_folder: "g-stdio-auth-rung0".to_string(),
        group_id: None,
        signing_pubkey: Some(signing.public_key()),
        identity_md: PromptFile::Absent,
        global_claude_md: PromptFile::Absent,
        group_claude_md: PromptFile::Absent,
        learned_md: PromptFile::Absent,
        in_prompt: json!({}),
        runner_version: Some("runner-test".to_string()),
        host_sha: None,
    };
    let registered = fixture::as_role(pool, "epigraph_identity_attestor", |mut conn| async move {
        let r = AgentIdentityRepository::register(&mut conn, &reg).await;
        (conn, r)
    })
    .await
    .expect("the attestor registers the identity")
    .agent_id;
    let booted =
        epigraph_mcp::signing_identity::check_signing_key(pool, &identity, &signing.public_key())
            .await
            .expect("CALIBRATION: the boot check admits the registered pair");
    assert_eq!(booted, registered);

    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(plain, signing, embedder, false)
        .with_scoped_pool(scoped)
        .with_identity_public_key(identity);
    (server, registered)
}

/// The declared-signer gate (backlog a37edb42) on a keyed host's container
/// server: a stdio `epigraph-mcp` in the separate-signing-key mode (its
/// host-computed identity key plus its own registered signing key, no
/// `--agent-key`) IS a declared signer, so it writes workflows on stdio:
///
/// * its agent is the one registered under the identity key (no agent is
///   keyed by the signing key), and its stdio ingest records that agent as
///   the lineage's submitter;
/// * every stdio mutation tool (`add_step`, `delete_step`,
///   `improve_workflow_hierarchy`, `evolve_step`, `deprecate_workflow`) is
///   admitted on that lineage, each recorded as one `workflows.caller_write`
///   row with `arm = "owner_group_writer"`, `transport = "stdio"` and the identity
///   agent as `acting_agent`. FAILS if the gate refuses this server: every
///   tool answers with the declared-signer refusal.
///
/// And a server with NEITHER (no rung-0 pair and no `--agent-key`, so `main`
/// marks its per-process agent generated) is still refused every mutation of
/// its own lineage, with the declared-signer rule's text and nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_server_with_a_host_keyed_identity_passes_the_declared_signer_gate(pool: PgPool) {
    let (server, agent) = rung0_server(&pool).await;
    let viewer = tools::viewer::request_viewer(&server, None)
        .await
        .expect("the rung-0 stdio viewer");
    assert_eq!(
        common::stdio_agent(&server).await,
        agent,
        "the stdio agent is the identity's"
    );
    let signing_key = epigraph_crypto::AgentSigner::from_bytes(&[RUNG0_SIGNING_SEED; 32])
        .expect("signing key")
        .public_key();
    let keyed_by_signing: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agents WHERE public_key = $1")
            .bind(signing_key.as_slice())
            .fetch_one(&pool)
            .await
            .expect("agents keyed by the signing key");
    assert_eq!(keyed_by_signing, 0, "no agent is keyed by the signing key");

    let name = "stdio-auth-rung0";
    ingest_public(&pool, &server, &viewer, name).await;
    let submitter: Option<String> = sqlx::query_scalar(
        "SELECT metadata->>'epigraph_submitted_by' FROM workflows WHERE canonical_name = $1",
    )
    .bind(name)
    .fetch_one(&pool)
    .await
    .expect("the submitter");
    assert_eq!(
        submitter,
        Some(agent.to_string()),
        "the rung-0 ingest records the identity agent"
    );

    let outcomes = every_tool(&pool, &server, &viewer, name, "rung0", None).await;
    let refused: Vec<(&str, &String)> = outcomes
        .iter()
        .filter_map(|(tool, outcome)| outcome.as_ref().map(|m| (*tool, m)))
        .collect();
    assert!(
        refused.is_empty(),
        "a host-keyed stdio server must pass the declared-signer gate; refused: {refused:?}"
    );
    let records: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'workflows.caller_write' \
          AND details->>'acting_agent' = $1 ORDER BY created_at",
    )
    .bind(agent.to_string())
    .fetch_all(&pool)
    .await
    .expect("caller writes");
    let actions: Vec<&str> = records
        .iter()
        .map(|r| r["action"].as_str().expect("action"))
        .collect();
    // `improve_workflow_hierarchy` mints the next generation, recorded
    // against its lineage head as `workflow_ingest`.
    for action in [
        "add_step",
        "delete_step",
        "workflow_ingest",
        "evolve_step",
        "deprecate_workflow",
    ] {
        assert!(
            actions.contains(&action),
            "{action}: its write is recorded; recorded actions: {actions:?}"
        );
    }
    for record in &records {
        assert_eq!(record["arm"], "owner_group_writer", "{record}");
        assert_eq!(record["transport"], "stdio", "{record}");
        assert!(
            record["client_id"].is_null() && record["token_jti"].is_null(),
            "{record}"
        );
    }

    // NEITHER: the per-process agent `main` builds without a rung-0 pair or
    // `--agent-key`. Creating its own lineage stays open; mutating it is not.
    let neither = app_role_server(&pool, NEITHER_SEED)
        .await
        .with_generated_signer_identity();
    let (neither_viewer, neither_agent) = stdio(&pool, &neither, NEITHER_SEED).await;
    assert_ne!(neither_agent, agent);
    let own = "stdio-auth-neither-own";
    ingest_public(&pool, &neither, &neither_viewer, own).await;
    refused_for_no_declared_signer(&pool, &neither, &neither_viewer, own, "neither", true).await;
}

/// A stdio server whose ONE pool holds a single connection: its plain pool
/// is the scoped pool's own, as `main.rs` builds it (`server.pool` is
/// `scoped.inner()`), on the application role.
async fn one_connection_server(pool: &PgPool, seed: u8) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped = ScopedPool::connect_with_access_recorder_for_tests(
        &url,
        SessionGucMode::Session,
        epigraph_db::ScopedPoolOptions {
            max_connections: 1,
            acquire_timeout: std::time::Duration::from_secs(3),
            statement_timeout: None,
        },
        Some("epigraph_app"),
    )
    .await
    .expect("a one-connection app-role ScopedPool");
    let plain = scoped.inner().clone();
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
}

/// Backlog 26a436c6: the stdio authority check makes every read on the
/// write's own connection. On a server whose pool holds ONE connection
/// (shared by its scoped and plain pools, as in production) the lineage's
/// submitter runs every stdio mutation tool to completion. The check used to
/// check out further connections from that pool (a separately stamped read of
/// the row, the caller's viewer, the submitter's operator) while the write's
/// transaction held the only one, so each tool waited out the acquire timeout
/// and failed; with N concurrent stdio writes on an N-connection pool every
/// one of them waited the same way. `link_hierarchical` from a workflow
/// source takes the same check inside its own write transaction, so it is
/// driven here too (a `depends_on` between two PUBLIC lineages of the member).
#[sqlx::test(migrations = "../../migrations")]
async fn every_stdio_mutation_tool_completes_on_a_one_connection_pool(pool: PgPool) {
    let seeding = app_role_server(&pool, MEMBER_SEED).await;
    let (seeding_viewer, member) = stdio(&pool, &seeding, MEMBER_SEED).await;
    let name = "stdio-auth-one-connection";
    ingest(&seeding, &seeding_viewer, name, None).await;
    let (dependent, prerequisite) = (
        "stdio-auth-one-connection-dependent",
        "stdio-auth-one-connection-prerequisite",
    );
    ingest_public(&pool, &seeding, &seeding_viewer, dependent).await;
    ingest_public(&pool, &seeding, &seeding_viewer, prerequisite).await;
    let submitter: Option<String> = sqlx::query_scalar(
        "SELECT metadata->>'epigraph_submitted_by' FROM workflows WHERE canonical_name = $1",
    )
    .bind(name)
    .fetch_one(&pool)
    .await
    .expect("submitter");
    assert_eq!(
        submitter,
        Some(member.to_string()),
        "PREMISE: the member's lineage"
    );

    let server = one_connection_server(&pool, MEMBER_SEED).await;
    let viewer = tools::viewer::request_viewer(&server, None)
        .await
        .expect("the stdio viewer");
    assert_eq!(
        viewer.principal(),
        Some(member),
        "PREMISE: the same stdio agent"
    );
    let (source, target) = (
        head(&pool, dependent).await,
        head(&pool, prerequisite).await,
    );
    let linked = tools::link_hierarchical::do_link_hierarchical(
        &server,
        &viewer,
        LinkHierarchicalParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "depends_on".to_string(),
            source_type: Some("workflow".to_string()),
            target_type: Some("workflow".to_string()),
            ..Default::default()
        },
        None,
    )
    .await;
    let mut outcomes = vec![(
        "link_hierarchical",
        match linked {
            Ok(out) if out.is_error == Some(true) => Some(format!("{out:?}")),
            Ok(_) => None,
            Err(e) => Some(e.message.to_string()),
        },
    )];
    outcomes.extend(every_tool(&pool, &server, &viewer, name, "one-connection", None).await);
    let refused: Vec<&(&str, Option<String>)> =
        outcomes.iter().filter(|(_, o)| o.is_some()).collect();
    assert!(
        refused.is_empty(),
        "every stdio tool completes on one connection: {outcomes:?}"
    );
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'workflows.caller_write' AND details->>'transport' = 'stdio' \
            AND details->>'acting_agent' = $1::text",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("stdio provenance rows");
    assert!(rows >= 6, "each admitted stdio write is recorded: {rows}");
    let linked_edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'depends_on' AND valid_to IS NULL",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("the depends_on edge");
    assert_eq!(linked_edges, 1, "link_hierarchical wrote its edge");
}

/// An authenticated MCP context for `agent` (undelegated, write scopes).
fn http_auth(agent: Uuid) -> epigraph_auth::AuthContext {
    epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: epigraph_auth::ClientType::Agent,
        scopes: ["claims:read", "claims:write", "edges:write"]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// Backlog bdc96181: the authenticated (HTTP) twin of
/// [`every_stdio_mutation_tool_completes_on_a_one_connection_pool`]. On a
/// server whose pool holds ONE connection, the lineage's submitter, calling
/// with a token, runs every workflow mutation tool to completion. The HTTP
/// arm of the authority check used to resolve the caller's viewer again on
/// `server.pool` (`workflow_authority::caller_view_of`) while the write's
/// transaction held the only connection, so every tool waited out the acquire
/// timeout and failed; with N concurrent HTTP workflow writes on an
/// N-connection pool every one of them waited the same way.
#[sqlx::test(migrations = "../../migrations")]
async fn every_http_mutation_tool_completes_on_a_one_connection_pool(pool: PgPool) {
    let seeding = app_role_server(&pool, MEMBER_SEED).await;
    let (seeding_viewer, member) = stdio(&pool, &seeding, MEMBER_SEED).await;
    let name = "http-auth-one-connection";
    ingest(&seeding, &seeding_viewer, name, None).await;
    let (dependent, prerequisite) = (
        "http-auth-one-connection-dependent",
        "http-auth-one-connection-prerequisite",
    );
    ingest_public(&pool, &seeding, &seeding_viewer, dependent).await;
    ingest_public(&pool, &seeding, &seeding_viewer, prerequisite).await;

    let server = one_connection_server(&pool, MEMBER_SEED).await;
    let auth = http_auth(member);
    let viewer = tools::viewer::request_viewer(&server, Some(&auth))
        .await
        .expect("the HTTP viewer");
    assert_eq!(
        viewer.principal(),
        Some(member),
        "PREMISE: the token's agent"
    );
    let (source, target) = (
        head(&pool, dependent).await,
        head(&pool, prerequisite).await,
    );
    let linked = tools::link_hierarchical::do_link_hierarchical(
        &server,
        &viewer,
        LinkHierarchicalParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "depends_on".to_string(),
            source_type: Some("workflow".to_string()),
            target_type: Some("workflow".to_string()),
            ..Default::default()
        },
        Some(&auth),
    )
    .await;
    let mut outcomes = vec![(
        "link_hierarchical",
        match linked {
            Ok(out) if out.is_error == Some(true) => Some(format!("{out:?}")),
            Ok(_) => None,
            Err(e) => Some(e.message.to_string()),
        },
    )];
    outcomes.extend(
        every_tool(
            &pool,
            &server,
            &viewer,
            name,
            "http-one-connection",
            Some(&auth),
        )
        .await,
    );
    let refused: Vec<&(&str, Option<String>)> =
        outcomes.iter().filter(|(_, o)| o.is_some()).collect();
    assert!(
        refused.is_empty(),
        "every HTTP workflow tool completes on one connection: {outcomes:?}"
    );
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'workflows.caller_write' AND details->>'transport' = 'http' \
            AND details->>'acting_agent' = $1::text",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("HTTP provenance rows");
    assert!(rows >= 6, "each admitted HTTP write is recorded: {rows}");
    let linked_edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'depends_on' AND valid_to IS NULL",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("the depends_on edge");
    assert_eq!(linked_edges, 1, "link_hierarchical wrote its edge");
}
