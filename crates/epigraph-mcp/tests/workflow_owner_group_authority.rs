//! Ownership P1 for WORKFLOWS (backlog 2e2c3ec3, "teams own, writers get
//! credit"; closes ee290133): control of a workflow is its OWNER GROUP. An
//! edit (`add_step`, `evolve_step`, `improve_workflow_hierarchy`, a new
//! generation, a rival `link_alternative`, an `executes` adoption) needs a
//! live WRITER of that group; a retirement (`deprecate_workflow`,
//! `delete_step`) needs a live ADMIN of it. The recorded submitter, its
//! operator and its delegate admit nothing of their own; the audited
//! `claims:admin` arm stays for edits (HTTP only; not of a plan whose claims
//! another team owns, migration 482) and is no arm of a retirement (ruling
//! 99bf36ee).
//!
//! Each case runs on the APPLICATION ROLE (`epigraph_app`, no BYPASSRLS) and
//! on the SUPERUSER harness, so a refusal is the gate's and never row
//! security's:
//!
//! * (a) a recorded submitter that no longer writes a PUBLIC workflow's owner
//!   group is refused every edit, with the gate's text and nothing written;
//! * (b) a NEW agent that writes the head's owner group (never the submitter)
//!   publishes generation N+1 and evolves its step (ee290133);
//! * (c) hierarchical `deprecate_workflow` and `delete_step` refuse a plain
//!   writer of the owner group, and a `claims:admin` token that administers
//!   no owner group, and admit its admin;
//! * (d) flat `deprecate_workflow` refuses a claim with no `workflow` label,
//!   and refuses a writer (not admin) of a flat workflow claim's owner group;
//!   its cascade is all-or-nothing;
//! * (e) `link_hierarchical`'s `executes` adoption takes a teammate's step in
//!   the plan's owner group, and refuses a step the caller WROTE in a group it
//!   does not write;
//! * (f) an owner-group writer's hierarchical report counts toward promotion;
//!   a recorded submitter that writes no owner group is an outsider whose
//!   report does not.
//!
//! # Verified to fail
//!
//! Run against the tree with only the gate sources reverted (this file and
//! the migrations unchanged), (a) was admitted by the submitter arm on the
//! superuser harness and refused by row security, not the gate, on the app
//! role; (c) and (d) admitted the plain writer and deprecated the unlabelled
//! claim; (e) refused the teammate's step ("neither the caller nor the
//! workflow's submitter wrote it") and adopted the caller's own claim of a
//! foreign group; (f) counted the submitter's report and not the writer's.
//! (b) is a pin: an owner-group writer arm already admitted it.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::evolve_step::EvolveStepParams;
use epigraph_mcp::tools::step_ops::{AddStepParams, DeleteStepParams};
use epigraph_mcp::types::{
    DeprecateWorkflowParams, HierarchicalStepExecution, ImproveWorkflowHierarchyParams,
    IngestWorkflowParams, LinkAlternativeParams, LinkHierarchicalParams,
    ReportHierarchicalOutcomeParams,
};
use rmcp::model::CallToolResult;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
// Harness
// ─────────────────────────────────────────────────────────────────────────────

/// The two harnesses every case runs on.
#[derive(Clone, Copy, Debug)]
enum Harness {
    AppRole,
    Superuser,
}

async fn server_on(pool: &PgPool, harness: Harness) -> EpiGraphMcpFull {
    match harness {
        Harness::Superuser => {
            common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await)
        }
        Harness::AppRole => {
            let bypassrls: bool = sqlx::query_scalar(
                "SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'",
            )
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
            assert!(
                !bypassrls,
                "epigraph_app holds BYPASSRLS: every arm is vacuous"
            );
            let url = fixture::database_url_for(pool).await;
            let scoped = ScopedPool::connect_downgraded_for_tests(
                &url,
                SessionGucMode::Session,
                "epigraph_app",
            )
            .await
            .expect("app-role ScopedPool");
            let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
            common::build_scoped_test_server(plain, scoped)
        }
    }
}

/// A human's OAuth token: its graph agent is `agent`.
fn human(agent: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

const WRITE: [&str; 2] = ["claims:read", "claims:write"];

/// One member of the team: its agent, token and (current) viewer.
struct Member {
    agent: Uuid,
    auth: AuthContext,
}

impl Member {
    async fn viewer(&self, pool: &PgPool) -> Viewer {
        Viewer::resolve(pool, self.agent).await.expect("resolve")
    }
}

/// A team group with an admin and two writers: `s` (who will submit the
/// workflows) and `w` (a teammate who submitted nothing).
struct Team {
    team: Uuid,
    adm: Member,
    s: Member,
    w: Member,
}

async fn member(pool: &PgPool, label: &str) -> Member {
    let (agent, _personal) = fixture::seed_human_operator(pool, label).await;
    Member {
        agent,
        auth: human(agent, &WRITE),
    }
}

async fn team(pool: &PgPool, tag: &str) -> Team {
    let adm = member(pool, &format!("{tag}-admin")).await;
    let s = member(pool, &format!("{tag}-submitter")).await;
    let w = member(pool, &format!("{tag}-writer")).await;
    let team = fixture::verb_team_group(pool, "Synthetic workflow team", adm.agent).await;
    fixture::verb_team_group_add(pool, team, s.agent, "writer").await;
    fixture::verb_team_group_add(pool, team, w.agent, "writer").await;
    Team { team, adm, s, w }
}

async fn revoke(pool: &PgPool, group: Uuid, agent: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("revoke")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: exactly one live membership revoked");
}

/// A raw membership row for the stdio server's own agent, which is first
/// linked to a fresh human operator outside the team: a membership of a
/// verb-created team counts only for an agent whose human is an operator
/// (migration 236), and that operator holds nothing in the team, so no
/// operator-team grant is in play.
async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    let (op, _) = fixture::seed_human_operator(pool, &format!("stdio-operator-{group}")).await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, op)
        .await
        .expect("live operator link");
    drop(conn);
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

fn extraction(
    name: &str,
    step: &str,
    generation: u32,
) -> epigraph_ingest::workflow::WorkflowExtraction {
    serde_json::from_value(json!({
        "source": {"canonical_name": name, "goal": format!("owner-group goal for {name}"),
                   "generation": generation, "metadata": {}},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": format!("{name} phase {generation}"),
                    "steps": [{"compound": step, "rationale": "r",
                               "operations": [], "generality": [], "confidence": 0.8}]}],
        "relationships": []
    }))
    .expect("extraction")
}

/// Ingest generation `generation` of `name`, PUBLIC in `group` (`None`: an
/// undeclared tenancy, as a new generation inheriting its head's is written).
async fn ingest(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: Option<&AuthContext>,
    name: &str,
    group: impl Into<Option<Uuid>>,
    generation: u32,
) -> Result<CallToolResult, rmcp::ErrorData> {
    tools::workflow_ingest::ingest_workflow(
        server,
        viewer,
        IngestWorkflowParams {
            extraction: extraction(name, &format!("{name} step {generation}"), generation),
            tenancy: group.into().map(common::public_tenancy),
            embed: None,
            force_new: None,
        },
        auth,
    )
    .await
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

/// `(claim, step lineage)` of one step `name` executes.
async fn step_of(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    sqlx::query_as(
        "SELECT c.id, c.step_lineage_id FROM claims c JOIN edges e ON e.target_id = c.id \
           JOIN workflows w ON w.id = e.source_id \
          WHERE w.canonical_name = $1 AND e.relationship = 'executes' \
            AND c.step_lineage_id IS NOT NULL ORDER BY w.generation DESC LIMIT 1",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("a step")
}

async fn generations(pool: &PgPool, name: &str) -> Vec<(i32, Option<String>)> {
    sqlx::query_as(
        "SELECT generation, metadata->>'epigraph_submitted_by' FROM workflows \
          WHERE canonical_name = $1 ORDER BY generation",
    )
    .bind(name)
    .fetch_all(pool)
    .await
    .expect("generations")
}

/// Everything a refused call could have written, read on the harness pool.
async fn world(pool: &PgPool) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM claims WHERE is_current), \
                (SELECT count(*) FROM edges), (SELECT count(*) FROM workflows)",
    )
    .fetch_one(pool)
    .await
    .expect("world")
}

async fn is_current(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("is_current")
}

fn add(name: &str, text: &str) -> AddStepParams {
    AddStepParams {
        canonical_name: name.to_string(),
        step_text: text.to_string(),
        position: None,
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
        rationale: Some("owner-group authority".to_string()),
        level: Some(2),
    }
}

fn deprecate(id: Uuid) -> DeprecateWorkflowParams {
    DeprecateWorkflowParams {
        workflow_id: id.to_string(),
        reason: "owner-group authority".to_string(),
        cascade: Some(false),
    }
}

fn delete(name: &str, lineage: Uuid) -> DeleteStepParams {
    DeleteStepParams {
        canonical_name: name.to_string(),
        step_lineage_id: lineage.to_string(),
    }
}

/// `Some(message)` for a refusal (an error or an error result), `None` for an
/// admission.
fn refused(r: Result<CallToolResult, rmcp::ErrorData>) -> Option<String> {
    match r {
        Ok(out) if out.is_error == Some(true) => Some(format!("{out:?}")),
        Ok(_) => None,
        Err(e) => Some(e.message.to_string()),
    }
}

fn admitted(r: Result<CallToolResult, rmcp::ErrorData>, who: &str) -> CallToolResult {
    match r {
        Ok(out) if out.is_error != Some(true) => out,
        Ok(out) => panic!("{who}: refused with an error result: {out:?}"),
        Err(e) => panic!("{who}: refused: {}", e.message),
    }
}

/// The gate's refusal of an edit (`need = Writer`) and of a retirement.
const NOT_A_WRITER: &str = "is not a live writer (or admin) of the workflow's owner group";
const NOT_AN_ADMIN: &str = "is not a live admin of the workflow's owner group";

// ─────────────────────────────────────────────────────────────────────────────
// (a) the recorded submitter grants nothing
// ─────────────────────────────────────────────────────────────────────────────

/// Every edit tool, run by `auth`'s agent (`None`: the stdio agent) on the
/// head of `name`: `(tool, outcome)`.
async fn every_edit(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: Option<&AuthContext>,
    name: &str,
    rival: Uuid,
) -> Vec<(&'static str, Option<String>)> {
    let (step, _) = step_of(pool, name).await;
    let wf = head(pool, name).await;
    let generation = generations(pool, name).await.len() as u32;
    vec![
        (
            "add_step",
            refused(
                tools::step_ops::add_step(server, viewer, add(name, "a submitter's step"), auth)
                    .await,
            ),
        ),
        (
            "evolve_step",
            refused(
                tools::evolve_step::evolve_step(
                    server,
                    viewer,
                    evolve(step, "a submitter's revision"),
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
                    ImproveWorkflowHierarchyParams {
                        parent_canonical_name: name.to_string(),
                        extraction: extraction(name, "a submitter's improved step", 0),
                    },
                    auth,
                )
                .await,
            ),
        ),
        (
            "new generation",
            refused(ingest(server, viewer, auth, name, None, generation).await),
        ),
        (
            "link_alternative",
            refused(
                tools::link_alternative::link_alternative(
                    server,
                    viewer,
                    LinkAlternativeParams {
                        claim_a: wf.to_string(),
                        claim_b: rival.to_string(),
                        source_type: Some("workflow".to_string()),
                        target_type: Some("workflow".to_string()),
                        target_claim_id: None,
                        rationale: Some("a submitter's rival".to_string()),
                    },
                    auth,
                )
                .await,
            ),
        ),
    ]
}

fn assert_all_refused_by_the_gate(
    outcomes: &[(&'static str, Option<String>)],
    caller: Uuid,
    who: &str,
) {
    for (tool, outcome) in outcomes {
        let Some(message) = outcome else {
            panic!(
                "{who}: {tool} admitted a submitter that writes no owner group; all: {outcomes:?}"
            );
        };
        assert!(
            message.contains(NOT_A_WRITER) && message.contains(&caller.to_string()),
            "{who}: {tool} refused by the owner-group gate, not another rule: {message}"
        );
    }
}

async fn submitter_is_refused_over_http(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-a-http").await;
    let name = "wog-a-http";
    let sv = t.s.viewer(&pool).await;
    admitted(
        ingest(&server, &sv, Some(&t.s.auth), name, t.team, 0).await,
        "s ingests",
    );
    let wv = t.w.viewer(&pool).await;
    admitted(
        ingest(&server, &wv, Some(&t.w.auth), "wog-a-http-rival", t.team, 0).await,
        "w ingests the rival",
    );
    let rival = head(&pool, "wog-a-http-rival").await;
    assert_eq!(
        generations(&pool, name).await,
        vec![(0, Some(t.s.agent.to_string()))],
        "PREMISE: s is the recorded submitter"
    );

    revoke(&pool, t.team, t.s.agent).await;
    let sv = t.s.viewer(&pool).await;
    let before = world(&pool).await;
    let outcomes = every_edit(&pool, &server, &sv, Some(&t.s.auth), name, rival).await;
    assert_all_refused_by_the_gate(&outcomes, t.s.agent, &format!("{harness:?} HTTP"));
    assert_eq!(world(&pool).await, before, "{harness:?}: nothing written");

    // CALIBRATION: the teammate who submitted nothing edits the same head.
    admitted(
        tools::step_ops::add_step(
            &server,
            &wv,
            add(name, "the teammate's step"),
            Some(&t.w.auth),
        )
        .await,
        "the owner-group writer adds a step",
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_submitter_who_writes_no_owner_group_is_refused_every_edit_over_http_app_role(
    pool: PgPool,
) {
    submitter_is_refused_over_http(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_submitter_who_writes_no_owner_group_is_refused_every_edit_over_http_superuser(
    pool: PgPool,
) {
    submitter_is_refused_over_http(pool, Harness::Superuser).await;
}

/// The stdio agent submitted the workflow while a writer of the team, then
/// lost the membership.
async fn submitter_is_refused_over_stdio(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let me = common::stdio_agent(&server).await;
    let t = team(&pool, "wog-a-stdio").await;
    add_member(&pool, t.team, me, "writer").await;
    let name = "wog-a-stdio";
    let mv = tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    admitted(
        ingest(&server, &mv, None, name, t.team, 0).await,
        "stdio ingests",
    );
    let wv = t.w.viewer(&pool).await;
    admitted(
        ingest(
            &server,
            &wv,
            Some(&t.w.auth),
            "wog-a-stdio-rival",
            t.team,
            0,
        )
        .await,
        "w ingests the rival",
    );
    let rival = head(&pool, "wog-a-stdio-rival").await;
    assert_eq!(
        generations(&pool, name).await,
        vec![(0, Some(me.to_string()))]
    );

    revoke(&pool, t.team, me).await;
    let mv = tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    let before = world(&pool).await;
    let outcomes = every_edit(&pool, &server, &mv, None, name, rival).await;
    assert_all_refused_by_the_gate(&outcomes, me, &format!("{harness:?} stdio"));
    assert_eq!(world(&pool).await, before, "{harness:?}: nothing written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_submitter_who_writes_no_owner_group_is_refused_every_edit_over_stdio_app_role(
    pool: PgPool,
) {
    submitter_is_refused_over_stdio(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_submitter_who_writes_no_owner_group_is_refused_every_edit_over_stdio_superuser(
    pool: PgPool,
) {
    submitter_is_refused_over_stdio(pool, Harness::Superuser).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// (b) a new writer of the head's owner group carries the lineage (ee290133)
// ─────────────────────────────────────────────────────────────────────────────

async fn a_new_writer_carries_the_lineage(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-b").await;
    let name = "wog-b-handover";
    let sv = t.s.viewer(&pool).await;
    admitted(
        ingest(&server, &sv, Some(&t.s.auth), name, t.team, 0).await,
        "s ingests",
    );
    // The handover: the submitter leaves, a NEW curator agent joins the team.
    revoke(&pool, t.team, t.s.agent).await;
    let n = member(&pool, "wog-b-new-curator").await;
    fixture::verb_team_group_add(&pool, t.team, n.agent, "writer").await;
    let nv = n.viewer(&pool).await;

    admitted(
        ingest(&server, &nv, Some(&n.auth), name, t.team, 1).await,
        "the new curator publishes generation 1",
    );
    assert_eq!(
        generations(&pool, name).await,
        vec![
            (0, Some(t.s.agent.to_string())),
            (1, Some(t.s.agent.to_string()))
        ],
        "{harness:?}: generation 1 is written and inherits the lineage's submitter"
    );
    let (step, _) = step_of(&pool, name).await;
    admitted(
        tools::evolve_step::evolve_step(
            &server,
            &nv,
            evolve(step, "the new curator's revision"),
            Some(&n.auth),
        )
        .await,
        "the new curator evolves the head's step",
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_new_writer_of_the_heads_owner_group_publishes_the_next_generation_app_role(
    pool: PgPool,
) {
    a_new_writer_carries_the_lineage(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_new_writer_of_the_heads_owner_group_publishes_the_next_generation_superuser(
    pool: PgPool,
) {
    a_new_writer_carries_the_lineage(pool, Harness::Superuser).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// (c) hierarchical retirements need an owner-group admin
// ─────────────────────────────────────────────────────────────────────────────

async fn retirements_need_an_admin_over_http(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-c-http").await;
    let sv = t.s.viewer(&pool).await;
    for name in ["wog-c-http", "wog-c-http-admin"] {
        admitted(
            ingest(&server, &sv, Some(&t.s.auth), name, t.team, 0).await,
            "s ingests",
        );
    }
    let name = "wog-c-http";
    let wf = head(&pool, name).await;
    let (_, lineage) = step_of(&pool, name).await;

    // The submitter is still a writer; neither it nor the teammate is an admin.
    for who in [&t.s, &t.w] {
        let v = who.viewer(&pool).await;
        let before = world(&pool).await;
        for (tool, outcome) in [
            (
                "delete_step",
                refused(
                    tools::step_ops::delete_step(
                        &server,
                        &v,
                        delete(name, lineage),
                        Some(&who.auth),
                    )
                    .await,
                ),
            ),
            (
                "deprecate_workflow",
                refused(
                    tools::workflows::deprecate_workflow(
                        &server,
                        &v,
                        deprecate(wf),
                        Some(&who.auth),
                    )
                    .await,
                ),
            ),
        ] {
            let message = outcome.unwrap_or_else(|| {
                panic!("{harness:?}: {tool} admitted a plain writer of the owner group")
            });
            assert!(
                message.contains(NOT_AN_ADMIN) && message.contains(&who.agent.to_string()),
                "{harness:?}: {tool} refused by the admin gate: {message}"
            );
        }
        assert_eq!(world(&pool).await, before, "{harness:?}: nothing written");
    }

    let av = t.adm.viewer(&pool).await;
    admitted(
        tools::step_ops::delete_step(&server, &av, delete(name, lineage), Some(&t.adm.auth)).await,
        "the owner group's admin deletes the step",
    );
    admitted(
        tools::workflows::deprecate_workflow(&server, &av, deprecate(wf), Some(&t.adm.auth)).await,
        "the owner group's admin deprecates the workflow",
    );
    let retired: bool =
        sqlx::query_scalar("SELECT retired_at IS NOT NULL FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("retired_at");
    assert!(retired, "{harness:?}: the admin's deprecation landed");

    // `claims:admin` is no arm of a retirement (ruling 99bf36ee): a token
    // whose client record grants it live, and one whose record grants nothing,
    // are both refused AT THE GATE, on both harnesses, with the refusal any
    // other non-admin gets (no ADM02, no offer of an admin path), and an act
    // that did not happen leaves no audit row.
    let other_name = "wog-c-http-admin";
    let other = head(&pool, other_name).await;
    let (other_step, other_lineage) = step_of(&pool, other_name).await;
    let flat = flat_claim(&pool, t.w.agent, t.team, &["workflow"], None).await;
    let (grantless, _) = common::server_admin(&server).await;
    let (granted, admin_viewer) = common::granted_server_admin(&server, &pool).await;
    let admin_agent = granted.agent_id.expect("the admin token names its agent");
    // CALIBRATION: the grant is live. An EDIT keeps the audited arm, on a plan
    // whose claims no other team owns (only a team's writers link from its own
    // claims, migration 482).
    sqlx::query(
        "UPDATE claims SET owner_group_id = '00000000-0000-0000-0000-000000000000' \
          WHERE id IN (SELECT target_id FROM edges \
                        WHERE source_id = $1 AND relationship = 'executes')",
    )
    .bind(other)
    .execute(&pool)
    .await
    .expect("the plan's claims have no team");
    admitted(
        tools::step_ops::add_step(
            &server,
            &admin_viewer,
            add(other_name, "an audited admin's step"),
            Some(&granted),
        )
        .await,
        "claims:admin still edits",
    );
    assert_eq!(
        admin_audits(&pool, admin_agent).await,
        1,
        "{harness:?}: the edit is audited"
    );
    let before = world(&pool).await;
    for (kind, auth) in [("grantless", &grantless), ("granted", &granted)] {
        for (tool, outcome) in [
            (
                "delete_step",
                refused(
                    tools::step_ops::delete_step(
                        &server,
                        &admin_viewer,
                        delete(other_name, other_lineage),
                        Some(auth),
                    )
                    .await,
                ),
            ),
            (
                "deprecate_workflow",
                refused(
                    tools::workflows::deprecate_workflow(
                        &server,
                        &admin_viewer,
                        deprecate(other),
                        Some(auth),
                    )
                    .await,
                ),
            ),
        ] {
            let message = outcome.unwrap_or_else(|| {
                panic!("{harness:?}: a {kind} claims:admin token retired through {tool}")
            });
            assert!(
                message.contains(NOT_AN_ADMIN) && message.contains(&admin_agent.to_string()),
                "{harness:?}: {kind} {tool} refused by the owner-group gate: {message}"
            );
            assert_offers_no_admin_path(&message);
        }
        let err = tools::workflows::deprecate_workflow(
            &server,
            &admin_viewer,
            deprecate(flat),
            Some(auth),
        )
        .await
        .expect_err("claims:admin does not deprecate a flat workflow claim");
        let data = err
            .data
            .as_ref()
            .unwrap_or_else(|| panic!("{harness:?}: a coded refusal: {err:?}"));
        assert_eq!(data["rule"], "not_claim_admin", "{harness:?}: {err:?}");
        assert_offers_no_admin_path(&format!("{} {data}", err.message));
    }
    assert_eq!(world(&pool).await, before, "{harness:?}: nothing written");
    assert_eq!(
        live_executes(&pool, other, other_step).await,
        1,
        "{harness:?}: the step is still in the plan"
    );
    let row_retired: bool =
        sqlx::query_scalar("SELECT retired_at IS NOT NULL FROM workflows WHERE id = $1")
            .bind(other)
            .fetch_one(&pool)
            .await
            .expect("retired_at");
    assert!(!row_retired, "{harness:?}: the workflow is still live");
    assert_eq!(
        admin_audits(&pool, admin_agent).await,
        1,
        "{harness:?}: no audit row for an act that did not happen"
    );
}

/// A retirement's refusal offers no `claims:admin` path (ruling 99bf36ee).
fn assert_offers_no_admin_path(message: &str) {
    for needle in ["claims:admin", "ADM02", "audited"] {
        assert!(
            !message.contains(needle),
            "a retirement refusal must not mention {needle:?}: {message}"
        );
    }
}

/// Live `executes` edges from plan `plan` into step claim `step`.
async fn live_executes(pool: &PgPool, plan: Uuid, step: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'executes' AND valid_to IS NULL",
    )
    .bind(plan)
    .bind(step)
    .fetch_one(pool)
    .await
    .expect("executes edges")
}

/// The `workflows.admin_write` audit rows attributed to `admin`.
async fn admin_audits(pool: &PgPool, admin: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'workflows.admin_write' AND agent_id = $1",
    )
    .bind(admin)
    .fetch_one(pool)
    .await
    .expect("audit rows")
}

#[sqlx::test(migrations = "../../migrations")]
async fn hierarchical_retirements_need_an_owner_group_admin_over_http_app_role(pool: PgPool) {
    retirements_need_an_admin_over_http(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn hierarchical_retirements_need_an_owner_group_admin_over_http_superuser(pool: PgPool) {
    retirements_need_an_admin_over_http(pool, Harness::Superuser).await;
}

/// Over stdio the server agent is a WRITER of the team: refused both; then
/// promoted to admin: admitted both.
async fn retirements_need_an_admin_over_stdio(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let me = common::stdio_agent(&server).await;
    let t = team(&pool, "wog-c-stdio").await;
    add_member(&pool, t.team, me, "writer").await;
    let name = "wog-c-stdio";
    let mv = tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    admitted(
        ingest(&server, &mv, None, name, t.team, 0).await,
        "stdio ingests",
    );
    let wf = head(&pool, name).await;
    let (_, lineage) = step_of(&pool, name).await;

    let before = world(&pool).await;
    for (tool, outcome) in [
        (
            "delete_step",
            refused(tools::step_ops::delete_step(&server, &mv, delete(name, lineage), None).await),
        ),
        (
            "deprecate_workflow",
            refused(tools::workflows::deprecate_workflow(&server, &mv, deprecate(wf), None).await),
        ),
    ] {
        let message =
            outcome.unwrap_or_else(|| panic!("{harness:?}: stdio {tool} admitted a plain writer"));
        assert!(
            message.contains(NOT_AN_ADMIN) && message.contains(&me.to_string()),
            "{harness:?}: stdio {tool} refused by the admin gate: {message}"
        );
        assert_offers_no_admin_path(&message);
    }
    assert_eq!(world(&pool).await, before, "{harness:?}: nothing written");

    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(t.team)
    .bind(me)
    .execute(&pool)
    .await
    .expect("promote");
    let mv = tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    admitted(
        tools::step_ops::delete_step(&server, &mv, delete(name, lineage), None).await,
        "the stdio admin deletes the step",
    );
    admitted(
        tools::workflows::deprecate_workflow(&server, &mv, deprecate(wf), None).await,
        "the stdio admin deprecates the workflow",
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn hierarchical_retirements_need_an_owner_group_admin_over_stdio_app_role(pool: PgPool) {
    retirements_need_an_admin_over_stdio(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn hierarchical_retirements_need_an_owner_group_admin_over_stdio_superuser(pool: PgPool) {
    retirements_need_an_admin_over_stdio(pool, Harness::Superuser).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// (d) flat deprecate: workflow claims only, and an admin of their group
// ─────────────────────────────────────────────────────────────────────────────

/// A PUBLIC flat claim authored by `author`, owned by `group`, with `labels`.
async fn flat_claim(
    pool: &PgPool,
    author: Uuid,
    group: Uuid,
    labels: &[&str],
    level: Option<i32>,
) -> Uuid {
    let id = Uuid::new_v4();
    let props = level.map_or_else(|| json!({}), |l| json!({ "level": l }));
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels, properties, step_lineage_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, $6, $7, \
                 CASE WHEN $7 ? 'level' THEN gen_random_uuid() END)",
    )
    .bind(id)
    .bind(format!("owner-group flat claim {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(author)
    .bind(group)
    .bind(labels.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
    .bind(props)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn flat_deprecate_needs_an_admin(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-d").await;
    let av = t.adm.viewer(&pool).await;

    // A claim with no `workflow` label is no workflow, even to its group's admin.
    let plain = flat_claim(&pool, t.adm.agent, t.team, &["backlog"], None).await;
    let message = refused(
        tools::workflows::deprecate_workflow(&server, &av, deprecate(plain), Some(&t.adm.auth))
            .await,
    )
    .unwrap_or_else(|| panic!("{harness:?}: deprecate_workflow retired a non-workflow claim"));
    assert!(
        message.contains("carries no `workflow` label"),
        "{harness:?}: refused by the label rule: {message}"
    );
    assert!(is_current(&pool, plain).await, "{harness:?}: still current");

    // A flat workflow claim: its owner group's writer is refused, its admin is not.
    let flat = flat_claim(&pool, t.w.agent, t.team, &["workflow"], None).await;
    let wv = t.w.viewer(&pool).await;
    let err = tools::workflows::deprecate_workflow(&server, &wv, deprecate(flat), Some(&t.w.auth))
        .await
        .expect_err("a writer (and the author) of a flat workflow claim is no admin of it");
    let data = err
        .data
        .as_ref()
        .unwrap_or_else(|| panic!("a coded refusal: {err:?}"));
    assert_eq!(data["rule"], "not_claim_admin", "{harness:?}: {err:?}");
    assert_eq!(data["claim_id"], json!(flat.to_string()), "{err:?}");
    assert_offers_no_admin_path(&format!("{} {data}", err.message));
    assert!(is_current(&pool, flat).await, "{harness:?}: still current");

    admitted(
        tools::workflows::deprecate_workflow(&server, &av, deprecate(flat), Some(&t.adm.auth))
            .await,
        "the owner group's admin deprecates the flat workflow claim",
    );
    assert!(!is_current(&pool, flat).await, "{harness:?}: deprecated");

    // The hierarchical row sharing a flat claim's id is retired only by an
    // admin of ITS owner group. `x` administers the claim's group (its own
    // personal group) and only writes the row's group (the team).
    let (x, x_personal) = fixture::seed_human_operator(&pool, "wog-d-split").await;
    fixture::verb_team_group_add(&pool, t.team, x, "writer").await;
    let x_auth = human(x, &WRITE);
    let split = flat_claim(&pool, x, x_personal, &["workflow"], None).await;
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', 'public', $3)",
    )
    .bind(split)
    .bind(format!("wog-d-split-{split}"))
    .bind(t.team)
    .execute(&pool)
    .await
    .expect("the row sharing its id");
    let row_retired = |pool: PgPool| async move {
        sqlx::query_scalar::<_, bool>("SELECT retired_at IS NOT NULL FROM workflows WHERE id = $1")
            .bind(split)
            .fetch_one(&pool)
            .await
            .expect("row")
    };
    let xv = Viewer::resolve(&pool, x).await.expect("resolve");
    let message = refused(
        tools::workflows::deprecate_workflow(&server, &xv, deprecate(split), Some(&x_auth)).await,
    )
    .unwrap_or_else(|| panic!("{harness:?}: a writer of the row's group retired it"));
    assert!(
        message.contains("is no live admin of its hierarchical row's owner group"),
        "{harness:?}: refused by the row-group admin check: {message}"
    );
    assert!(
        is_current(&pool, split).await,
        "{harness:?}: claim untouched"
    );
    assert!(
        !row_retired(pool.clone()).await,
        "{harness:?}: row untouched"
    );

    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(t.team)
    .bind(x)
    .execute(&pool)
    .await
    .expect("promote");
    let xv = Viewer::resolve(&pool, x).await.expect("resolve");
    admitted(
        tools::workflows::deprecate_workflow(&server, &xv, deprecate(split), Some(&x_auth)).await,
        "an admin of both groups deprecates the split workflow",
    );
    assert!(
        !is_current(&pool, split).await,
        "{harness:?}: claim deprecated"
    );
    assert!(row_retired(pool.clone()).await, "{harness:?}: row retired");
}

#[sqlx::test(migrations = "../../migrations")]
async fn flat_deprecate_needs_a_workflow_claim_and_an_owner_group_admin_app_role(pool: PgPool) {
    flat_deprecate_needs_an_admin(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn flat_deprecate_needs_a_workflow_claim_and_an_owner_group_admin_superuser(pool: PgPool) {
    flat_deprecate_needs_an_admin(pool, Harness::Superuser).await;
}

/// `variant` descends from `parent` (`relationship`), as the flat cascade walks.
async fn descends(pool: &PgPool, variant: Uuid, parent: Uuid, relationship: &str) {
    common::insert_claim_edge(pool, variant, parent, relationship).await;
}

fn cascade(id: Uuid) -> DeprecateWorkflowParams {
    DeprecateWorkflowParams {
        cascade: Some(true),
        ..deprecate(id)
    }
}

/// The FLAT cascade is all-or-nothing, as over REST (ruling 18bc6ffd): a
/// readable descendant the caller does not administer refuses the whole call
/// with a coded refusal naming THAT descendant, nothing written, whether the
/// claim or the live hierarchical row sharing its id is the other group's. A
/// descendant the caller cannot read refuses nothing and is not named.
async fn flat_cascade_is_all_or_nothing(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-casc").await;
    let av = t.adm.viewer(&pool).await;
    let other = member(&pool, "wog-casc-other").await;
    let second = fixture::verb_team_group(&pool, "Synthetic second team", other.agent).await;
    fixture::verb_team_group_add(&pool, second, t.adm.agent, "writer").await;
    let wf: &[&str] = &["workflow"];

    // root <- near (the team's) <- blocker (`second`'s) <- far (the team's)
    let root = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let near = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let blocker = flat_claim(&pool, other.agent, second, wf, None).await;
    let far = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    descends(&pool, near, root, "variant_of").await;
    descends(&pool, blocker, near, "supersedes").await;
    descends(&pool, far, blocker, "variant_of").await;
    let lineage = [root, near, blocker, far];
    let av2 = t.adm.viewer(&pool).await;
    let err = tools::workflows::deprecate_workflow(&server, &av2, cascade(root), Some(&t.adm.auth))
        .await
        .expect_err("a descendant the caller only writes refuses the whole cascade");
    let data = err
        .data
        .clone()
        .unwrap_or_else(|| panic!("a coded refusal: {err:?}"));
    assert_eq!(data["rule"], "not_claim_admin", "{harness:?}: {err:?}");
    assert_eq!(
        data["claim_id"],
        json!(blocker.to_string()),
        "{harness:?}: the refusal names the descendant that blocks: {err:?}"
    );
    assert!(err.message.contains(&blocker.to_string()), "{err:?}");
    assert_offers_no_admin_path(&format!("{} {data}", err.message));
    for id in lineage {
        assert!(
            is_current(&pool, id).await,
            "{harness:?}: nothing was written ({id})"
        );
    }

    // The same caller, made an admin of the second team: the whole lineage.
    let promote = |group: Uuid| {
        sqlx::query(
            "UPDATE group_memberships SET role = 'admin' \
              WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
        )
        .bind(group)
        .bind(t.adm.agent)
        .execute(&pool)
    };
    promote(second).await.expect("promote");
    let av2 = t.adm.viewer(&pool).await;
    let body = common::first_text(&admitted(
        tools::workflows::deprecate_workflow(&server, &av2, cascade(root), Some(&t.adm.auth)).await,
        "an admin of every owner group cascades",
    ))
    .to_string();
    for id in lineage {
        assert!(!is_current(&pool, id).await, "{harness:?}: deprecated");
        assert!(body.contains(&id.to_string()), "{harness:?}: {body}");
    }

    // A descendant whose claim is the team's and whose live row is a third
    // group's: the row's group has not agreed.
    let third = fixture::verb_team_group(&pool, "Synthetic third team", other.agent).await;
    fixture::verb_team_group_add(&pool, third, t.adm.agent, "writer").await;
    let root = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let split = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    descends(&pool, split, root, "variant_of").await;
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', 'public', $3)",
    )
    .bind(split)
    .bind(format!("wog-casc-split-{split}"))
    .bind(third)
    .execute(&pool)
    .await
    .expect("the row sharing its id");
    let av2 = t.adm.viewer(&pool).await;
    let err = tools::workflows::deprecate_workflow(&server, &av2, cascade(root), Some(&t.adm.auth))
        .await
        .expect_err("a descendant's row in a group the caller only writes refuses the cascade");
    assert_eq!(
        err.data.as_ref().map(|d| &d["claim_id"]),
        Some(&json!(split.to_string())),
        "{harness:?}: {err:?}"
    );
    assert!(is_current(&pool, root).await && is_current(&pool, split).await);

    // A descendant the caller cannot read, over an edge it can: the cascade
    // goes on without it and says nothing of it.
    let root = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let seen = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let (stranger, strangers) = fixture::seed_human_operator(&pool, "wog-casc-stranger").await;
    let hidden = flat_claim(&pool, stranger, strangers, wf, None).await;
    descends(&pool, seen, root, "variant_of").await;
    descends(&pool, hidden, root, "variant_of").await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("no triggers: the edge stays public");
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(hidden)
        .execute(&mut *tx)
        .await
        .expect("hide the descendant");
    tx.commit().await.expect("commit");
    let body = common::first_text(&admitted(
        tools::workflows::deprecate_workflow(&server, &av, cascade(root), Some(&t.adm.auth)).await,
        "an unreadable descendant blocks nothing",
    ))
    .to_string();
    assert!(!is_current(&pool, root).await && !is_current(&pool, seen).await);
    assert!(is_current(&pool, hidden).await, "{harness:?}: untouched");
    assert!(
        body.contains(&seen.to_string()) && !body.contains(&hidden.to_string()),
        "{harness:?}: the hidden descendant is not named: {body}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_cascade_is_all_or_nothing_app_role(pool: PgPool) {
    flat_cascade_is_all_or_nothing(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_cascade_is_all_or_nothing_superuser(pool: PgPool) {
    flat_cascade_is_all_or_nothing(pool, Harness::Superuser).await;
}

/// A WITHDRAWN lineage link (`valid_to` past) makes nothing a descendant: the
/// other group's claim behind it neither refuses the cascade nor is retired,
/// directly under the root or deeper. A link that closes in the FUTURE is
/// still in force and still blocks.
async fn a_withdrawn_link_is_not_walked(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-wdl").await;
    let av = t.adm.viewer(&pool).await;
    let other = member(&pool, "wog-wdl-other").await;
    let second = fixture::verb_team_group(&pool, "Synthetic second team", other.agent).await;
    let wf: &[&str] = &["workflow"];
    let root = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let near = flat_claim(&pool, t.w.agent, t.team, wf, None).await;
    let beside = flat_claim(&pool, other.agent, second, wf, None).await;
    let below = flat_claim(&pool, other.agent, second, wf, None).await;
    descends(&pool, near, root, "variant_of").await;
    descends(&pool, beside, root, "variant_of").await;
    descends(&pool, below, near, "supersedes").await;
    let close = |source: Uuid, hours: i32| {
        sqlx::query(
            "UPDATE edges SET valid_to = now() + make_interval(hours => $2) \
              WHERE source_id = $1 AND relationship IN ('variant_of', 'supersedes')",
        )
        .bind(source)
        .bind(hours)
        .execute(&pool)
    };
    assert_eq!(close(beside, 1).await.expect("close").rows_affected(), 1);
    assert_eq!(close(below, -1).await.expect("close").rows_affected(), 1);

    let err = tools::workflows::deprecate_workflow(&server, &av, cascade(root), Some(&t.adm.auth))
        .await
        .expect_err("a link that closes in the future is in force");
    assert_eq!(
        err.data.as_ref().map(|d| &d["claim_id"]),
        Some(&json!(beside.to_string())),
        "{harness:?}: {err:?}"
    );
    assert!(is_current(&pool, root).await && is_current(&pool, near).await);

    assert_eq!(close(beside, -1).await.expect("close").rows_affected(), 1);
    admitted(
        tools::workflows::deprecate_workflow(&server, &av, cascade(root), Some(&t.adm.auth)).await,
        "withdrawn links block nothing",
    );
    assert!(!is_current(&pool, root).await && !is_current(&pool, near).await);
    assert!(
        is_current(&pool, beside).await && is_current(&pool, below).await,
        "{harness:?}: claims behind withdrawn links are untouched"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_cascade_skips_withdrawn_links_app_role(pool: PgPool) {
    a_withdrawn_link_is_not_walked(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_cascade_skips_withdrawn_links_superuser(pool: PgPool) {
    a_withdrawn_link_is_not_walked(pool, Harness::Superuser).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// (e) executes adoption follows the step's owner group
// ─────────────────────────────────────────────────────────────────────────────

fn executes(plan: Uuid, step: Uuid) -> LinkHierarchicalParams {
    LinkHierarchicalParams {
        source_claim_id: plan.to_string(),
        target_claim_id: step.to_string(),
        relationship: "executes".to_string(),
        source_type: Some("workflow".to_string()),
        target_type: Some("claim".to_string()),
        at_step: None,
        properties: None,
    }
}

async fn adoption_follows_the_owner_group(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-e").await;
    let sv = t.s.viewer(&pool).await;
    let wv = t.w.viewer(&pool).await;
    admitted(
        ingest(&server, &sv, Some(&t.s.auth), "wog-e-plan", t.team, 0).await,
        "s ingests",
    );
    admitted(
        ingest(&server, &wv, Some(&t.w.auth), "wog-e-teammate", t.team, 0).await,
        "w ingests",
    );
    let plan = head(&pool, "wog-e-plan").await;
    let (teammates_step, _) = step_of(&pool, "wog-e-teammate").await;

    admitted(
        tools::link_hierarchical::link_hierarchical(
            &server,
            &sv,
            executes(plan, teammates_step),
            Some(&t.s.auth),
        )
        .await,
        "an owner-group writer adopts a teammate's step of the team's group",
    );

    // A step-shaped claim the caller WROTE, owned by a group it does not write.
    let other = member(&pool, "wog-e-other-admin").await;
    let foreign = fixture::verb_team_group(&pool, "Synthetic foreign team", other.agent).await;
    let own_foreign = flat_claim(&pool, t.s.agent, foreign, &[], Some(2)).await;
    let before = world(&pool).await;
    let message = refused(
        tools::link_hierarchical::link_hierarchical(
            &server,
            &sv,
            executes(plan, own_foreign),
            Some(&t.s.auth),
        )
        .await,
    )
    .unwrap_or_else(|| {
        panic!("{harness:?}: adopted the caller's own claim of a group it does not write")
    });
    assert!(
        message.contains("no live writer of the group that owns it"),
        "{harness:?}: refused by the owner-group rule: {message}"
    );
    assert_eq!(world(&pool).await, before, "{harness:?}: nothing written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn executes_adoption_follows_the_steps_owner_group_app_role(pool: PgPool) {
    adoption_follows_the_owner_group(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn executes_adoption_follows_the_steps_owner_group_superuser(pool: PgPool) {
    adoption_follows_the_owner_group(pool, Harness::Superuser).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// (f) reporter standing follows the owner group
// ─────────────────────────────────────────────────────────────────────────────

async fn report(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &AuthContext,
    wf: Uuid,
    details: &str,
) {
    epigraph_mcp::tools::workflow_hierarchical::report_hierarchical_outcome(
        server,
        viewer,
        ReportHierarchicalOutcomeParams {
            idempotency_key: None,
            workflow_id: wf.to_string(),
            success: true,
            step_executions: vec![HierarchicalStepExecution {
                step_index: 0,
                planned: "the step".to_string(),
                actual: "done".to_string(),
                deviated: false,
                deviation_reason: None,
            }],
            outcome_details: details.to_string(),
            quality: Some(1.0),
            run_label: None,
            metrics: None,
            goal_text: Some(details.to_string()),
            run_id: None,
        },
        Some(auth),
    )
    .await
    .unwrap_or_else(|e| panic!("the report is recorded: {}", e.message));
}

/// `(owner group, counts_for_promotion)` of the report row with `details`.
async fn report_stamp(pool: &PgPool, details: &str) -> (Uuid, bool) {
    sqlx::query_as(
        "SELECT owner_group_id, counts_for_promotion FROM workflow_outcome_reports \
          WHERE outcome_details = $1",
    )
    .bind(details)
    .fetch_one(pool)
    .await
    .expect("the report row")
}

async fn standing_follows_the_owner_group(pool: PgPool, harness: Harness) {
    let server = server_on(&pool, harness).await;
    let t = team(&pool, "wog-f").await;
    let sv = t.s.viewer(&pool).await;
    admitted(
        ingest(&server, &sv, Some(&t.s.auth), "wog-f", t.team, 0).await,
        "s ingests",
    );
    let wf = head(&pool, "wog-f").await;

    let wv = t.w.viewer(&pool).await;
    report(&server, &wv, &t.w.auth, wf, "wog-f the teammate's run").await;
    assert_eq!(
        report_stamp(&pool, "wog-f the teammate's run").await,
        (t.team, true),
        "{harness:?}: an owner-group writer's report is the plan's and counts"
    );

    revoke(&pool, t.team, t.s.agent).await;
    let sv = t.s.viewer(&pool).await;
    report(
        &server,
        &sv,
        &t.s.auth,
        wf,
        "wog-f the ex-writer submitter's run",
    )
    .await;
    let (owner, counts) = report_stamp(&pool, "wog-f the ex-writer submitter's run").await;
    assert!(
        !counts && owner != t.team,
        "{harness:?}: a submitter that writes no owner group is an outsider: {owner} {counts}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn reporter_standing_follows_the_owner_group_app_role(pool: PgPool) {
    standing_follows_the_owner_group(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn reporter_standing_follows_the_owner_group_superuser(pool: PgPool) {
    standing_follows_the_owner_group(pool, Harness::Superuser).await;
}
