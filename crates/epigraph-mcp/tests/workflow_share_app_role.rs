//! A hierarchical workflow's row moves with its plan claims when they are
//! shared with a team, and comes back with them (migration 524; backlogs
//! 159c1462, b40a1dfc), on the APPLICATION ROLE.
//!
//! Every server is built from ONE `ScopedPool` downgraded to `epigraph_app`,
//! and every "who can read it" question is asked on a connection of that pool
//! stamped as the reader. Seeding runs on the superuser pool; the workflows are
//! written by `ingest_workflow` and edited by `add_step` / `evolve_step`, so a
//! plan here is a plan as the tools write it.
//!
//! What is pinned:
//! * sharing by `workflow_id` moves every generation's row, its `executes`
//!   edges and every plan claim, every version of a step included; a teammate
//!   then finds the workflow and can add a step to it, a stranger sees nothing;
//! * its dry run reports the same and changes nothing;
//! * sharing the plan's claims by id moves the row too, once the team can read
//!   the whole plan; a share of part of it leaves the row and says what is left;
//! * a workflow whose claims were shared before its row followed is completed
//!   by sharing it, with no claim left to move;
//! * the refusals change nothing: half a plan handed to the definer, an
//!   operated agent, a reader of home the team does not have, another person's
//!   workflow, a `workflow_id` with another target;
//! * the undo takes rows and claims back together, and is refused once a
//!   teammate has built on the workflow, or it has a run record or outcome
//!   report the share did not list;
//! * an application session cannot write either audit event itself;
//! * a narrowing without the person's own sign-in lists the rows that stay;
//! * a generation or a plan claim the caller cannot read stays, is named
//!   nowhere, and the answer says only that something was left out;
//! * the operation atoms only the workflow uses go and come back with it; one
//!   that is used elsewhere, or that may not move, stays and is listed, and so
//!   does a version of one;
//! * its run records and outcome reports go and come back with it;
//! * publishing its claims leaves the workflow in its group; it is published
//!   only when it is named, with its whole plan or not at all (migration 568);
//! * the share locks the row before any claim, as a plan edit does;
//! * a step added while the share runs ends in the group the plan ends in, and
//!   so does a generation ingested while it runs, or just before it.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode, WorkflowRepository};
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::evolve_step::EvolveStepParams;
use epigraph_mcp::tools::step_ops::AddStepParams;
use epigraph_mcp::tools::visibility::{narrow_claims, publicize_claims, share_claims_with_team};
use epigraph_mcp::types::{
    FindWorkflowHierarchicalParams, IngestWorkflowParams, NarrowClaimsParams,
    PublicizeClaimsParams, SelectionParams, ShareClaimsWithTeamParams,
};
use serde_json::Value;
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

struct AppRole {
    server: EpiGraphMcpFull,
    scoped: ScopedPool,
}

async fn app_role(pool: &PgPool) -> AppRole {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped.clone());
    server.server_agent_id().await.expect("server agent");
    AppRole { server, scoped }
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

/// A keyed TEAM group, with no members.
async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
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

/// One plan of one phase and two steps, each with one operation.
fn extraction(canonical: &str, generation: u32) -> WorkflowExtraction {
    let step = |text: &str| {
        serde_json::json!({
            "compound": format!("{canonical}: {text}"),
            "rationale": "because",
            "operations": [format!("{canonical}: {text}, the operation")],
            "generality": [1],
            "confidence": 0.7
        })
    };
    serde_json::from_value(serde_json::json!({
        "source": {
            "canonical_name": canonical,
            "goal": format!("Shared plan {canonical}"),
            "generation": generation,
            "authors": [],
        },
        "thesis": format!("Shared plan thesis {canonical} {generation}"),
        "thesis_derivation": "TopDown",
        "phases": [{
            "title": "Body",
            "summary": format!("Shared plan phase {canonical} {generation}"),
            "steps": [step(&format!("gather {generation}")), step("write it up")]
        }],
        "relationships": []
    }))
    .expect("workflow extraction")
}

/// `ingest_workflow` of [`extraction`] as `agent`, private to `home`.
async fn ingest(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    home: Uuid,
    canonical: &str,
    generation: u32,
) -> Uuid {
    try_ingest(pool, s, agent, home, canonical, generation)
        .await
        .expect("ingest_workflow")
}

async fn try_ingest(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    home: Uuid,
    canonical: &str,
    generation: u32,
) -> Result<Uuid, McpError> {
    tools::workflow_ingest::ingest_workflow(
        &s.server,
        &viewer(pool, agent).await,
        IngestWorkflowParams {
            extraction: extraction(canonical, generation),
            tenancy: Some(
                serde_json::from_value(
                    serde_json::json!({"visibility": "group", "owner_group_id": home}),
                )
                .expect("tenancy"),
            ),
            embed: Some(false),
            force_new: None,
        },
        Some(&token(agent)),
    )
    .await
    .map(|out| parse_uuid_field(&first_text(&out), "workflow_id"))
}

async fn add_step(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    canonical: &str,
    text: &str,
) -> Result<Value, McpError> {
    tools::step_ops::add_step(
        &s.server,
        &viewer(pool, agent).await,
        AddStepParams {
            canonical_name: canonical.to_string(),
            step_text: text.to_string(),
            position: None,
        },
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

/// The claims `workflows` execute at `levels`, retired versions of a step
/// included.
async fn plan_claims(pool: &PgPool, workflows: &[Uuid], operations: bool) -> Vec<Uuid> {
    sqlx::query_scalar(
        "WITH run AS (SELECT c.* FROM edges e JOIN claims c ON c.id = e.target_id \
                       WHERE e.source_id = ANY($1) AND e.relationship = 'executes' \
                         AND (c.properties ->> 'level' = '3') = $2) \
         SELECT id FROM run UNION \
         SELECT b.id FROM run JOIN claims b ON b.step_lineage_id = run.step_lineage_id \
          WHERE NOT $2 ORDER BY 1",
    )
    .bind(workflows)
    .bind(operations)
    .fetch_all(pool)
    .await
    .expect("plan claims")
}

/// Every `(visibility, owner)` the rows, the `ids` and the rows' `executes`
/// edges into them have.
async fn pairs(pool: &PgPool, workflows: &[Uuid], ids: &[Uuid]) -> BTreeSet<(String, Uuid)> {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM workflows WHERE id = ANY($1) \
         UNION SELECT visibility::text, owner_group_id FROM claims WHERE id = ANY($2) \
         UNION SELECT visibility::text, owner_group_id FROM edges \
                WHERE source_id = ANY($1) AND relationship = 'executes' AND target_id = ANY($2)",
    )
    .bind(workflows)
    .bind(ids)
    .fetch_all(pool)
    .await
    .expect("pairs")
    .into_iter()
    .collect()
}

fn only(group: Uuid) -> BTreeSet<(String, Uuid)> {
    BTreeSet::from([("group".to_string(), group)])
}

async fn row_owner(pool: &PgPool, workflow: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT owner_group_id FROM workflows WHERE id = $1")
        .bind(workflow)
        .fetch_one(pool)
        .await
        .expect("row")
}

/// Tenancy of everything, and the audit rows: what "nothing was changed" means.
async fn image(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'w' || id || visibility || owner_group_id FROM workflows \
         UNION ALL SELECT 'c' || id || visibility || owner_group_id FROM claims \
         UNION ALL SELECT 'e' || id || visibility || owner_group_id FROM edges \
         UNION ALL SELECT 's' || id || event_type FROM security_events \
                    WHERE event_type LIKE 'workflow.%' OR event_type LIKE 'claim.%' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("image")
}

async fn audits(pool: &PgPool, event_type: &str) -> Vec<(Option<Uuid>, Value)> {
    sqlx::query_as("SELECT agent_id, details FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_all(pool)
        .await
        .expect("audit rows")
}

/// The generations of `canonical` that `find_workflow_hierarchical` gives `agent`.
async fn finds(pool: &PgPool, s: &AppRole, agent: Uuid, canonical: &str) -> usize {
    let out = tools::workflow_hierarchical::find_workflow_hierarchical(
        &s.server,
        &viewer(pool, agent).await,
        FindWorkflowHierarchicalParams {
            query: canonical.to_string(),
            limit: Some(20),
            resolve_to_latest: None,
            min_truth: Some(0.0),
            portability: None,
        },
    )
    .await
    .expect("find");
    first_text(&out)
        .to_string()
        .matches(&format!("\"canonical_name\":\"{canonical}\""))
        .count()
}

struct Share<'a> {
    claims: &'a [Uuid],
    workflow: Option<Uuid>,
    group: Uuid,
    dry_run: bool,
}

async fn share(pool: &PgPool, s: &AppRole, agent: Uuid, p: Share<'_>) -> Result<Value, McpError> {
    share_claims_with_team(
        &s.server,
        &viewer(pool, agent).await,
        ShareClaimsWithTeamParams {
            claim_ids: p.claims.iter().map(Uuid::to_string).collect(),
            workflow_id: p.workflow.map(|w| w.to_string()),
            dry_run: Some(p.dry_run),
            group_id: p.group.to_string(),
            reason: "the team runs this plan".to_string(),
            ..ShareClaimsWithTeamParams::default()
        },
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

async fn share_workflow(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    workflow: Uuid,
    group: Uuid,
    dry_run: bool,
) -> Result<Value, McpError> {
    let p = Share {
        claims: &[],
        workflow: Some(workflow),
        group,
        dry_run,
    };
    share(pool, s, agent, p).await
}

async fn take_back(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    claims: Vec<String>,
    workflows: Vec<String>,
) -> Result<Value, McpError> {
    take_back_run(pool, s, agent, claims, workflows, false).await
}

async fn take_back_run(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    claims: Vec<String>,
    workflows: Vec<String>,
    dry_run: bool,
) -> Result<Value, McpError> {
    narrow_claims(
        &s.server,
        &viewer(pool, agent).await,
        NarrowClaimsParams {
            claim_ids: claims,
            workflow_ids: workflows,
            to: "private".to_string(),
            reason: (!dry_run).then(|| "shared by mistake".to_string()),
            dry_run: Some(dry_run),
        },
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

fn strings(v: &Value) -> Vec<String> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

fn uuids(v: &Value) -> BTreeSet<Uuid> {
    strings(v)
        .iter()
        .map(|s| s.parse().expect("uuid"))
        .collect()
}

/// `outcome` per workflow of a response's `workflows`.
fn outcome_of(body: &Value, workflow: Uuid) -> String {
    body["workflows"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|r| r["workflow_id"] == workflow.to_string())
        })
        .and_then(|r| r["outcome"].as_str())
        .unwrap_or_else(|| panic!("no outcome for {workflow}: {body}"))
        .to_string()
}

/// The claims and not the row, by the claims' own definer: a split plan.
async fn share_claims_only(conn: &mut sqlx::PgConnection, ids: &[Uuid], group: Uuid) {
    let outcomes: Vec<String> = sqlx::query_scalar(
        "SELECT outcome FROM epigraph_share_claims_with_team($1, $2, 'claims only', true)",
    )
    .bind(ids)
    .bind(group)
    .fetch_all(conn)
    .await
    .expect("claims only");
    assert!(
        !outcomes.is_empty() && outcomes.iter().all(|o| o == "shared"),
        "PRECONDITION: {outcomes:?}"
    );
}

/// The return definer called on its own, without the claims.
async fn return_outcomes(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    wf: Uuid,
) -> Vec<epigraph_db::WorkflowRowOutcome> {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("conn");
    WorkflowRepository::return_rows_conn(&mut conn, &[wf], "rows only")
        .await
        .expect("an outcome")
}

/// [`return_outcomes`] as `(id, outcome)`.
async fn return_rows(pool: &PgPool, s: &AppRole, agent: Uuid, wf: Uuid) -> Vec<(Uuid, String)> {
    return_outcomes(pool, s, agent, wf)
        .await
        .into_iter()
        .map(|r| (r.workflow_id, r.outcome))
        .collect()
}

/// Evolve the "gather" step of `workflow`, generation `generation` of `name`.
/// The `executes` edge stays on the old version; the new one, returned, belongs
/// to the plan by its step lineage alone.
async fn evolve_the_gather_step(
    pool: &PgPool,
    c: &Cast,
    name: &str,
    workflow: Uuid,
    generation: u32,
) -> Uuid {
    let old: Uuid = sqlx::query_scalar(
        "SELECT c.id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' AND c.content LIKE $2 \
            AND c.properties ->> 'level' = '2'",
    )
    .bind(workflow)
    .bind(format!("%gather {generation}"))
    .fetch_one(pool)
    .await
    .expect("step");
    tools::evolve_step::evolve_step(
        &c.s.server,
        &viewer(pool, c.alice).await,
        EvolveStepParams {
            parent_id: old.to_string(),
            canonical_name: None,
            step_index: None,
            step_lineage_id: String::new(),
            content: format!("{name}: gather {generation}, and check it"),
            edge_type: "supersedes".to_string(),
            rationale: Some("refined".to_string()),
            level: Some(2),
        },
        Some(&token(c.alice)),
    )
    .await
    .expect("evolve_step");
    let new: Vec<Uuid> = sqlx::query_scalar(
        "SELECT n.id FROM claims o JOIN claims n ON n.step_lineage_id = o.step_lineage_id \
          WHERE o.id = $1 AND n.id <> o.id \
            AND NOT EXISTS (SELECT 1 FROM edges e \
                             WHERE e.target_id = n.id AND e.relationship = 'executes')",
    )
    .bind(old)
    .fetch_all(pool)
    .await
    .expect("the new version");
    assert_eq!(new.len(), 1, "PRECONDITION: {new:?}");
    new[0]
}

/// Alice (a person), her home group, a team she writes, and a teammate.
struct Cast {
    s: AppRole,
    alice: Uuid,
    home: Uuid,
    team: Uuid,
    bob: Uuid,
}

async fn cast(pool: &PgPool, label: &str) -> Cast {
    let s = app_role(pool).await;
    let t = team(pool, &format!("{label}-team")).await;
    let (alice, home) = fixture::seed_human_operator(pool, &format!("{label}-alice")).await;
    let (bob, _) = fixture::seed_human_operator(pool, &format!("{label}-bob")).await;
    add_member(pool, t, alice, "writer").await;
    add_member(pool, t, bob, "writer").await;
    Cast {
        s,
        alice,
        home,
        team: t,
        bob,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_workflow_moves_whole_and_comes_back_whole(pool: PgPool) {
    let c = cast(&pool, "wfs").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "wfs-carol").await;
    let name = "wfs-whole-plan";
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
    let gen1 = ingest(&pool, &c.s, c.alice, c.home, name, 1).await;
    let evolved = evolve_the_gather_step(&pool, &c, name, gen1, 1).await;

    let rows = [gen0, gen1];
    let plan = plan_claims(&pool, &rows, false).await;
    let atoms = plan_claims(&pool, &rows, true).await;
    assert!(
        plan.contains(&evolved) && plan.len() >= 7,
        "PRECONDITION: {plan:?}"
    );
    assert!(!atoms.is_empty(), "PRECONDITION");
    assert_eq!(
        pairs(&pool, &rows, &plan).await,
        only(c.home),
        "PRECONDITION"
    );
    assert_eq!(finds(&pool, &c.s, c.bob, name).await, 0, "PRECONDITION");

    let before = image(&pool).await;
    let dry = share_workflow(&pool, &c.s, c.alice, gen0, c.team, true)
        .await
        .expect("dry run");
    assert_eq!(image(&pool).await, before, "a dry run changes nothing");
    let effects = &dry["plan"]["effects"];
    for row in rows {
        assert_eq!(outcome_of(effects, row), "shared", "{dry}");
    }
    assert_eq!(
        dry["plan"]["workflow"]["operation_atoms_left"],
        serde_json::json!([]),
        "no atom stays: {dry}"
    );

    let done = share_workflow(&pool, &c.s, c.alice, gen0, c.team, false)
        .await
        .expect("share");
    assert_eq!(done["changed"], true, "{done}");
    for row in rows {
        assert_eq!(outcome_of(&done, row), "shared", "{done}");
    }
    assert_eq!(done["undo"], effects["undo"], "the dry run told the undo");
    for said in [effects, &done] {
        assert_eq!(said["unreadable_parts_left_out"], false, "{said}");
    }
    assert_eq!(uuids(&done["undo"]["workflow_ids"]), BTreeSet::from(rows));
    assert_eq!(
        pairs(&pool, &rows, &plan).await,
        only(c.team),
        "rows, claims and edges together"
    );
    assert_eq!(
        pairs(&pool, &rows, &atoms).await,
        only(c.team),
        "the atoms only this workflow uses, both generations'"
    );
    let logged = audits(&pool, "workflow.shared_with_team").await;
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0].0, Some(c.alice));
    assert_eq!(uuids(&logged[0].1["workflow_ids"]), BTreeSet::from(rows));

    assert!(
        finds(&pool, &c.s, c.bob, name).await > 0,
        "a teammate finds it"
    );
    assert_eq!(
        finds(&pool, &c.s, carol, name).await,
        0,
        "a stranger does not"
    );

    // Rehearsed first, without a reason: the same answer, and nothing changes.
    let shared = image(&pool).await;
    let rehearsed = take_back_run(
        &pool,
        &c.s,
        c.alice,
        strings(&done["undo"]["claim_ids"]),
        strings(&done["undo"]["workflow_ids"]),
        true,
    )
    .await
    .expect("rehearsal");
    assert_eq!(image(&pool).await, shared, "a rehearsal changes nothing");
    assert_eq!(audits(&pool, "workflow.returned_from_team").await.len(), 0);

    // The undo the share answered with.
    let back = take_back(
        &pool,
        &c.s,
        c.alice,
        strings(&done["undo"]["claim_ids"]),
        strings(&done["undo"]["workflow_ids"]),
    )
    .await
    .expect("undo");
    for row in rows {
        assert_eq!(outcome_of(&back, row), "returned", "{back}");
    }
    assert_eq!(rehearsed["dry_run"], true, "{rehearsed}");
    assert_eq!(back["dry_run"], false, "{back}");
    assert_eq!(rehearsed["workflows"], back["workflows"], "{rehearsed}");
    assert_eq!(back["unreadable_parts_left_out"], false, "{back}");
    assert_eq!(pairs(&pool, &rows, &plan).await, only(c.home));
    assert_eq!(pairs(&pool, &rows, &atoms).await, only(c.home));
    assert_eq!(finds(&pool, &c.s, c.bob, name).await, 0);
    assert_eq!(audits(&pool, "workflow.returned_from_team").await.len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn sharing_the_plans_claims_moves_the_row_once_the_plan_is_whole(pool: PgPool) {
    let c = cast(&pool, "wfi").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfi-by-claims", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    let (last, most) = plan.split_last().expect("claims");

    let some = Share {
        claims: most,
        workflow: None,
        group: c.team,
        dry_run: false,
    };
    let part = share(&pool, &c.s, c.alice, some).await.expect("part");
    assert_eq!(outcome_of(&part, wf), "refused_plan_behind", "{part}");
    assert_eq!(
        uuids(&part["workflows"][0]["claims_behind"]),
        BTreeSet::from([*last]),
        "{part}"
    );
    assert_eq!(
        row_owner(&pool, wf).await,
        c.home,
        "half a plan moves no row"
    );
    assert_eq!(part["undo"].get("workflow_ids"), None, "{part}");

    let rest = Share {
        claims: &[*last],
        workflow: None,
        group: c.team,
        dry_run: false,
    };
    let whole = share(&pool, &c.s, c.alice, rest).await.expect("rest");
    assert_eq!(outcome_of(&whole, wf), "shared", "{whole}");
    assert_eq!(pairs(&pool, &[wf], &plan).await, only(c.team));

    // Taking one claim back leaves the row: the plan is not home.
    let one = take_back(&pool, &c.s, c.alice, vec![last.to_string()], vec![])
        .await
        .expect("one claim back");
    assert_eq!(outcome_of(&one, wf), "refused_plan_behind", "{one}");
    assert_eq!(row_owner(&pool, wf).await, c.team);
    // Naming the workflow then asks for all of it, or nothing.
    let before = image(&pool).await;
    let err = take_back(
        &pool,
        &c.s,
        c.alice,
        vec![most[0].to_string()],
        vec![wf.to_string()],
    )
    .await
    .expect_err("the rest of the plan is still the team's");
    assert!(
        err.message.contains("rest of") || err.message.contains("whole plan"),
        "{err:?}"
    );
    assert_eq!(image(&pool).await, before);
    let all = take_back(
        &pool,
        &c.s,
        c.alice,
        most.iter().map(Uuid::to_string).collect(),
        vec![],
    )
    .await
    .expect("the rest back");
    assert_eq!(outcome_of(&all, wf), "returned", "{all}");
    assert_eq!(pairs(&pool, &[wf], &plan).await, only(c.home));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_row_left_behind_by_an_earlier_share_is_moved_by_sharing_the_workflow(pool: PgPool) {
    let c = cast(&pool, "wfl").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfl-left-behind", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    // The claims alone, by their own definer: what a share did before 524.
    let v = viewer(&pool, c.alice).await;
    let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
    share_claims_only(&mut conn, &plan, c.team).await;
    drop(conn);
    assert_eq!(row_owner(&pool, wf).await, c.home, "PRECONDITION: split");
    assert_eq!(finds(&pool, &c.s, c.bob, "wfl-left-behind").await, 0);

    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("completes the share");
    assert_eq!(done["changed"], true, "{done}");
    let moved: BTreeSet<Uuid> = done["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| r["claim_id"].as_str().expect("id").parse().expect("uuid"))
        .collect();
    let atoms = plan_claims(&pool, &[wf], true).await;
    assert_eq!(moved, atoms.iter().copied().collect(), "{done}");
    assert_eq!(outcome_of(&done, wf), "shared", "{done}");
    assert_eq!(pairs(&pool, &[wf], &plan).await, only(c.team));
    assert!(finds(&pool, &c.s, c.bob, "wfl-left-behind").await > 0);

    // Again: nothing to move, said so, nothing audited.
    let before = image(&pool).await;
    let again = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("again");
    assert_eq!(again["changed"], false, "{again}");
    assert_eq!(image(&pool).await, before);

    // Two generations, one with its claims in the team: neither row moves alone.
    let first = ingest(&pool, &c.s, c.alice, c.home, "wfl-generations", 0).await;
    let second = ingest(&pool, &c.s, c.alice, c.home, "wfl-generations", 1).await;
    let v = viewer(&pool, c.alice).await;
    let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
    share_claims_only(
        &mut conn,
        &plan_claims(&pool, &[first], false).await,
        c.team,
    )
    .await;
    let out = WorkflowRepository::share_rows_conn(&mut conn, &[first], c.team, "rows")
        .await
        .expect("an outcome");
    let said = |id: Uuid| {
        out.iter()
            .find(|r| r.workflow_id == id)
            .map(|r| r.outcome.as_str())
    };
    assert_eq!(said(first), Some("refused_generation_behind"), "{out:?}");
    assert_eq!(said(second), Some("refused_plan_behind"), "{out:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn what_may_not_move_is_refused_and_nothing_changes(pool: PgPool) {
    let c = cast(&pool, "wfr").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfr-refused", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;

    // The definer called directly, with every claim but one with the team.
    {
        let v = viewer(&pool, c.alice).await;
        let mut tx = c.s.scoped.begin_as(&v).await.expect("tx");
        share_claims_only(&mut tx, &plan[1..], c.team).await;
        let out = WorkflowRepository::share_rows_conn(&mut tx, &[wf], c.team, "row only")
            .await
            .expect("an outcome");
        assert_eq!(out[0].outcome, "refused_plan_behind", "{out:?}");
        assert_eq!(out[0].claims_behind, vec![plan[0]], "{out:?}");
        tx.rollback().await.expect("rollback");
    }

    // An operated agent of alice's, a writer of both groups: only that it is
    // no person stops it.
    let (crew, _) = fixture::seed_agent_with_group(&pool, "wfr-crew").await;
    add_member(&pool, c.home, crew, "writer").await;
    add_member(&pool, c.team, crew, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("conn");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, c.alice)
            .await
            .expect("link");
    }
    let before = image(&pool).await;
    {
        let v = viewer(&pool, crew).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let out = WorkflowRepository::share_rows_conn(&mut conn, &[wf], c.team, "agent")
            .await
            .expect("an outcome");
        assert_eq!(out[0].outcome, "refused_not_human", "{out:?}");
    }
    // Bob does not read it: it answers as a missing one.
    let missing = share_workflow(&pool, &c.s, c.bob, Uuid::new_v4(), c.team, false)
        .await
        .expect_err("missing");
    let unread = share_workflow(&pool, &c.s, c.bob, wf, c.team, false)
        .await
        .expect_err("unreadable");
    assert_eq!(missing.code, unread.code);
    assert_eq!(
        missing.message.split(' ').count(),
        unread.message.split(' ').count(),
        "{missing:?} / {unread:?}"
    );
    // A team alice only reads.
    let elsewhere = team(&pool, "wfr-elsewhere").await;
    add_member(&pool, elsewhere, c.alice, "reader").await;
    share_workflow(&pool, &c.s, c.alice, wf, elsewhere, false)
        .await
        .expect_err("not a writer there");
    {
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let out = WorkflowRepository::share_rows_conn(&mut conn, &[wf], elsewhere, "row")
            .await
            .expect("an outcome");
        assert_eq!(out[0].outcome, "refused_not_team_writer", "{out:?}");
    }
    // One target only.
    let both = Share {
        claims: &plan[..1],
        workflow: Some(wf),
        group: c.team,
        dry_run: false,
    };
    share(&pool, &c.s, c.alice, both)
        .await
        .expect_err("two targets");
    let err = share_claims_with_team(
        &c.s.server,
        &viewer(&pool, c.alice).await,
        ShareClaimsWithTeamParams {
            workflow_id: Some(wf.to_string()),
            selection: Some(SelectionParams {
                root: plan[0].to_string(),
                ..SelectionParams::default()
            }),
            dry_run: Some(false),
            group_id: c.team.to_string(),
            reason: "two".to_string(),
            ..ShareClaimsWithTeamParams::default()
        },
        Some(&token(c.alice)),
    )
    .await
    .expect_err("two targets");
    assert!(err.message.contains("only one of them"), "{err:?}");
    share_claims_with_team(
        &c.s.server,
        &viewer(&pool, c.alice).await,
        ShareClaimsWithTeamParams {
            workflow_id: Some(wf.to_string()),
            hull: Some(false),
            dry_run: Some(false),
            group_id: c.team.to_string(),
            reason: "no versions".to_string(),
            ..ShareClaimsWithTeamParams::default()
        },
        Some(&token(c.alice)),
    )
    .await
    .expect_err("a workflow moves with its step versions");
    assert_eq!(image(&pool).await, before, "nothing was changed");

    // An edge of it is sealed for alice's home group.
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(c.home)
    .execute(&pool)
    .await
    .expect("key epoch");
    let sealed: Uuid = sqlx::query_scalar(
        "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, encrypted_labels) \
         SELECT id, $2, 0, 'fully_private', ''::bytea FROM edges \
          WHERE source_id = $1 AND relationship = 'executes' LIMIT 1 RETURNING edge_id",
    )
    .bind(wf)
    .bind(c.home)
    .fetch_one(&pool)
    .await
    .expect("seal");
    {
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let out = WorkflowRepository::share_rows_conn(&mut conn, &[wf], c.team, "row")
            .await
            .expect("an outcome");
        assert_eq!(out[0].outcome, "refused_sealed_edge", "{out:?}");
    }
    sqlx::query("DELETE FROM edge_encryption WHERE edge_id = $1")
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("unseal");

    // A person linked to alice acts from her home group: only what they wrote.
    let (carol, _) = fixture::seed_agent_with_group(&pool, "wfr-carol").await;
    {
        let mut conn = pool.acquire().await.expect("conn");
        epigraph_db::AgentRepository::link_operator(&mut conn, carol, c.alice)
            .await
            .expect("link");
    }
    fixture::make_human_operator(&pool, carol).await;
    add_member(&pool, c.team, carol, "writer").await;
    let carols = ingest(&pool, &c.s, carol, c.home, "wfr-carols", 0).await;
    {
        let v = viewer(&pool, carol).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        for (row, want) in [(wf, "refused_not_author"), (carols, "refused_plan_behind")] {
            let out = WorkflowRepository::share_rows_conn(&mut conn, &[row], c.team, "row")
                .await
                .expect("an outcome");
            assert_eq!(out[0].outcome, want, "{out:?}");
        }
    }
    let before = image(&pool).await;

    // Somebody reads alice's home group and not the team.
    let (dora, _) = fixture::seed_agent_with_group(&pool, "wfr-dora").await;
    add_member(&pool, c.home, dora, "reader").await;
    share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect_err("dora would lose it");
    {
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let out = WorkflowRepository::share_rows_conn(&mut conn, &[wf], c.team, "row")
            .await
            .expect("an outcome");
        assert_eq!(out[0].outcome, "refused_share_readers_losing", "{out:?}");
    }
    assert_eq!(image(&pool).await, before, "nothing was changed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_a_teammate_built_on_is_not_taken_back(pool: PgPool) {
    let c = cast(&pool, "wfb").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfb-built-on", 0).await;
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    // Not bob's to take back.
    let before = image(&pool).await;
    take_back(&pool, &c.s, c.bob, vec![], vec![wf.to_string()])
        .await
        .expect_err("bob did not share it");
    // Bob's readable groups do not hold alice's home, and the share was hers.
    let answer = |o: &str| vec![(wf, o.to_string())];
    assert_eq!(
        return_rows(&pool, &c.s, c.bob, wf).await,
        answer("refused_not_own")
    );
    // The row does not go home ahead of its claims.
    assert_eq!(
        return_rows(&pool, &c.s, c.alice, wf).await,
        answer("refused_plan_behind")
    );
    assert_eq!(image(&pool).await, before);
    // A teammate's outcome report is a record the share did not list.
    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, reporter_id, success, outcome_details, result) \
         VALUES ($1, $2, true, 'it worked', '{}'::jsonb) RETURNING id",
    )
    .bind(wf)
    .bind(c.bob)
    .fetch_one(&pool)
    .await
    .expect("report");
    assert_eq!(
        return_rows(&pool, &c.s, c.alice, wf).await,
        answer("refused_records_since")
    );
    sqlx::query("DELETE FROM workflow_outcome_reports WHERE id = $1")
        .bind(report)
        .execute(&pool)
        .await
        .expect("no report");
    assert_eq!(image(&pool).await, before);

    // Past the undo window, bob would lose the row.
    {
        sqlx::query("UPDATE share_settings SET undo_window = interval '0'")
            .execute(&pool)
            .await
            .expect("no window");
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let out = WorkflowRepository::return_rows_conn(&mut conn, &[wf], "too late")
            .await
            .expect("an outcome");
        assert_eq!(out[0].outcome, "refused_readers_losing", "{out:?}");
        sqlx::query("UPDATE share_settings SET undo_window = interval '48 hours'")
            .execute(&pool)
            .await
            .expect("the window again");
    }
    assert_eq!(image(&pool).await, before);

    add_step(&pool, &c.s, c.bob, "wfb-built-on", "bob's own step")
        .await
        .expect("a teammate with write access adds a step");
    let plan = plan_claims(&pool, &[wf], false).await;
    assert_eq!(
        pairs(&pool, &[wf], &plan).await,
        only(c.team),
        "still one group"
    );

    let before = image(&pool).await;
    take_back(
        &pool,
        &c.s,
        c.alice,
        strings(&done["undo"]["claim_ids"]),
        strings(&done["undo"]["workflow_ids"]),
    )
    .await
    .expect_err("built on");
    assert_eq!(image(&pool).await, before, "nothing was changed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_teammates_generation_keeps_the_row_with_the_team(pool: PgPool) {
    let c = cast(&pool, "wfg").await;
    let undo = |done: &Value| {
        (
            strings(&done["undo"]["claim_ids"]),
            strings(&done["undo"]["workflow_ids"]),
        )
    };
    let grown = ingest(&pool, &c.s, c.alice, c.home, "wfg-generation", 0).await;
    let done = share_workflow(&pool, &c.s, c.alice, grown, c.team, false)
        .await
        .expect("share");
    // Its atoms went along, so the generation reuses the one it repeats.
    let atoms = plan_claims(&pool, &[grown], true).await;
    let next = ingest(&pool, &c.s, c.bob, c.team, "wfg-generation", 1).await;
    let reused = plan_claims(&pool, &[next], true).await;
    assert!(
        reused.iter().any(|a| atoms.contains(a)),
        "{atoms:?} {reused:?}"
    );
    let before = image(&pool).await;
    let (claims, rows) = undo(&done);
    let err = take_back(&pool, &c.s, c.alice, claims, rows)
        .await
        .expect_err("a generation was added");
    assert!(err.message.contains("built on"), "{err:?}");
    // Bob's generation is itself answered as built on, not as somebody else's.
    {
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let out = WorkflowRepository::return_rows_conn(&mut conn, &[grown], "back")
            .await
            .expect("an outcome");
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(
            out.iter().all(|r| r.outcome == "refused_built_on"),
            "{out:?}"
        );
    }
    assert_eq!(image(&pool).await, before);
}

/// An atom goes with the workflow only when nothing else uses it: another
/// workflow, a claim outside the plan and a paper each keep theirs, until the
/// use ends. One that may not move stays too. All are listed, and none holds
/// the workflow back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_atom_used_elsewhere_or_not_shareable_stays_and_is_listed(pool: PgPool) {
    let c = cast(&pool, "wfa").await;
    let name = "wfa-atoms";
    // Five generations: one atom each, and one that all of them run.
    let mut rows = Vec::new();
    for generation in 0..5 {
        rows.push(ingest(&pool, &c.s, c.alice, c.home, name, generation).await);
    }
    let atoms = plan_claims(&pool, &rows, true).await;
    assert_eq!(atoms.len(), 6, "PRECONDITION: {atoms:?}");
    let plan = plan_claims(&pool, &rows, false).await;
    let other = ingest(&pool, &c.s, c.alice, c.home, "wfa-other", 0).await;
    let outside = plan_claims(&pool, &[other], false).await[0];
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title) VALUES ('10.5555/wfa', 'A paper') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("paper");
    let link = |from: Uuid, kind: &'static str, rel: &'static str, to: Uuid, ended: bool| {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                valid_from, valid_to) \
             VALUES ($1, $2, $3, 'claim', $4, now() - interval '2 days', \
                     CASE WHEN $5 THEN now() - interval '1 day' END)",
        )
        .bind(from)
        .bind(kind)
        .bind(to)
        .bind(rel)
        .bind(ended)
        .execute(&pool)
    };
    link(other, "workflow", "executes", atoms[0], false)
        .await
        .expect("another workflow");
    link(outside, "claim", "decomposes_to", atoms[1], false)
        .await
        .expect("a claim outside the plan");
    link(paper, "paper", "asserts", atoms[2], false)
        .await
        .expect("a paper");
    // No use: a link that ended, and one that is not part of any structure.
    link(other, "workflow", "executes", atoms[3], true)
        .await
        .expect("an ended link");
    link(outside, "claim", "supports", atoms[4], false)
        .await
        .expect("a mention");
    // One of a group the caller may not share from.
    let (_, third) = fixture::seed_agent_with_group(&pool, "wfa-third").await;
    add_member(&pool, third, c.alice, "reader").await;
    past_the_triggers(
        &pool,
        "UPDATE claims SET owner_group_id = $1 WHERE id = $2",
        third,
        atoms[5],
    )
    .await;

    let stay = BTreeSet::from([atoms[0], atoms[1], atoms[2], atoms[5]]);
    let dry = share_workflow(&pool, &c.s, c.alice, rows[0], c.team, true)
        .await
        .expect("dry run");
    let done = share_workflow(&pool, &c.s, c.alice, rows[0], c.team, false)
        .await
        .expect("share");
    for said in [&dry, &done] {
        assert_eq!(
            uuids(&said["plan"]["workflow"]["operation_atoms_left"]),
            stay,
            "{said}"
        );
    }
    for row in &rows {
        assert_eq!(outcome_of(&done, *row), "shared", "{done}");
    }
    assert_eq!(pairs(&pool, &[], &plan).await, only(c.team));
    assert_eq!(pairs(&pool, &[], &atoms[3..5]).await, only(c.team));
    assert_eq!(pairs(&pool, &[], &atoms[..3]).await, only(c.home));
    assert_eq!(pairs(&pool, &[], &atoms[5..]).await, only(third));
}

/// What a link says about who drew it: a tool's edge is signed by the server,
/// and one written where no signing key is configured by nobody. Either keeps
/// the row with the team, whoever drew it; one signed by an agent that reads
/// the home group does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_the_home_group_did_not_sign_keeps_the_row_with_the_team(pool: PgPool) {
    let c = cast(&pool, "wfl").await;

    // The sharer's own step, added through the tool.
    let grown = ingest(&pool, &c.s, c.alice, c.home, "wfl-own-step", 0).await;
    let done = share_workflow(&pool, &c.s, c.alice, grown, c.team, false)
        .await
        .expect("share");
    add_step(&pool, &c.s, c.alice, "wfl-own-step", "a step of her own")
        .await
        .expect("add_step");
    let before = image(&pool).await;
    let err = take_back(
        &pool,
        &c.s,
        c.alice,
        strings(&done["undo"]["claim_ids"]),
        strings(&done["undo"]["workflow_ids"]),
    )
    .await
    .expect_err("a step was added");
    assert!(err.message.contains("built on"), "{err:?}");
    // The plan claims it is linked to refuse first; the row says the same.
    let row = return_rows(&pool, &c.s, c.alice, grown).await;
    assert_eq!(row, vec![(grown, "refused_built_on".to_string())]);
    assert_eq!(image(&pool).await, before);

    // The same link, by its signer.
    let bystander = fixture::seed_human_operator(&pool, "wfl-bystander").await.0;
    for (name, signer, back) in [
        ("wfl-unsigned", None, false),
        ("wfl-signed-elsewhere", Some(bystander), false),
        ("wfl-signed-at-home", Some(c.alice), true),
    ] {
        let linked = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
        let done = share_workflow(&pool, &c.s, c.alice, linked, c.team, false)
            .await
            .expect("share");
        let note = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                                 owner_group_id) \
             VALUES ($1, 'a note on ' || $4, sha256($1::text::bytea), 0.7, $2, 'group', $3)",
        )
        .bind(note)
        .bind(c.bob)
        .bind(c.team)
        .bind(name)
        .execute(&pool)
        .await
        .expect("note");
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                signer_id, signature) \
             VALUES ($1, 'claim', $2, 'workflow', 'relates_to', $3, \
                     CASE WHEN $3::uuid IS NULL THEN NULL \
                          ELSE decode(repeat('ab', 64), 'hex') END)",
        )
        .bind(note)
        .bind(linked)
        .bind(signer)
        .execute(&pool)
        .await
        .expect("link");
        let before = image(&pool).await;
        let out = take_back(
            &pool,
            &c.s,
            c.alice,
            strings(&done["undo"]["claim_ids"]),
            strings(&done["undo"]["workflow_ids"]),
        )
        .await;
        if back {
            out.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(row_owner(&pool, linked).await, c.home, "{name}");
        } else {
            let err = out.expect_err(name);
            assert!(
                err.message.contains("built on") && err.message.contains("you included"),
                "{name}: {err:?}"
            );
            assert_eq!(image(&pool).await, before, "{name}");
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_cannot_write_the_share_events(pool: PgPool) {
    let c = cast(&pool, "wfa").await;
    let wf = Uuid::new_v4();
    let v = viewer(&pool, c.alice).await;
    let insert = "INSERT INTO security_events (event_type, agent_id, success, details) \
                  VALUES ($1, $2, true, jsonb_build_object('workflow_ids', jsonb_build_array($3::text)))";
    for event in [
        "workflow.shared_with_team",
        "workflow.returned_from_team",
        "workflow.publicized",
        " Workflow.Shared_With_Team",
    ] {
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let err = sqlx::query(insert)
            .bind(event)
            .bind(c.alice)
            .bind(wf)
            .execute(&mut *conn)
            .await
            .expect_err(event);
        assert!(err.to_string().contains("row-level security"), "{err}");
    }
    // CONTROL: the same session writes another event.
    let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
    sqlx::query(insert)
        .bind("workflow.looked_at")
        .bind(c.alice)
        .bind(wf)
        .execute(&mut *conn)
        .await
        .expect("control");
}

/// `add_step` against the same plan while the share holds it: the step waits
/// for the rows, then joins the plan where the plan is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_added_during_the_share_lands_with_the_plan(pool: PgPool) {
    let c = cast(&pool, "wfc").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfc-meanwhile", 0).await;
    let v = viewer(&pool, c.alice).await;
    let mut tx = c.s.scoped.begin_as(&v).await.expect("tx");
    let done = epigraph_engine::visibility_act::act(
        &mut tx,
        &v,
        epigraph_engine::visibility_act::WideningAct::ShareWithTeam {
            group_id: c.team,
            hull: true,
        },
        &epigraph_engine::visibility_act::ActTarget::Workflow(wf),
        "the team runs this plan",
        false,
    )
    .await
    .expect("share");
    assert!(done.changed(), "PRECONDITION");
    let step = add_step(&pool, &c.s, c.alice, "wfc-meanwhile", "a late step");
    tokio::pin!(step);
    let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut step).await;
    assert!(early.is_err(), "the step waits for the share: {early:?}");
    tx.commit().await.expect("commit");
    step.await.expect("add_step after the share");
    let plan = plan_claims(&pool, &[wf], false).await;
    assert_eq!(
        pairs(&pool, &[wf], &plan).await,
        only(c.team),
        "no step is left behind"
    );
}

/// A plan edit holds the row, then takes the claims. A share that starts
/// meanwhile waits for the row before it holds any claim, so the edit goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_waits_for_the_row_before_it_holds_a_claim(pool: PgPool) {
    let c = cast(&pool, "wfo").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfo-order", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    for by_id in [false, true] {
        let mut edit = pool.begin().await.expect("edit");
        sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
            .bind(wf)
            .execute(&mut *edit)
            .await
            .expect("the row");
        let p = Share {
            claims: if by_id { &plan } else { &[] },
            workflow: (!by_id).then_some(wf),
            group: c.team,
            dry_run: true,
        };
        let sharing = share(&pool, &c.s, c.alice, p);
        tokio::pin!(sharing);
        let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut sharing).await;
        assert!(early.is_err(), "the share waits for the row: {early:?}");
        sqlx::query("SELECT id FROM claims WHERE id = ANY($1) FOR UPDATE NOWAIT")
            .bind(&plan)
            .execute(&mut *edit)
            .await
            .expect("no claim is held by the waiting share");
        edit.rollback().await.expect("rollback");
        let done = sharing.await.expect("then it goes on");
        assert_eq!(outcome_of(&done["plan"]["effects"], wf), "shared", "{done}");
    }
}

/// The backends of this database waiting for a lock another one holds, or asleep
/// between two looks at a row (migration 545).
async fn waiting(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity \
          WHERE datname = current_database() \
            AND (cardinality(pg_blocking_pids(pid)) > 0 OR wait_event = 'PgSleep')",
    )
    .fetch_one(pool)
    .await
    .expect("read pg_stat_activity")
}

/// Drive `act` until it waits for a lock.
async fn until_it_waits<T: std::fmt::Debug>(
    pool: &PgPool,
    act: &mut std::pin::Pin<&mut impl std::future::Future<Output = T>>,
) {
    for _ in 0..300 {
        let slice = std::time::Duration::from_millis(100);
        if let Ok(done) = tokio::time::timeout(slice, &mut *act).await {
            panic!("it ended without waiting: {done:?}");
        }
        if waiting(pool).await > 0 {
            return;
        }
    }
    panic!("it neither waited nor ended");
}

/// Two shares from one home group. The first holds the group's share lock, as
/// one by claim ids does before it asks for the workflow's rows. The second
/// names the workflow: it waits for the group and holds no row meanwhile, so
/// the first gets the rows. (Rows first, each would hold what the other wants.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_of_a_workflow_waits_for_its_home_group_before_it_holds_a_row(pool: PgPool) {
    let c = cast(&pool, "wfh").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfh-group-first", 0).await;
    let v = viewer(&pool, c.alice).await;
    for dry_run in [true, false] {
        let mut first = c.s.scoped.begin_as(&v).await.expect("tx");
        epigraph_db::ClaimRepository::lock_share_home_group_conn(&mut first)
            .await
            .expect("the group's lock");
        let second = share_workflow(&pool, &c.s, c.alice, wf, c.team, dry_run);
        tokio::pin!(second);
        until_it_waits(&pool, &mut second).await;
        sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(wf)
            .execute(&mut *first)
            .await
            .expect("the waiting share holds no row");
        first.commit().await.expect("commit");
        let done = second.await.expect("then it goes on");
        assert_eq!(done["changed"], !dry_run, "{done}");
    }
    assert_eq!(row_owner(&pool, wf).await, c.team);
}

/// A share that concerns two workflows locks their rows in one id order,
/// whichever of them it names: while it waits for the lower one it does not
/// hold the higher one, so an edit that takes both in id order goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_locks_the_workflows_it_concerns_in_one_id_order(pool: PgPool) {
    let c = cast(&pool, "wfi").await;
    let mut both = Vec::new();
    for name in ["wfi-one", "wfi-other"] {
        both.push(ingest(&pool, &c.s, c.alice, c.home, name, 0).await);
    }
    both.sort();
    let (low, high) = (both[0], both[1]);
    // The lower plan runs the higher one's steps too.
    let steps = plan_claims(&pool, &[high], false).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT $1, 'workflow', x, 'claim', 'executes' FROM unnest($2::uuid[]) x",
    )
    .bind(low)
    .bind(&steps)
    .execute(&pool)
    .await
    .expect("a step in both plans");

    let mut edit = pool.begin().await.expect("edit");
    let hold = "SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE NOWAIT";
    sqlx::query(hold)
        .bind(low)
        .execute(&mut *edit)
        .await
        .expect("the lower row");
    let sharing = share_workflow(&pool, &c.s, c.alice, high, c.team, false);
    tokio::pin!(sharing);
    until_it_waits(&pool, &mut sharing).await;
    sqlx::query(hold)
        .bind(high)
        .execute(&mut *edit)
        .await
        .expect("the waiting share does not hold the higher row");
    edit.commit().await.expect("commit");
    let done = sharing.await.expect("then it goes on");
    assert_eq!(outcome_of(&done, high), "shared", "{done}");
    assert_eq!(outcome_of(&done, low), "refused_plan_behind", "{done}");
}

/// Evolve the operation atom `atom` as alice. The new version.
async fn evolve_atom(pool: &PgPool, c: &Cast, atom: Uuid, text: &str) -> Uuid {
    tools::evolve_step::evolve_step(
        &c.s.server,
        &viewer(pool, c.alice).await,
        EvolveStepParams {
            parent_id: atom.to_string(),
            canonical_name: None,
            step_index: None,
            step_lineage_id: String::new(),
            content: text.to_string(),
            edge_type: "supersedes".to_string(),
            rationale: Some("refined".to_string()),
            level: Some(3),
        },
        Some(&token(c.alice)),
    )
    .await
    .expect("evolve the atom");
    sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(text)
        .fetch_one(pool)
        .await
        .expect("the new version")
}

/// `workflow` executes `claim`, by a link nobody signed.
async fn executes(pool: &PgPool, workflow: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(workflow)
    .bind(claim)
    .execute(pool)
    .await
    .expect("executes");
}

/// A version of an atom is judged as the atom is: one that another workflow
/// executes stays and is listed, a version only this workflow has goes along,
/// and a use the caller cannot read is not told of.
#[sqlx::test(migrations = "../../migrations")]
async fn a_version_of_an_atom_that_is_used_elsewhere_stays_and_is_listed(pool: PgPool) {
    let c = cast(&pool, "wfv").await;
    let dave = fixture::seed_human_operator(&pool, "wfv-dave").await;
    // `used`: by a workflow of alice's own, by one she cannot read, and by one
    // of her own that uses the OLD version, while the shared one runs the new.
    for case in ["mine", "hidden", "old"] {
        let name = format!("wfv-{case}");
        let wf = ingest(&pool, &c.s, c.alice, c.home, &name, 0).await;
        let (who, group) = if case == "hidden" {
            dave
        } else {
            (c.alice, c.home)
        };
        let other = ingest(&pool, &c.s, who, group, &format!("{name}-other"), 0).await;
        let atoms = plan_claims(&pool, &[wf], true).await;
        assert_eq!(atoms.len(), 2, "PRECONDITION: {atoms:?}");
        let next = evolve_atom(&pool, &c, atoms[0], &format!("{name}: the next version")).await;
        let last = evolve_atom(&pool, &c, next, &format!("{name}: the one after")).await;
        let free = evolve_atom(&pool, &c, atoms[1], &format!("{name}: nobody else's")).await;
        let used = if case == "old" { atoms[0] } else { last };
        executes(&pool, other, used).await;
        if case == "old" {
            executes(&pool, wf, last).await;
        }
        let of_the_atom = [atoms[0], next, last, atoms[1], free];
        let (left, go): (Vec<Uuid>, Vec<Uuid>) = of_the_atom
            .into_iter()
            .partition(|id| case != "hidden" && *id == used);

        let dry = share_workflow(&pool, &c.s, c.alice, wf, c.team, true)
            .await
            .expect("dry run");
        let audited = audits(&pool, "claim.shared_with_team").await.len();
        let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
            .await
            .expect("share");
        for said in [&dry, &done] {
            assert_eq!(
                uuids(&said["plan"]["workflow"]["operation_atoms_left"]),
                left.iter().copied().collect(),
                "{case}: {said}"
            );
            let planned = said["plan"]["claims"].to_string();
            for id in &go {
                assert!(planned.contains(&id.to_string()), "{case} {id}: {said}");
            }
            for id in &left {
                assert!(!planned.contains(&id.to_string()), "{case} {id}: {said}");
            }
            if case == "hidden" {
                let said = said.to_string();
                assert!(!said.contains(&other.to_string()), "{said}");
                assert!(!said.contains(&group.to_string()), "{said}");
            }
        }
        assert_eq!(pairs(&pool, &[], &go).await, only(c.team), "{case}");
        if !left.is_empty() {
            assert_eq!(pairs(&pool, &[], &left).await, only(c.home), "{case}");
        }
        assert_eq!(outcome_of(&done, wf), "shared", "{case}: {done}");
        // One act, one audit row, and each revision with the claim it is of.
        assert_eq!(
            audits(&pool, "claim.shared_with_team").await.len(),
            audited + 1,
            "{case}"
        );
        let of = done["results"]
            .as_array()
            .expect("results")
            .iter()
            .find(|r| r["claim_id"] == free.to_string())
            .expect("the free version");
        assert_eq!(of["revision_of"], atoms[1].to_string(), "{case}: {done}");

        assert_eq!(done["undo"], dry["plan"]["effects"]["undo"], "{case}");
        let back = take_back(
            &pool,
            &c.s,
            c.alice,
            strings(&done["undo"]["claim_ids"]),
            strings(&done["undo"]["workflow_ids"]),
        )
        .await
        .expect("undo");
        assert_eq!(outcome_of(&back, wf), "returned", "{case}: {back}");
        assert_eq!(pairs(&pool, &[wf], &of_the_atom).await, only(c.home));
    }
}

/// A share that only completes the rows answers with an undo that works as it
/// is given: it names the plan's claims, which went to the team before.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_of_a_share_of_rows_alone_names_the_plan(pool: PgPool) {
    let c = cast(&pool, "wfu").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfu-rows-alone", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    let atoms = plan_claims(&pool, &[wf], true).await;
    {
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        share_claims_only(&mut conn, &[&plan[..], &atoms[..]].concat(), c.team).await;
    }
    let dry = share_workflow(&pool, &c.s, c.alice, wf, c.team, true)
        .await
        .expect("dry run");
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    assert_eq!(done["results"], serde_json::json!([]), "PRECONDITION");
    assert_eq!(done["undo"], dry["plan"]["effects"]["undo"]);
    assert_eq!(
        uuids(&done["undo"]["claim_ids"]),
        plan.iter().copied().collect(),
        "the plan, and not the atoms: {done}"
    );
    let back = take_back(
        &pool,
        &c.s,
        c.alice,
        strings(&done["undo"]["claim_ids"]),
        strings(&done["undo"]["workflow_ids"]),
    )
    .await
    .expect("the undo as given");
    assert_eq!(outcome_of(&back, wf), "returned", "{back}");
    assert_eq!(pairs(&pool, &[wf], &plan).await, only(c.home));
}

/// An atom that may not go home does not keep the workflow: the refusal says
/// that it can be left out, and names no other claim as one that can.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_undo_says_that_an_atom_can_be_left_out(pool: PgPool) {
    let c = cast(&pool, "wfn").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfn-atom", 0).await;
    let atoms = plan_claims(&pool, &[wf], true).await;
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    let bobs = ingest(&pool, &c.s, c.bob, c.team, "wfn-bobs", 0).await;
    let bob_signs = "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                        relationship, signer_id, signature) \
                     VALUES ($1, 'workflow', $2, 'claim', 'executes', $3, \
                             decode(repeat('ab', 64), 'hex'))";
    sqlx::query(bob_signs)
        .bind(bobs)
        .bind(atoms[0])
        .bind(c.bob)
        .execute(&pool)
        .await
        .expect("bob's workflow uses the atom");
    let mut claims = strings(&done["undo"]["claim_ids"]);
    let rows = strings(&done["undo"]["workflow_ids"]);
    let before = image(&pool).await;
    let err = take_back(&pool, &c.s, c.alice, claims.clone(), rows.clone())
        .await
        .expect_err("the atom was built on");
    let hint = format!("leave {} out of claim_ids", atoms[0]);
    assert!(err.message.contains(&hint), "{err:?}");
    assert_eq!(image(&pool).await, before, "nothing was changed");
    claims.retain(|id| *id != atoms[0].to_string());
    let back = take_back(&pool, &c.s, c.alice, claims, rows)
        .await
        .expect("without the atom");
    assert_eq!(outcome_of(&back, wf), "returned", "{back}");
    assert_eq!(pairs(&pool, &[], &atoms[..1]).await, only(c.team));

    // CONTROL: a step that was built on is no atom, and nothing is offered.
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share again");
    let step = plan_claims(&pool, &[wf], false).await[0];
    sqlx::query(bob_signs)
        .bind(bobs)
        .bind(step)
        .bind(c.bob)
        .execute(&pool)
        .await
        .expect("bob's workflow uses a step");
    let err = take_back(
        &pool,
        &c.s,
        c.alice,
        strings(&done["undo"]["claim_ids"]),
        strings(&done["undo"]["workflow_ids"]),
    )
    .await
    .expect_err("the step was built on");
    assert!(err.message.contains(&step.to_string()), "{err:?}");
    assert!(!err.message.contains("out of claim_ids"), "{err:?}");
}

/// The rows' links are compared with the list the share made, whenever the
/// transaction that wrote one began. A link the sharer cannot read is not in
/// the list, which the sharer can read, and counts by its time.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_the_share_did_not_list_refuses_the_undo(pool: PgPool) {
    let c = cast(&pool, "wfg").await;
    let (_, elsewhere) = fixture::seed_agent_with_group(&pool, "wfg-elsewhere").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfg-links", 0).await;
    let note = |group: Uuid| {
        sqlx::query_scalar::<_, Uuid>(
            "WITH n AS (SELECT gen_random_uuid() AS id) \
             INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                                 owner_group_id) \
             SELECT id, 'a note ' || id, sha256(id::text::bytea), 0.7, $1, 'group', $2 FROM n \
             RETURNING id",
        )
        .bind(c.bob)
        .bind(group)
        .fetch_one(&pool)
    };
    let link = "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                VALUES ($1, 'claim', $2, 'workflow', 'relates_to') RETURNING id";
    // Two links from before: one alice reads, one she does not.
    let (ours, theirs) = (
        note(c.home).await.expect("note"),
        note(elsewhere).await.expect("note"),
    );
    let mut early = Vec::new();
    for from in [ours, theirs] {
        let id: Uuid = sqlx::query_scalar(link)
            .bind(from)
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("an earlier link");
        early.push(id);
    }

    let late_note = note(c.team).await.expect("note");
    let mut late = pool.begin().await.expect("tx");
    sqlx::query("SELECT now()")
        .execute(&mut *late)
        .await
        .expect("begun");
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    let logged = audits(&pool, "workflow.shared_with_team").await;
    let listed = uuids(&logged[0].1["link_ids"]);
    assert!(listed.contains(&early[0]), "{logged:?}");
    assert!(!listed.contains(&early[1]), "not hers to read: {logged:?}");
    let executed: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1")
        .bind(wf)
        .fetch_all(&pool)
        .await
        .expect("edges");
    assert!(
        !executed.is_empty() && executed.iter().all(|e| listed.contains(e)),
        "{logged:?}"
    );

    let since: Uuid = sqlx::query_scalar(link)
        .bind(late_note)
        .bind(wf)
        .fetch_one(&mut *late)
        .await
        .expect("a link");
    late.commit().await.expect("commit");
    let undo = || {
        take_back(
            &pool,
            &c.s,
            c.alice,
            strings(&done["undo"]["claim_ids"]),
            strings(&done["undo"]["workflow_ids"]),
        )
    };
    let before = image(&pool).await;
    let err = undo().await.expect_err("a link was added");
    assert!(err.message.contains("built on"), "{err:?}");
    assert_eq!(image(&pool).await, before, "nothing was changed");
    let delete = "DELETE FROM edges WHERE id = $1";
    sqlx::query(delete)
        .bind(since)
        .execute(&pool)
        .await
        .expect("delete");

    // A share without the list cannot tell.
    let share_event: Uuid = sqlx::query_scalar(
        "SELECT id FROM security_events WHERE event_type = 'workflow.shared_with_team'",
    )
    .fetch_one(&pool)
    .await
    .expect("event");
    let swap = "UPDATE security_events SET details = \
                  CASE WHEN details ? 'link_ids' \
                       THEN (details - 'link_ids') || jsonb_build_object('kept', details -> 'link_ids') \
                       ELSE (details - 'kept') || jsonb_build_object('link_ids', details -> 'kept') \
                  END WHERE id = $1 AND $2 IS NOT NULL";
    past_the_triggers(&pool, swap, share_event, wf).await;
    let err = undo().await.expect_err("an unlisted share");
    assert!(err.message.contains("did not list"), "{err:?}");
    past_the_triggers(&pool, swap, share_event, wf).await;

    // CONTROL: the two earlier links, listed or not, keep nothing.
    let back = undo().await.expect("undo");
    assert_eq!(outcome_of(&back, wf), "returned", "{back}");
}

/// The home group's lock comes before the rows also when no claim is left to
/// move: the plan is the team's and only the row is at home.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_of_rows_alone_waits_for_its_home_group_before_it_holds_one(pool: PgPool) {
    let c = cast(&pool, "wfm").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfm-rows-alone", 0).await;
    let all = [
        plan_claims(&pool, &[wf], false).await,
        plan_claims(&pool, &[wf], true).await,
    ]
    .concat();
    let v = viewer(&pool, c.alice).await;
    {
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        share_claims_only(&mut conn, &all, c.team).await;
    }
    let mut first = c.s.scoped.begin_as(&v).await.expect("tx");
    epigraph_db::ClaimRepository::lock_share_home_group_conn(&mut first)
        .await
        .expect("the group's lock");
    let second = share_workflow(&pool, &c.s, c.alice, wf, c.team, false);
    tokio::pin!(second);
    until_it_waits(&pool, &mut second).await;
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(wf)
        .execute(&mut *first)
        .await
        .expect("the waiting share holds no row");
    first.commit().await.expect("commit");
    let done = second.await.expect("then it goes on");
    assert_eq!(outcome_of(&done, wf), "shared", "{done}");
}

/// Links to the workflow's row and to a claim of its plan, open when it is taken back
/// and landed while that waits (it waits for the row first), do not refuse it: the
/// workflow goes home and the links are the teammate's no longer. The dry run answers
/// the same, and the next request, which finds the links, is refused. Mutation: read
/// the links after the plan rows are locked.
#[sqlx::test(migrations = "../../migrations")]
async fn links_that_land_while_a_workflow_is_taken_back_do_not_refuse_it(pool: PgPool) {
    let c = cast(&pool, "wfq").await;
    for (name, dry) in [("wfq-act", false), ("wfq-dry-run", true)] {
        let wf = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
        let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
            .await
            .expect("share");
        let undo = || {
            (
                strings(&done["undo"]["claim_ids"]),
                strings(&done["undo"]["workflow_ids"]),
            )
        };
        let step = plan_claims(&pool, &[wf], false).await[0];
        let note = fixture::seed_group_claim(&pool, c.bob, c.team, &format!("on {name}")).await;
        let mut writer = pool.begin().await.expect("begin");
        let mut links = Vec::new();
        for (end, ty) in [(wf, "workflow"), (step, "claim")] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, signer_id, signature) \
                 VALUES ($1, 'claim', $2, $3, 'relates_to', $4, \
                         decode(repeat('ab', 64), 'hex')) RETURNING id",
            )
            .bind(note)
            .bind(end)
            .bind(ty)
            .bind(c.bob)
            .fetch_one(&mut *writer)
            .await
            .expect("link");
            links.push(id);
        }
        {
            let (claims, rows) = undo();
            let back = take_back_run(&pool, &c.s, c.alice, claims, rows, dry);
            tokio::pin!(back);
            until_it_waits(&pool, &mut back).await;
            writer.commit().await.expect("commit");
            let said = back.await.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(outcome_of(&said, wf), "returned", "{name}: {said}");
        }
        let reads = |agent: Uuid| {
            let (pool, s, links) = (&pool, &c.s, &links);
            async move {
                let v = viewer(pool, agent).await;
                let mut conn = s.scoped.acquire_as(&v).await.expect("conn");
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM edges WHERE id = ANY($1)")
                    .bind(links)
                    .fetch_one(&mut *conn)
                    .await
                    .expect("links")
            }
        };
        if dry {
            assert_eq!(row_owner(&pool, wf).await, c.team);
            let (claims, rows) = undo();
            let err = take_back(&pool, &c.s, c.alice, claims, rows)
                .await
                .expect_err("a later request finds the links");
            assert!(err.message.contains("built on"), "{err:?}");
            assert_eq!(reads(c.bob).await, 2);
        } else {
            assert_eq!(row_owner(&pool, wf).await, c.home);
            assert_eq!(reads(c.bob).await, 0);
            assert_eq!(reads(c.alice).await, 2, "she reads both groups");
        }
    }
}

/// A teammate's step that waited while the workflow was taken back is told
/// that there is no such workflow, as for any the caller does not read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_teammates_step_during_the_take_back_finds_no_workflow(pool: PgPool) {
    let c = cast(&pool, "wfj").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfj-take-back", 0).await;
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    let v = viewer(&pool, c.alice).await;
    let mut tx = c.s.scoped.begin_as(&v).await.expect("tx");
    let claims: Vec<Uuid> = uuids(&done["undo"]["claim_ids"]).into_iter().collect();
    epigraph_engine::visibility_act::narrow_claims(
        &mut tx,
        &v,
        &claims,
        epigraph_db::NarrowTo::Private,
        epigraph_db::NarrowRun::Act {
            reason: "shared by mistake",
        },
        true,
        &[wf],
    )
    .await
    .expect("take back");
    let step = add_step(&pool, &c.s, c.bob, "wfj-take-back", "a late step");
    tokio::pin!(step);
    until_it_waits(&pool, &mut step).await;
    tx.commit().await.expect("commit");
    let err = step.await.expect_err("bob no longer reads the workflow");
    assert!(!err.message.contains("phase"), "{err:?}");
    let missing = add_step(&pool, &c.s, c.bob, "wfj-no-such-workflow", "a step")
        .await
        .expect_err("no such workflow");
    assert_eq!(
        err.message.replace("wfj-take-back", "NAME"),
        missing.message.replace("wfj-no-such-workflow", "NAME")
    );
    let plan = plan_claims(&pool, &[wf], false).await;
    assert!(
        plan.iter().all(|id| claims.contains(id)),
        "nothing was written"
    );
}

/// `ingest_workflow` of [`extraction`] that declares no tenancy.
async fn extend(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    canonical: &str,
    generation: u32,
) -> Result<Uuid, McpError> {
    tools::workflow_ingest::ingest_workflow(
        &s.server,
        &viewer(pool, agent).await,
        IngestWorkflowParams {
            extraction: extraction(canonical, generation),
            tenancy: None,
            embed: Some(false),
            force_new: None,
        },
        Some(&token(agent)),
    )
    .await
    .map(|out| parse_uuid_field(&first_text(&out), "workflow_id"))
}

/// The group of every generation of `canonical`, in order.
async fn generation_owners(pool: &PgPool, canonical: &str) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT owner_group_id FROM workflows WHERE canonical_name = $1 ORDER BY generation",
    )
    .bind(canonical)
    .fetch_all(pool)
    .await
    .expect("generations")
}

/// A generation ingested while the share runs waits for it, then joins the
/// lineage in the team, plan claims included.
#[sqlx::test(migrations = "../../migrations")]
async fn a_generation_ingested_during_the_share_lands_with_the_team(pool: PgPool) {
    let c = cast(&pool, "wfn").await;
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, "wfn-share-first", 0).await;
    let v = viewer(&pool, c.alice).await;
    let mut tx = c.s.scoped.begin_as(&v).await.expect("tx");
    let done = epigraph_engine::visibility_act::act(
        &mut tx,
        &v,
        epigraph_engine::visibility_act::WideningAct::ShareWithTeam {
            group_id: c.team,
            hull: true,
        },
        &epigraph_engine::visibility_act::ActTarget::Workflow(gen0),
        "the team runs this plan",
        false,
    )
    .await
    .expect("share");
    assert!(done.changed(), "PRECONDITION");
    let next = extend(&pool, &c.s, c.alice, "wfn-share-first", 1);
    tokio::pin!(next);
    let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut next).await;
    assert!(early.is_err(), "the ingest waits for the share: {early:?}");
    tx.commit().await.expect("commit");
    let gen1 = next.await.expect("the ingest after the share");
    assert_eq!(
        generation_owners(&pool, "wfn-share-first").await,
        vec![c.team; 2]
    );
    let rows = [gen0, gen1];
    let plan = plan_claims(&pool, &rows, false).await;
    assert_eq!(pairs(&pool, &rows, &plan).await, only(c.team));
}

/// The other order: a share that starts while a generation is being ingested
/// waits for it, then takes it along.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_started_during_an_ingest_takes_the_new_generation_along(pool: PgPool) {
    let c = cast(&pool, "wfm").await;
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, "wfm-ingest-first", 0).await;
    let v = viewer(&pool, c.alice).await;
    let next = extraction("wfm-ingest-first", 1);
    let mut tx = c.s.scoped.begin_as(&v).await.expect("tx");
    let gen1 = epigraph_ingest_executor::execute_workflow_ingest_plan_in_group(
        &mut tx,
        None,
        &epigraph_ingest::workflow::builder::build_ingest_plan(&next),
        &next,
        &v,
        None,
        None,
        None,
    )
    .await
    .expect("the walk")
    .workflow_id;
    let sharing = share_workflow(&pool, &c.s, c.alice, gen0, c.team, false);
    tokio::pin!(sharing);
    let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut sharing).await;
    assert!(early.is_err(), "the share waits for the ingest: {early:?}");
    tx.commit().await.expect("commit");
    let done = sharing.await.expect("share");
    let rows = [gen0, gen1];
    for row in rows {
        assert_eq!(outcome_of(&done, row), "shared", "{done}");
    }
    let plan = plan_claims(&pool, &rows, false).await;
    assert_eq!(pairs(&pool, &rows, &plan).await, only(c.team));
}

/// A teammate's generation ingested while the workflow is taken back waits,
/// then is refused in words: the lineage is no longer one they read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_teammates_generation_during_the_take_back_is_refused_in_words(pool: PgPool) {
    let c = cast(&pool, "wfk").await;
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, "wfk-take-back", 0).await;
    let done = share_workflow(&pool, &c.s, c.alice, gen0, c.team, false)
        .await
        .expect("share");
    let v = viewer(&pool, c.alice).await;
    let mut tx = c.s.scoped.begin_as(&v).await.expect("tx");
    epigraph_engine::visibility_act::narrow_claims(
        &mut tx,
        &v,
        &uuids(&done["undo"]["claim_ids"])
            .into_iter()
            .collect::<Vec<_>>(),
        epigraph_db::NarrowTo::Private,
        epigraph_db::NarrowRun::Act {
            reason: "shared by mistake",
        },
        true,
        &[gen0],
    )
    .await
    .expect("take back");
    let next = extend(&pool, &c.s, c.bob, "wfk-take-back", 1);
    tokio::pin!(next);
    let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut next).await;
    assert!(early.is_err(), "the ingest waits: {early:?}");
    tx.commit().await.expect("commit");
    let err = next.await.expect_err("bob no longer reads the lineage");
    assert!(err.message.contains("cannot read"), "{err:?}");
    assert_eq!(
        generation_owners(&pool, "wfk-take-back").await,
        vec![c.home],
        "nothing was written"
    );
}

/// A run record of `workflow`, written on `conn`; `owned`: one its reporter
/// owns, in the session's own group. Its id.
async fn run_record(conn: &mut sqlx::PgConnection, workflow: Uuid, owned: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO behavioral_executions \
             (id, workflow_id, goal_text, success, step_beliefs, tool_pattern, deviation_count, \
              total_steps, reporter_owned, counts_for_promotion) \
         VALUES (gen_random_uuid(), $1, 'a run', true, '{}'::jsonb, '{}', 0, 1, $2, false) \
         RETURNING id",
    )
    .bind(workflow)
    .bind(owned)
    .fetch_one(conn)
    .await
    .expect("run record")
}

/// An outcome report of `workflow`, as [`run_record`].
async fn outcome_report(
    conn: &mut sqlx::PgConnection,
    workflow: Uuid,
    reporter: Option<Uuid>,
    owned: bool,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, reporter_id, success, result, reporter_owned, counts_for_promotion) \
         VALUES ($1, $2, true, '{}'::jsonb, $3, false) \
         RETURNING id",
    )
    .bind(workflow)
    .bind(reporter)
    .bind(owned)
    .fetch_one(conn)
    .await
    .expect("outcome report")
}

/// Outcome reports move with a shared workflow whoever filed them, so the
/// preview names the ones that are not the caller's, and the share says the
/// same. The caller's own, and one its reporter owns, are not listed; nor are
/// execution records, which keep no author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_preview_names_the_outcome_reports_of_others(pool: PgPool) {
    let c = cast(&pool, "wfo").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfo-reports", 0).await;
    let (theirs, unnamed) = {
        let mut conn = pool.acquire().await.expect("conn");
        run_record(&mut conn, wf, false).await;
        outcome_report(&mut conn, wf, Some(c.alice), false).await;
        let theirs = outcome_report(&mut conn, wf, Some(c.bob), false).await;
        let unnamed = outcome_report(&mut conn, wf, None, false).await;
        // Alice reads this one, and it stays.
        let alice = viewer(&pool, c.alice).await;
        let mut hers = c.s.scoped.acquire_as(&alice).await.expect("conn");
        outcome_report(&mut hers, wf, Some(c.bob), true).await;
        (theirs, unnamed)
    };
    let named = serde_json::json!([
        {"report_id": theirs, "reporter_id": c.bob},
        {"report_id": unnamed, "reporter_id": null},
    ]);
    let before = image(&pool).await;
    let preview = share_workflow(&pool, &c.s, c.alice, wf, c.team, true)
        .await
        .expect("preview");
    assert_eq!(image(&pool).await, before, "a preview changes nothing");
    let row = &preview["plan"]["effects"]["workflows"][0];
    assert_eq!(row["records_moved"], 4, "{row}");
    assert_eq!(row["reports_by_others"], 2, "{row}");
    assert_eq!(row["reports_by_others_named"], named, "{row}");

    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    let row = &done["workflows"][0];
    assert_eq!(row["reports_by_others_named"], named, "{row}");
}

async fn delete_records(pool: &PgPool, ids: &[Uuid]) {
    for table in ["behavioral_executions", "workflow_outcome_reports"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE id = ANY($1)"))
            .bind(ids)
            .execute(pool)
            .await
            .expect("delete records");
    }
}

/// The group of each of `ids`, run records and outcome reports alike.
async fn record_owners(pool: &PgPool, ids: &[Uuid]) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT owner_group_id FROM behavioral_executions WHERE id = ANY($1) \
         UNION ALL SELECT owner_group_id FROM workflow_outcome_reports WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .expect("records")
}

/// `sql` with the triggers off, as the superuser, with `$1` and `$2` bound.
async fn past_the_triggers(pool: &PgPool, sql: &str, a: Uuid, b: Uuid) {
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    let done = sqlx::query(sql)
        .bind(a)
        .bind(b)
        .execute(&mut *tx)
        .await
        .expect(sql);
    assert!(done.rows_affected() > 0, "PRECONDITION: {sql}");
    tx.commit().await.expect("commit");
}

/// The share lists the workflow's records, and the undo goes ahead only while
/// it has no other: a count, and the ids the caller reads.
#[sqlx::test(migrations = "../../migrations")]
async fn records_the_share_did_not_list_refuse_the_undo(pool: PgPool) {
    let c = cast(&pool, "wfd").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfd-records", 0).await;
    let earlier = {
        let mut conn = pool.acquire().await.expect("conn");
        vec![
            run_record(&mut conn, wf, false).await,
            outcome_report(&mut conn, wf, Some(c.alice), false).await,
        ]
    };
    assert_eq!(
        record_owners(&pool, &earlier).await,
        vec![c.home; 2],
        "PRECONDITION"
    );

    // A teammate's transaction that is older than the share, and ends after it.
    let bob = viewer(&pool, c.bob).await;
    let mut late = c.s.scoped.begin_as(&bob).await.expect("tx");
    sqlx::query("SELECT now()")
        .execute(&mut *late)
        .await
        .expect("begun");
    let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
        .await
        .expect("share");
    assert_eq!(record_owners(&pool, &earlier).await, vec![c.team; 2]);
    let logged = audits(&pool, "workflow.shared_with_team").await;
    assert_eq!(
        (
            uuids(&logged[0].1["run_record_ids"]),
            uuids(&logged[0].1["outcome_report_ids"])
        ),
        (BTreeSet::from([earlier[0]]), BTreeSet::from([earlier[1]]))
    );
    assert_eq!(logged[0].1["records_moved"], 2);
    let from_before = outcome_report(&mut late, wf, Some(c.bob), false).await;
    late.commit().await.expect("commit");
    let claims = strings(&done["undo"]["claim_ids"]);
    let before = image(&pool).await;
    let undo = || take_back(&pool, &c.s, c.alice, claims.clone(), vec![wf.to_string()]);

    // Each on its own is enough: the late one, a teammate's run record, a
    // report that names no reporter, and one of alice's own.
    let mut one = from_before;
    for next in 0..4 {
        let out = return_outcomes(&pool, &c.s, c.alice, wf).await;
        assert_eq!(
            (out[0].outcome.as_str(), out[0].records_since),
            ("refused_records_since", 1),
            "record {next}: {out:?}"
        );
        assert_eq!(out[0].records_since_ids, vec![one], "record {next}");
        delete_records(&pool, &[one]).await;
        let mut conn = c.s.scoped.acquire_as(&bob).await.expect("conn");
        one = match next {
            0 => run_record(&mut conn, wf, false).await,
            1 => outcome_report(&mut conn, wf, None, false).await,
            _ => outcome_report(&mut conn, wf, Some(c.alice), false).await,
        };
    }
    let mut since = vec![one];
    {
        let mut conn = c.s.scoped.acquire_as(&bob).await.expect("conn");
        since.push(run_record(&mut conn, wf, false).await);
        since.push(outcome_report(&mut conn, wf, Some(c.bob), false).await);
        since.push(outcome_report(&mut conn, wf, None, false).await);
    }
    let unread = since[3];

    // All four, one of them in a group alice does not read: counted, not named.
    let (_, elsewhere) = fixture::seed_agent_with_group(&pool, "wfd-elsewhere").await;
    let hide = "UPDATE workflow_outcome_reports SET owner_group_id = $1 WHERE id = $2";
    past_the_triggers(&pool, hide, elsewhere, unread).await;
    let err = undo().await.expect_err("records were filed since");
    assert!(err.message.contains("records_since: 4"), "{err:?}");
    for named in &since[..3] {
        assert!(err.message.contains(&named.to_string()), "{err:?}");
    }
    assert!(!err.message.contains(&unread.to_string()), "{err:?}");
    assert_eq!(image(&pool).await, before, "nothing was changed");
    past_the_triggers(&pool, hide, c.team, unread).await;
    delete_records(&pool, &since).await;

    // A share that lists no records says nothing about what came after it.
    let share_event: Uuid =
        sqlx::query_scalar("SELECT id FROM security_events WHERE event_type = $1")
            .bind("workflow.shared_with_team")
            .fetch_one(&pool)
            .await
            .expect("event");
    for (without, with) in [
        (
            "details - 'run_record_ids'",
            "details || jsonb_build_object('run_record_ids', jsonb_build_array($2))",
        ),
        (
            "details || '{\"outcome_report_ids\": 1}'::jsonb",
            "details || jsonb_build_object('outcome_report_ids', jsonb_build_array($2))",
        ),
    ] {
        let set = |to: &str| {
            format!("UPDATE security_events SET details = {to} WHERE id = $1 AND $2 IS NOT NULL")
        };
        past_the_triggers(&pool, &set(without), share_event, earlier[0]).await;
        let err = undo().await.expect_err("an unlisted share");
        assert!(err.message.contains("did not list"), "{err:?}");
        assert_eq!(image(&pool).await, before, "nothing was changed");
        let was = if without.contains("run_record") {
            earlier[0]
        } else {
            earlier[1]
        };
        past_the_triggers(&pool, &set(with), share_event, was).await;
    }

    // CONTROL: with the listed ones alone, rows and records go home.
    let back = undo().await.expect("undo");
    assert_eq!(outcome_of(&back, wf), "returned", "{back}");
    assert_eq!(record_owners(&pool, &earlier).await, vec![c.home; 2]);
}

/// Claims narrowed without the person's own sign-in leave their workflow's row
/// behind, and the answer lists the row with the reason.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowing_without_a_sign_in_lists_the_rows_that_stay(pool: PgPool) {
    let c = cast(&pool, "wfs1").await;
    // Nobody but alice reads the team, so her claims may leave it.
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(c.team)
    .bind(c.bob)
    .execute(&pool)
    .await
    .expect("bob leaves");
    let agents = AuthContext {
        client_type: ClientType::Agent,
        ..token(c.alice)
    };
    for (auth, name, want) in [
        (&agents, "wfs1-agent", "refused_needs_own_sign_in"),
        (&token(c.alice), "wfs1-person", "refused_not_own"),
    ] {
        let wf = ingest(&pool, &c.s, c.alice, c.team, name, 0).await;
        let plan = plan_claims(&pool, &[wf], false).await;
        let narrow = |ids: &[Uuid]| {
            let claim_ids = ids.iter().map(Uuid::to_string).collect();
            let pool = &pool;
            let c = &c;
            async move {
                narrow_claims(
                    &c.s.server,
                    &viewer(pool, c.alice).await,
                    NarrowClaimsParams {
                        claim_ids,
                        workflow_ids: vec![],
                        to: "private".to_string(),
                        reason: Some("mine alone".to_string()),
                        dry_run: None,
                    },
                    Some(auth),
                )
                .await
                .map(|r| first_text(&r))
                .expect("the claims go home")
            }
        };
        for ids in [&plan[..1], &plan[1..]] {
            let out = narrow(ids).await;
            assert_eq!(outcome_of(&out, wf), want, "{out}");
            let row = &out["workflows"][0];
            assert_eq!(row["canonical_name"], name, "{out}");
            assert!(!row["detail"].as_str().unwrap_or_default().is_empty());
            assert_eq!(out.get("unreadable_parts_left_out"), None, "{out}");
        }
        assert_eq!(row_owner(&pool, wf).await, c.team);
        assert_eq!(pairs(&pool, &[], &plan).await, only(c.home));
        // A row where its claims are is not listed.
        let mine = ingest(&pool, &c.s, c.alice, c.home, &format!("{name}-home"), 0).await;
        let both = [wf, mine];
        let v = viewer(&pool, c.alice).await;
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        let claims = plan_claims(&pool, &both, false).await;
        let apart = WorkflowRepository::rows_apart_from_claims(&mut conn, &v, &both, &claims)
            .await
            .expect("apart");
        assert_eq!(
            apart.iter().map(|r| r.workflow_id).collect::<Vec<_>>(),
            vec![wf],
            "{apart:?}"
        );
    }
}

/// The share's rows, by their own definer, without the claims.
async fn share_row_outcomes(
    pool: &PgPool,
    c: &Cast,
    agent: Uuid,
    wf: Uuid,
) -> Vec<epigraph_db::WorkflowRowOutcome> {
    let v = viewer(pool, agent).await;
    let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
    WorkflowRepository::share_rows_conn(&mut conn, &[wf], c.team, "rows only")
        .await
        .expect("an outcome")
}

/// A generation, or a plan claim, that alice cannot read stays where it is and
/// is named nowhere: the answers say only that something was left out.
#[sqlx::test(migrations = "../../migrations")]
async fn parts_the_caller_cannot_read_stay_and_are_not_named(pool: PgPool) {
    let c = cast(&pool, "wfu").await;
    for hide_generation in [true, false] {
        let name = format!("wfu-hidden-{hide_generation}");
        let wf = ingest(&pool, &c.s, c.alice, c.home, &name, 0).await;
        let hidden = if hide_generation {
            ingest(&pool, &c.s, c.alice, c.home, &name, 1).await
        } else {
            plan_claims(&pool, &[wf], false).await[0]
        };
        let (_, other) = fixture::seed_agent_with_group(&pool, &format!("{name}-other")).await;
        let table = if hide_generation {
            "workflows"
        } else {
            "claims"
        };
        for hide in [
            format!("UPDATE {table} SET owner_group_id = $1 WHERE id = $2"),
            "UPDATE edges SET owner_group_id = $1 WHERE $2 IN (source_id, target_id)".to_string(),
        ] {
            past_the_triggers(&pool, &hide, other, hidden).await;
        }
        let silent = |said: &str| {
            for id in [hidden, other] {
                assert!(!said.contains(&id.to_string()), "{id} is named: {said}");
            }
        };
        let left_out = |body: &Value| {
            assert_eq!(body["unreadable_parts_left_out"], true, "{body}");
            assert_eq!(body["workflows"].as_array().map(Vec::len), Some(1));
            silent(&body.to_string());
        };

        // A refusal lists the readable claims behind, and only them.
        let behind = share_row_outcomes(&pool, &c, c.alice, wf).await;
        assert_eq!(behind.len(), 1, "{behind:?}");
        assert_eq!(behind[0].outcome, "refused_plan_behind", "{behind:?}");
        assert!(!behind[0].claims_behind.is_empty(), "{behind:?}");
        silent(&format!("{behind:?}"));

        let dry = share_workflow(&pool, &c.s, c.alice, wf, c.team, true)
            .await
            .expect("dry run");
        left_out(&dry["plan"]["effects"]);
        silent(&dry.to_string());
        let done = share_workflow(&pool, &c.s, c.alice, wf, c.team, false)
            .await
            .expect("share");
        left_out(&done);
        assert_eq!(outcome_of(&done, wf), "shared", "{done}");
        // While its claims are the team's, the row's return lists those behind.
        let behind = return_outcomes(&pool, &c.s, c.alice, wf).await;
        assert_eq!(behind.len(), 1, "{behind:?}");
        assert_eq!(behind[0].outcome, "refused_plan_behind", "{behind:?}");
        silent(&format!("{behind:?}"));
        let back = take_back(
            &pool,
            &c.s,
            c.alice,
            strings(&done["undo"]["claim_ids"]),
            strings(&done["undo"]["workflow_ids"]),
        )
        .await
        .expect("undo");
        left_out(&back);
        assert_eq!(outcome_of(&back, wf), "returned", "{back}");
        let stayed: Uuid =
            sqlx::query_scalar(&format!("SELECT owner_group_id FROM {table} WHERE id = $1"))
                .bind(hidden)
                .fetch_one(&pool)
                .await
                .expect("hidden");
        assert_eq!(stayed, other, "it stays where it was");
    }
}

/// The share: the home group must be one the caller still writes, and every
/// version of a step must be with the team.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_needs_a_writer_of_home_and_every_step_version(pool: PgPool) {
    let c = cast(&pool, "wfw").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfw-versions", 0).await;
    let evolved = evolve_the_gather_step(&pool, &c, "wfw-versions", wf, 0).await;
    let role = "UPDATE group_memberships SET role = $3 WHERE group_id = $1 AND agent_id = $2";
    for (as_role, want) in [
        ("reader", "refused_not_writer"),
        ("admin", "refused_plan_behind"),
    ] {
        sqlx::query(role)
            .bind(c.home)
            .bind(c.alice)
            .bind(as_role)
            .execute(&pool)
            .await
            .expect("role");
        let out = share_row_outcomes(&pool, &c, c.alice, wf).await;
        assert_eq!(out[0].outcome, want, "{as_role}: {out:?}");
    }

    let rest: Vec<Uuid> = plan_claims(&pool, &[wf], false)
        .await
        .into_iter()
        .filter(|id| *id != evolved)
        .collect();
    let v = viewer(&pool, c.alice).await;
    let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
    sqlx::query("SELECT * FROM epigraph_share_claims_with_team($1, $2, 'one version less', false)")
        .bind(&rest)
        .bind(c.team)
        .execute(&mut *conn)
        .await
        .expect("all but the evolved version");
    assert_eq!(pairs(&pool, &[], &rest).await, only(c.team), "PRECONDITION");
    drop(conn);
    let out = share_row_outcomes(&pool, &c, c.alice, wf).await;
    assert_eq!(out[0].outcome, "refused_plan_behind", "{out:?}");
    assert_eq!(out[0].claims_behind, vec![evolved], "{out:?}");
}

/// Each refusal of the return, one condition at a time, and nothing changed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_goes_home_only_as_the_persons_own_undo(pool: PgPool) {
    let c = cast(&pool, "wfh").await;
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, "wfh-return", 0).await;
    share_workflow(&pool, &c.s, c.alice, gen0, c.team, false)
        .await
        .expect("share");
    let says = |agent: Uuid, want: &'static str| {
        let (pool, c) = (&pool, &c);
        async move {
            assert_eq!(
                return_rows(pool, &c.s, agent, gen0).await,
                vec![(gen0, want.to_string())]
            );
        }
    };
    // CONTROL: nothing but its claims keeps it.
    says(c.alice, "refused_plan_behind").await;

    // An agent of alice's, and another person who acts from her home group.
    for (label, person, want) in [
        ("wfh-crew", false, "refused_undo_not_human"),
        ("wfh-carol", true, "refused_not_own"),
    ] {
        let (other, _) = fixture::seed_agent_with_group(&pool, label).await;
        {
            let mut conn = pool.acquire().await.expect("conn");
            epigraph_db::AgentRepository::link_operator(&mut conn, other, c.alice)
                .await
                .expect("link");
        }
        if person {
            fixture::make_human_operator(&pool, other).await;
        }
        add_member(&pool, c.team, other, "writer").await;
        let before = image(&pool).await;
        says(other, want).await;
        assert_eq!(image(&pool).await, before, "nothing was changed");
    }
    let before = image(&pool).await;

    // A record its reporter owns stays the reporter's, so it is not one the
    // row would take home: it says somebody works with the plan.
    let bob = viewer(&pool, c.bob).await;
    for report in [false, true] {
        let id = {
            let mut conn = c.s.scoped.acquire_as(&bob).await.expect("conn");
            if report {
                outcome_report(&mut conn, gen0, Some(c.bob), true).await
            } else {
                run_record(&mut conn, gen0, true).await
            }
        };
        says(c.alice, "refused_built_on").await;
        delete_records(&pool, &[id]).await;
    }

    // An edge sealed for the team.
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(c.team)
    .execute(&pool)
    .await
    .expect("key epoch");
    sqlx::query(
        "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, encrypted_labels) \
         SELECT id, $2, 0, 'fully_private', ''::bytea FROM edges \
          WHERE source_id = $1 AND relationship = 'executes' LIMIT 1",
    )
    .bind(gen0)
    .bind(c.team)
    .execute(&pool)
    .await
    .expect("seal");
    says(c.alice, "refused_sealed_edge").await;
    sqlx::query("DELETE FROM edge_encryption")
        .execute(&pool)
        .await
        .expect("unseal");

    // Alice has no home group.
    let key: String = sqlx::query_scalar("SELECT did_key FROM groups WHERE id = $1")
        .bind(c.home)
        .fetch_one(&pool)
        .await
        .expect("home");
    past_the_triggers(
        &pool,
        "UPDATE groups SET did_key = 'did:epigraph:test:' || $2::text WHERE id = $1",
        c.home,
        Uuid::new_v4(),
    )
    .await;
    says(c.alice, "refused_no_home").await;
    let err = take_back(&pool, &c.s, c.alice, vec![], vec![gen0.to_string()])
        .await
        .expect_err("nowhere to take it");
    assert!(err.message.contains("no home group"), "{err:?}");
    sqlx::query("UPDATE groups SET did_key = $1 WHERE id = $2")
        .bind(key)
        .bind(c.home)
        .execute(&pool)
        .await
        .expect("home again");
    assert_eq!(image(&pool).await, before, "nothing was changed");
}

/// A generation whose claims are home waits for the one whose claims are not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lineage_comes_back_whole_or_not_at_all(pool: PgPool) {
    let c = cast(&pool, "wfz").await;
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, "wfz-return", 0).await;
    let gen1 = ingest(&pool, &c.s, c.alice, c.home, "wfz-return", 1).await;
    share_workflow(&pool, &c.s, c.alice, gen0, c.team, false)
        .await
        .expect("share");
    let first = plan_claims(&pool, &[gen0], false).await;
    let v = viewer(&pool, c.alice).await;
    {
        let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
        epigraph_db::ClaimRepository::narrow_conn(
            &mut conn,
            &first,
            epigraph_db::NarrowTo::Private,
            epigraph_db::NarrowRun::Act {
                reason: "one generation",
            },
        )
        .await
        .expect("claims home");
    }
    let mut want = vec![
        (gen0, "refused_generation_behind".to_string()),
        (gen1, "refused_plan_behind".to_string()),
    ];
    want.sort();
    let mut said = return_rows(&pool, &c.s, c.alice, gen0).await;
    said.sort();
    assert_eq!(said, want);
    assert_eq!(
        generation_owners(&pool, "wfz-return").await,
        vec![c.team; 2]
    );
}

/// `publicize_claims` of `claims`, naming `workflows`.
async fn publicize(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    claims: &[Uuid],
    workflows: &[Uuid],
    dry_run: bool,
) -> Result<Value, McpError> {
    publicize_claims(
        &s.server,
        &viewer(pool, agent).await,
        PublicizeClaimsParams {
            claim_ids: claims.iter().map(Uuid::to_string).collect(),
            workflow_ids: workflows.iter().map(Uuid::to_string).collect(),
            dry_run: Some(dry_run),
            reason: "ready for everyone".to_string(),
            ..PublicizeClaimsParams::default()
        },
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

/// The `(visibility, owner)` of one row of `table`.
async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> (String, Uuid) {
    sqlx::query_as(&format!(
        "SELECT visibility::text, owner_group_id FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("tenancy")
}

/// Publishing every plan claim leaves the workflow in its group, and says so.
/// Naming it publishes it, whole: every generation's row, the links between
/// public ends and the records, other people's reports included, which the
/// preview names. An operation atom that is private stays, and does not hold
/// the workflow back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_is_published_only_when_it_is_named(pool: PgPool) {
    let c = cast(&pool, "wfp").await;
    let name = "wfp-published";
    let (carol, _) = fixture::seed_agent_with_group(&pool, "wfp-carol").await;
    let gen0 = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
    let gen1 = ingest(&pool, &c.s, c.alice, c.home, name, 1).await;
    let rows = [gen0, gen1];
    let plan = plan_claims(&pool, &rows, false).await;
    let atoms = plan_claims(&pool, &rows, true).await;
    assert!(!atoms.is_empty(), "PRECONDITION");
    let (run, theirs, owned) = {
        let mut conn = pool.acquire().await.expect("conn");
        let run = run_record(&mut conn, gen0, false).await;
        let theirs = outcome_report(&mut conn, gen0, Some(c.bob), false).await;
        let alice = viewer(&pool, c.alice).await;
        let mut hers = c.s.scoped.acquire_as(&alice).await.expect("conn");
        let owned = outcome_report(&mut hers, gen0, Some(c.alice), true).await;
        (run, theirs, owned)
    };
    let group = ("group".to_string(), c.home);
    let public = ("public".to_string(), c.home);

    // The claims alone: every one is public, and the workflow is not.
    let preview = publicize(&pool, &c.s, c.alice, &plan, &[], true)
        .await
        .expect("preview");
    let done = publicize(&pool, &c.s, c.alice, &plan, &[], false)
        .await
        .expect("publicize the claims");
    for said in [&preview["plan"]["effects"], &done] {
        for row in rows {
            assert_eq!(outcome_of(said, row), "refused_not_named", "{said}");
        }
    }
    for claim in &plan {
        assert_eq!(tenancy(&pool, "claims", *claim).await, public);
    }
    for row in rows {
        assert_eq!(tenancy(&pool, "workflows", row).await, group);
    }
    assert_eq!(finds(&pool, &c.s, carol, name).await, 0);
    assert_eq!(audits(&pool, "workflow.publicized").await.len(), 0);

    // The workflow, by one generation's id, with no claim left to publish. A
    // link to a claim the plan does not hold, and one from it, go with it, too.
    let elsewhere = seed_claim(&pool, "wfp a public claim", 0.5).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'relates_to'), \
                ($2, 'claim', $1, 'workflow', 'relates_to')",
    )
    .bind(gen0)
    .bind(elsewhere)
    .execute(&pool)
    .await
    .expect("links of the workflow");
    let links_of_the_rows = || async {
        sqlx::query_as::<_, (Uuid, String, String)>(
            "SELECT id, relationship, visibility::text FROM edges \
              WHERE (source_type = 'workflow' AND source_id = ANY($1)) \
                 OR (target_type = 'workflow' AND target_id = ANY($1))",
        )
        .bind(&rows[..])
        .fetch_all(&pool)
        .await
        .expect("links")
    };
    let private_links: BTreeSet<Uuid> = links_of_the_rows()
        .await
        .into_iter()
        .filter(|l| l.2 == "group")
        .map(|l| l.0)
        .collect();
    let before = image(&pool).await;
    let preview = publicize(&pool, &c.s, c.alice, &[], &[gen1], true)
        .await
        .expect("preview");
    assert_eq!(image(&pool).await, before, "a preview changes nothing");
    let effects = &preview["plan"]["effects"];
    let next = preview["next_step"].as_str().expect("next step");
    assert!(
        next.contains("other people's reports") && next.contains("does not take a published"),
        "{next}"
    );
    for part in [
        "the id of who submitted them",
        "plan.effects.edges_widened",
        "generations, steps, run records and outcome reports, is public too",
        "unless it is written as private",
    ] {
        assert!(next.contains(part), "{part:?} is missing: {next}");
    }
    assert!(!next.contains("are left out"), "all of it is hers: {next}");
    let edge_ids = |list: &str| -> BTreeSet<Uuid> {
        let list = effects[list].as_array().expect("a list");
        list.iter()
            .map(|e| parse_uuid_field(e, "edge_id"))
            .collect()
    };
    let (widened, kept) = (edge_ids("edges_widened"), edge_ids("edges_kept"));
    let first = effects["workflows"]
        .as_array()
        .and_then(|w| w.iter().find(|w| w["workflow_id"] == gen0.to_string()))
        .expect("generation 0");
    assert_eq!(first["records_moved"], 2, "{first}");
    assert_eq!(
        first["reports_by_others_named"],
        serde_json::json!([{"report_id": theirs, "reporter_id": c.bob}]),
        "{first}"
    );

    let done = publicize(&pool, &c.s, c.alice, &[], &[gen1], false)
        .await
        .expect("publish the workflow");
    assert_eq!(done["changed"], true, "{done}");
    let after = links_of_the_rows().await;
    let now_public: BTreeSet<Uuid> = after
        .iter()
        .filter(|l| l.2 == "public" && private_links.contains(&l.0))
        .map(|l| l.0)
        .collect();
    assert_eq!(widened, now_public, "the preview lists what became public");
    let (moved, left) = (now_public.len(), private_links.difference(&now_public));
    assert_eq!(
        kept,
        left.copied().collect(),
        "and what stays: {moved} moved"
    );
    for relationship in ["executes", "variant_of", "relates_to"] {
        assert!(
            after
                .iter()
                .any(|l| l.1 == relationship && widened.contains(&l.0)),
            "PRECONDITION: a {relationship} link is among them"
        );
    }
    for said in [effects, &done] {
        assert_eq!(said["unreadable_parts_left_out"], false, "{said}");
        for row in rows {
            assert_eq!(outcome_of(said, row), "publicized", "{said}");
        }
    }
    assert_eq!(
        done.get("undo"),
        None,
        "narrow_claims takes back neither the row nor claims this call did not publish: {done}"
    );
    assert_eq!(
        pairs(&pool, &rows, &plan).await,
        BTreeSet::from([public.clone()]),
        "rows, claims and links"
    );
    assert_eq!(
        pairs(&pool, &[], &atoms).await,
        only(c.home),
        "the operation atoms were not named"
    );
    let links_to_atoms: BTreeSet<String> = sqlx::query_scalar(
        "SELECT visibility::text FROM edges WHERE source_id = ANY($1) AND target_id = ANY($2)",
    )
    .bind(&rows[..])
    .bind(&atoms)
    .fetch_all(&pool)
    .await
    .expect("links")
    .into_iter()
    .collect();
    assert_eq!(links_to_atoms, BTreeSet::from(["group".to_string()]));
    assert_eq!(
        tenancy(&pool, "behavioral_executions", run).await.0,
        "public"
    );
    let reports = "workflow_outcome_reports";
    assert_eq!(tenancy(&pool, reports, theirs).await.0, "public");
    assert_eq!(tenancy(&pool, reports, owned).await, group);
    assert!(finds(&pool, &c.s, carol, name).await > 0, "a stranger does");

    let logged = audits(&pool, "workflow.publicized").await;
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0].0, Some(c.alice));
    assert_eq!(uuids(&logged[0].1["workflow_ids"]), BTreeSet::from(rows));
    assert_eq!(
        uuids(&logged[0].1["outcome_report_ids"]),
        BTreeSet::from([theirs])
    );

    // Again: nothing is left to publish, and nothing changes.
    let after = image(&pool).await;
    let again = publicize(&pool, &c.s, c.alice, &[], &[gen0], true)
        .await
        .expect("again");
    let next = again["next_step"].as_str().expect("next step");
    assert!(next.contains("public already"), "{next}");
    let again = publicize(&pool, &c.s, c.alice, &[], &[gen0], false)
        .await
        .expect("again");
    assert_eq!(again["changed"], false, "{again}");
    assert_eq!(image(&pool).await, after);
}

/// Claims and workflow in one call, every version of a step included. A link
/// the group declared its own stays the group's, and the undo names the claims
/// and not the workflow.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_and_workflow_are_published_in_one_call(pool: PgPool) {
    let c = cast(&pool, "wfq").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfq-one-call", 0).await;
    let evolved = evolve_the_gather_step(&pool, &c, "wfq-one-call", wf, 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    assert!(
        plan.contains(&evolved),
        "PRECONDITION: both versions of the step"
    );
    let declared: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'workflow', $2, 'claim', 'relates_to', 'group', $3) RETURNING id",
    )
    .bind(wf)
    .bind(plan[0])
    .bind(c.home)
    .fetch_one(&pool)
    .await
    .expect("declared link");
    sqlx::query("UPDATE edges SET declared_owner_group_id = $2 WHERE id = $1")
        .bind(declared)
        .bind(c.home)
        .execute(&pool)
        .await
        .expect("declare");

    let done = publicize(&pool, &c.s, c.alice, &plan, &[wf], false)
        .await
        .expect("publish");
    assert_eq!(outcome_of(&done, wf), "publicized", "{done}");
    assert_eq!(
        done["workflows"].as_array().map(Vec::len),
        Some(1),
        "{done}"
    );
    let public = ("public".to_string(), c.home);
    assert_eq!(
        sqlx::query_as::<_, (String, Uuid)>(
            "SELECT DISTINCT visibility::text, owner_group_id FROM edges \
              WHERE source_id = $1 AND relationship = 'executes' AND target_id = ANY($2)"
        )
        .bind(wf)
        .bind(&plan)
        .fetch_all(&pool)
        .await
        .expect("links"),
        vec![public.clone()]
    );
    assert_eq!(tenancy(&pool, "workflows", wf).await, public);
    assert_eq!(
        tenancy(&pool, "edges", declared).await,
        ("group".to_string(), c.home),
        "a declared link is not published"
    );
    assert_eq!(
        uuids(&done["undo"]["claim_ids"]),
        plan.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(done["undo"].get("workflow_ids"), None, "{done}");
}

/// Taking the plan claims back leaves a published workflow public, and the
/// answer says so, on the dry run and on the act. One that was never published
/// is not listed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_take_back_says_which_workflow_rows_stay_public(pool: PgPool) {
    let c = cast(&pool, "wfs").await;
    for (name, published) in [("wfs-public", true), ("wfs-private", false)] {
        let wf = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
        let plan = plan_claims(&pool, &[wf], false).await;
        let named = if published { vec![wf] } else { Vec::new() };
        publicize(&pool, &c.s, c.alice, &plan, &named, false)
            .await
            .expect("publish");
        for dry_run in [true, false] {
            let params = NarrowClaimsParams {
                claim_ids: plan.iter().map(Uuid::to_string).collect(),
                workflow_ids: Vec::new(),
                to: "group".to_string(),
                reason: (!dry_run).then(|| "published by mistake".to_string()),
                dry_run: Some(dry_run),
            };
            let alice = viewer(&pool, c.alice).await;
            let body = narrow_claims(&c.s.server, &alice, params, Some(&token(c.alice)))
                .await
                .map(|r| first_text(&r))
                .expect("take back");
            if published {
                assert_eq!(outcome_of(&body, wf), "refused_stays_public", "{body}");
                assert_eq!(
                    body["workflows"].as_array().map(Vec::len),
                    Some(1),
                    "{body}"
                );
                let detail = body["workflows"][0]["detail"].as_str().expect("detail");
                assert!(detail.contains("stays public"), "{detail}");
            } else {
                assert_eq!(body.get("workflows"), None, "{body}");
            }
        }
        let row = if published { "public" } else { "group" };
        assert_eq!(
            tenancy(&pool, "workflows", wf).await,
            (row.to_string(), c.home)
        );
        for claim in plan {
            assert_eq!(
                tenancy(&pool, "claims", claim).await,
                ("group".to_string(), c.home)
            );
        }
    }
}

/// A workflow that may not be published refuses the call, claims included, and
/// nothing changes: part of its plan is private, a link of it is sealed, or
/// the caller does not administer its group or is not a person.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_that_may_not_be_published_changes_nothing(pool: PgPool) {
    let c = cast(&pool, "wfz").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfz-refused", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    let before = image(&pool).await;
    for dry_run in [true, false] {
        let err = publicize(&pool, &c.s, c.alice, &plan[1..], &[wf], dry_run)
            .await
            .expect_err("part of the plan is private");
        assert!(
            err.message.contains("part of its plan is not public"),
            "{err:?}"
        );
        assert!(err.message.contains(&plan[0].to_string()), "{err:?}");
        assert_eq!(image(&pool).await, before, "dry_run {dry_run}");
    }
    let unknown = publicize(&pool, &c.s, c.alice, &plan, &[Uuid::new_v4()], false)
        .await
        .expect_err("no such workflow");
    assert!(unknown.message.contains("not found"), "{unknown:?}");
    assert_eq!(image(&pool).await, before, "the claims stayed too");

    // One more person's failure each, asked of the definer alone.
    let asked = |agent: Uuid| {
        let (pool, s) = (&pool, &c.s);
        async move {
            let v = viewer(pool, agent).await;
            let mut conn = s.scoped.acquire_as(&v).await.expect("conn");
            WorkflowRepository::publicize_rows_conn(&mut conn, &[wf], "row")
                .await
                .expect("an outcome")
                .into_iter()
                .map(|r| r.outcome)
                .collect::<Vec<_>>()
        }
    };
    publicize(&pool, &c.s, c.alice, &plan, &[], false)
        .await
        .expect("the claims");
    let (agent, _) = fixture::seed_agent_with_group(&pool, "wfz-agent").await;
    add_member(&pool, c.home, agent, "admin").await;
    add_member(&pool, c.home, c.bob, "writer").await;
    let before = image(&pool).await;
    assert_eq!(asked(agent).await, ["refused_not_human"]);
    assert_eq!(asked(c.bob).await, ["refused_row_not_admin"]);
    let err = publicize(&pool, &c.s, c.bob, &[], &[wf], false)
        .await
        .expect_err("a writer");
    assert!(err.message.contains("live admin"), "{err:?}");

    seal(
        &pool,
        &c,
        wf,
        "e.id = (SELECT id FROM edges WHERE source_id = $1 AND relationship = 'executes' LIMIT 1)",
    )
    .await;
    assert_eq!(asked(c.alice).await, ["refused_sealed_edge"]);
    assert_eq!(image(&pool).await, before, "nothing was changed");
}

/// A generation the caller cannot read stays, is named nowhere, and the answer
/// says only that something was left out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_generation_the_publisher_cannot_read_stays_unnamed(pool: PgPool) {
    let c = cast(&pool, "wfh").await;
    let name = "wfh-hidden";
    let wf = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
    let hidden = ingest(&pool, &c.s, c.alice, c.home, name, 1).await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "wfh-other").await;
    past_the_triggers(
        &pool,
        "UPDATE workflows SET owner_group_id = $1 WHERE id = $2",
        other,
        hidden,
    )
    .await;
    let plan = plan_claims(&pool, &[wf], false).await;
    let preview = publicize(&pool, &c.s, c.alice, &plan, &[wf], true)
        .await
        .expect("preview");
    let next = preview["next_step"].as_str().expect("next step");
    assert!(
        next.contains("Parts of these workflows that you cannot read"),
        "{next}"
    );
    assert!(
        !preview.to_string().contains(&hidden.to_string()),
        "{preview}"
    );
    let done = publicize(&pool, &c.s, c.alice, &plan, &[wf], false)
        .await
        .expect("publish");
    assert_eq!(outcome_of(&done, wf), "publicized", "{done}");
    assert_eq!(done["unreadable_parts_left_out"], true, "{done}");
    assert!(!done.to_string().contains(&hidden.to_string()), "{done}");
    assert_eq!(
        tenancy(&pool, "workflows", hidden).await,
        ("group".to_string(), other)
    );
}

/// A selection whose root may not be published refuses the call, the workflow
/// named with it included, and the preview says so. With a root that is public
/// already the workflow is published, and the preview says that.
#[sqlx::test(migrations = "../../migrations")]
async fn a_preview_with_a_refused_root_does_not_say_go_ahead(pool: PgPool) {
    let c = cast(&pool, "wfr").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfr-root", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    publicize(&pool, &c.s, c.alice, &plan, &[], false)
        .await
        .expect("the claims");
    let not_hers = seed_claim(&pool, "wfr a claim of the team", 0.5).await;
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(not_hers)
        .bind(c.team)
        .execute(&pool)
        .await
        .expect("the team's");
    let ask = |root: Uuid, dry_run: bool| {
        let (pool, c) = (&pool, &c);
        async move {
            let params = PublicizeClaimsParams {
                selection: Some(
                    serde_json::from_value(serde_json::json!({ "root": root })).expect("selection"),
                ),
                workflow_ids: vec![wf.to_string()],
                dry_run: Some(dry_run),
                reason: "ready for everyone".to_string(),
                ..PublicizeClaimsParams::default()
            };
            let alice = viewer(pool, c.alice).await;
            publicize_claims(&c.s.server, &alice, params, Some(&token(c.alice)))
                .await
                .map(|r| first_text(&r))
        }
    };
    let before = image(&pool).await;
    let refused = ask(not_hers, true).await.expect("a preview");
    let next = refused["next_step"].as_str().expect("next step");
    assert!(
        next.contains("would be refused") && next.contains("plan.boundaries"),
        "{next}"
    );
    assert_eq!(refused["plan"].get("effects"), None, "{refused}");
    ask(not_hers, false).await.expect_err("the act refuses it");
    assert_eq!(image(&pool).await, before, "nothing was changed");

    let good = ask(plan[0], true).await.expect("a preview");
    let next = good["next_step"].as_str().expect("next step");
    assert!(next.contains("dry_run: false"), "{next}");
    let done = ask(plan[0], false).await.expect("the act");
    assert_eq!(outcome_of(&done, wf), "publicized", "{done}");
}

/// Seal the links `picked` names (SQL over `edges e`, `$1` the workflow).
async fn seal(pool: &PgPool, c: &Cast, workflow: Uuid, picked: &str) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(c.home)
    .execute(pool)
    .await
    .expect("key epoch");
    let sealed = sqlx::query(&format!(
        "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, encrypted_labels) \
         SELECT e.id, $2, 0, 'fully_private', ''::bytea FROM edges e WHERE {picked}"
    ))
    .bind(workflow)
    .bind(c.home)
    .execute(pool)
    .await
    .expect("seal");
    assert_eq!(sealed.rows_affected(), 1, "PRECONDITION: {picked}");
}

/// `(generation, outcome)` of what the definer alone answers `agent` for `wf`.
async fn publish_outcomes(
    pool: &PgPool,
    c: &Cast,
    agent: Uuid,
    wf: Uuid,
) -> Vec<(Option<i32>, String)> {
    let v = viewer(pool, agent).await;
    let mut conn = c.s.scoped.acquire_as(&v).await.expect("conn");
    WorkflowRepository::publicize_rows_conn(&mut conn, &[wf], "row")
        .await
        .expect("an outcome")
        .into_iter()
        .map(|r| (r.generation, r.outcome))
        .collect()
}

/// A sealed link INTO a generation holds it back as one out of it does, and a
/// generation the caller does not administer holds the others back.
#[sqlx::test(migrations = "../../migrations")]
async fn one_generation_that_may_not_go_holds_the_lineage_back(pool: PgPool) {
    let c = cast(&pool, "wfb").await;
    let mut lineages = Vec::new();
    for name in ["wfb-sealed", "wfb-mixed"] {
        let first = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
        let second = ingest(&pool, &c.s, c.alice, c.home, name, 1).await;
        let plan = plan_claims(&pool, &[first, second], false).await;
        publicize(&pool, &c.s, c.alice, &plan, &[], false)
            .await
            .expect("the claims");
        lineages.push((first, second));
    }
    let answer = |first: &str, second: &str| {
        vec![(Some(0), first.to_string()), (Some(1), second.to_string())]
    };

    // The one link between the two generations: it leaves one, and enters the
    // other.
    let (first, _) = lineages[0];
    seal(
        &pool,
        &c,
        first,
        "e.relationship = 'variant_of' AND $1 IN (e.source_id, e.target_id)",
    )
    .await;
    let before = image(&pool).await;
    assert_eq!(
        publish_outcomes(&pool, &c, c.alice, first).await,
        answer("refused_sealed_edge", "refused_sealed_edge")
    );
    assert_eq!(image(&pool).await, before, "nothing was changed");

    // Alice only writes in the team that owns the second generation.
    let (first, second) = lineages[1];
    past_the_triggers(
        &pool,
        "UPDATE workflows SET owner_group_id = $1 WHERE id = $2",
        c.team,
        second,
    )
    .await;
    let before = image(&pool).await;
    assert_eq!(
        publish_outcomes(&pool, &c, c.alice, first).await,
        answer("refused_generation_behind", "refused_row_not_admin")
    );
    assert_eq!(image(&pool).await, before, "nothing was changed");
}

/// A step the caller cannot read does not hold the workflow back. It stays, it
/// is named nowhere, and both the preview and the act say that something was
/// left out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_the_publisher_cannot_read_stays_unnamed(pool: PgPool) {
    let c = cast(&pool, "wfn").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfn-hidden-step", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    let (hidden, readable) = plan.split_first().expect("a plan");
    let (_, other) = fixture::seed_agent_with_group(&pool, "wfn-other").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(hidden)
        .bind(other)
        .execute(&pool)
        .await
        .expect("another group's step");
    let preview = publicize(&pool, &c.s, c.alice, readable, &[wf], true)
        .await
        .expect("preview");
    let next = preview["next_step"].as_str().expect("next step");
    assert!(next.contains("that you cannot read are left out"), "{next}");
    let done = publicize(&pool, &c.s, c.alice, readable, &[wf], false)
        .await
        .expect("publish");
    for said in [&preview["plan"]["effects"], &done] {
        assert_eq!(outcome_of(said, wf), "publicized", "{said}");
        assert_eq!(said["unreadable_parts_left_out"], true, "{said}");
    }
    for said in [&preview, &done] {
        assert!(!said.to_string().contains(&hidden.to_string()), "{said}");
    }
    assert_eq!(
        tenancy(&pool, "claims", *hidden).await,
        ("group".to_string(), other)
    );
}

/// The id of a generation the caller cannot read answers as an id that is not
/// there, though the caller reads another generation of the lineage: that one
/// is neither named nor published.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_generations_id_reaches_no_other_generation(pool: PgPool) {
    let c = cast(&pool, "wfg").await;
    let name = "wfg-by-id";
    let hers = ingest(&pool, &c.s, c.alice, c.home, name, 0).await;
    let hidden = ingest(&pool, &c.s, c.alice, c.home, name, 1).await;
    let plan = plan_claims(&pool, &[hers, hidden], false).await;
    publicize(&pool, &c.s, c.alice, &plan, &[], false)
        .await
        .expect("the claims");
    let (_, other) = fixture::seed_agent_with_group(&pool, "wfg-other").await;
    past_the_triggers(
        &pool,
        "UPDATE workflows SET owner_group_id = $1 WHERE id = $2",
        other,
        hidden,
    )
    .await;
    let before = image(&pool).await;
    assert_eq!(
        publish_outcomes(&pool, &c, c.alice, hidden).await,
        vec![(None, "not_found".to_string())]
    );
    for dry_run in [true, false] {
        let err = publicize(&pool, &c.s, c.alice, &[], &[hidden], dry_run)
            .await
            .expect_err("not hers to name");
        assert!(err.message.contains("not found"), "{err:?}");
        assert!(!err.message.contains(&hers.to_string()), "{err:?}");
    }
    assert_eq!(image(&pool).await, before, "nothing was changed");
}

/// A link of the workflow that a group it does not come from owns, declared or
/// not, stays that group's, and the preview lists it as kept.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_another_group_owns_is_not_published_with_the_workflow(pool: PgPool) {
    let c = cast(&pool, "wfk").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfk-link", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    publicize(&pool, &c.s, c.alice, &plan, &[], false)
        .await
        .expect("the claims");
    let link: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'executes'",
    )
    .bind(wf)
    .bind(plan[0])
    .fetch_one(&pool)
    .await
    .expect("a link to a step");
    past_the_triggers(
        &pool,
        "UPDATE edges SET owner_group_id = $1 WHERE id = $2",
        c.team,
        link,
    )
    .await;
    let preview = publicize(&pool, &c.s, c.alice, &[], &[wf], true)
        .await
        .expect("preview");
    let listed = |list: &str| {
        let list = preview["plan"]["effects"][list].as_array();
        list.expect("a list")
            .iter()
            .any(|e| e["edge_id"] == link.to_string())
    };
    assert!(
        listed("edges_kept") && !listed("edges_widened"),
        "{preview}"
    );
    publicize(&pool, &c.s, c.alice, &[], &[wf], false)
        .await
        .expect("publish");
    assert_eq!(tenancy(&pool, "workflows", wf).await.0, "public");
    assert_eq!(
        tenancy(&pool, "edges", link).await,
        ("group".to_string(), c.team)
    );
}

/// The reports of others are counted for the caller who reads them, by the
/// query itself: on a connection that row security does not filter, a stranger
/// is told of none.
#[sqlx::test(migrations = "../../migrations")]
async fn reports_are_named_only_to_who_reads_them(pool: PgPool) {
    let c = cast(&pool, "wfv").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfv-reports", 0).await;
    let mut conn = pool.acquire().await.expect("conn");
    let report = outcome_report(&mut conn, wf, Some(c.bob), false).await;
    let moved = {
        let v = viewer(&pool, c.alice).await;
        let mut hers = c.s.scoped.acquire_as(&v).await.expect("conn");
        let plan = plan_claims(&pool, &[wf], false).await;
        publicize(&pool, &c.s, c.alice, &plan, &[], false)
            .await
            .expect("the claims");
        sqlx::query("BEGIN")
            .execute(&mut *hers)
            .await
            .expect("begin");
        let rows = WorkflowRepository::publicize_rows_conn(&mut hers, &[wf], "row")
            .await
            .expect("moved");
        sqlx::query("ROLLBACK")
            .execute(&mut *hers)
            .await
            .expect("rollback");
        rows
    };
    assert!(moved[0].moved() && moved[0].records_moved == 1, "{moved:?}");
    assert_eq!(
        tenancy(&pool, "workflow_outcome_reports", report).await,
        ("group".to_string(), c.home),
        "PRECONDITION: the report is the group's"
    );
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "wfv-stranger").await;
    for (agent, count) in [(c.alice, 1), (stranger, 0)] {
        let mut rows = moved.clone();
        let v = viewer(&pool, agent).await;
        WorkflowRepository::name_reports_by_others(&mut conn, &v, &mut rows)
            .await
            .expect("the reports");
        assert_eq!(rows[0].reports_by_others, count, "{rows:?}");
        assert_eq!(rows[0].reports_by_others_named.len() as i64, count);
    }
}

/// More reports by others than an answer names: all are counted, 100 named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_long_list_of_reports_is_counted_whole_and_named_in_part(pool: PgPool) {
    let c = cast(&pool, "wfm").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfm-reports", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    {
        let mut conn = pool.acquire().await.expect("conn");
        for _ in 0..101 {
            outcome_report(&mut conn, wf, Some(c.bob), false).await;
        }
    }
    let shared = share_workflow(&pool, &c.s, c.alice, wf, c.team, true)
        .await
        .expect("a share's preview");
    let published = publicize(&pool, &c.s, c.alice, &plan, &[wf], true)
        .await
        .expect("a publish's preview");
    for said in [shared, published] {
        let row = &said["plan"]["effects"]["workflows"][0];
        assert_eq!(row["reports_by_others"], 101);
        let named = row["reports_by_others_named"].as_array().map(Vec::len);
        assert_eq!(named, Some(100));
    }
}

/// `workflow_ids` takes at most 500 ids, and more are refused before any is
/// looked up.
#[sqlx::test(migrations = "../../migrations")]
async fn more_than_500_workflow_ids_are_refused(pool: PgPool) {
    let c = cast(&pool, "wfx").await;
    let ids: Vec<Uuid> = (0..501).map(|_| Uuid::new_v4()).collect();
    let err = publicize(&pool, &c.s, c.alice, &[], &ids, true)
        .await
        .expect_err("too many");
    assert!(err.message.contains("at most 500 UUIDs"), "{err:?}");
    let err = publicize(&pool, &c.s, c.alice, &[], &ids[..500], true)
        .await
        .expect_err("none of them exists");
    assert!(err.message.contains("not found"), "{err:?}");
}

/// A plan edit holds the row, then takes the claims. A publicize that starts
/// meanwhile waits for the row before it holds any claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_waits_for_the_row_before_it_holds_a_claim(pool: PgPool) {
    let c = cast(&pool, "wfw").await;
    let wf = ingest(&pool, &c.s, c.alice, c.home, "wfw-order", 0).await;
    let plan = plan_claims(&pool, &[wf], false).await;
    let mut edit = pool.begin().await.expect("edit");
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
        .bind(wf)
        .execute(&mut *edit)
        .await
        .expect("the row");
    let named = [wf];
    let publishing = publicize(&pool, &c.s, c.alice, &plan, &named, false);
    tokio::pin!(publishing);
    until_it_waits(&pool, &mut publishing).await;
    sqlx::query("SELECT id FROM claims WHERE id = ANY($1) FOR UPDATE NOWAIT")
        .bind(&plan)
        .execute(&mut *edit)
        .await
        .expect("no claim is held by the waiting call");
    edit.rollback().await.expect("rollback");
    let done = publishing.await.expect("then it goes on");
    assert_eq!(outcome_of(&done, wf), "publicized", "{done}");
}
