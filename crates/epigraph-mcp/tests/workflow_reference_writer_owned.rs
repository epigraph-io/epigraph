//! Workflow references and `executes` edges after migration 413 (backlog
//! 0239f852; operator ruling 2026-12-06, option 1), driven through the MCP
//! tools on the APPLICATION ROLE, where row security is in force (a
//! superuser pool bypasses every policy). A both-public edge with a workflow
//! end is owned by its SOURCE end's group.
//!
//! Before: a reference between two public workflows, and a public plan's
//! `executes` edge onto a public step, were world-owned (outside
//! `epigraph_edge_writer_scope`), so nobody but a maintenance session could
//! patch or retract them; and `link_hierarchical` / `link_alternative`
//! refused every reference touching a non-public workflow ("is not public"),
//! a refusal written when the edges trigger met a workflow end as public.
//!
//! Two MCP servers with different signing agents share one database, both on
//! `epigraph_app`: A (the writer) and Z (a bystander in no group of A's). Both
//! declare their signer (`--agent-key`): the stdio workflow gate refuses every
//! mutation of an existing workflow to a server whose agent is generated per
//! process (backlog a37edb42), so an undeclared Z could not write the
//! reference (1) pins.
//!
//! 1. A's public -> public references (`invokes`, `depends_on`, `related_to`,
//!    `alternative_of`) and `store_workflow`'s `executes` edges are owned by
//!    the source workflow's group, A's; Z is refused `not_owner`; A patches
//!    and retracts its own. Z's reference FROM its own workflow TO A's is
//!    Z's group's (the source end), not A's.
//! 2. A group-private -> group-private reference between two workflows of A's
//!    group is admitted, owned by that group, and Z cannot find it.
//! 3. A reference to a workflow private to a group A only READS is refused by
//!    name with nothing written, the co-owned meet row security would admit
//!    included; promoted to writer, A's same call is admitted.
//! 4. The generic edge tools refuse a PUBLIC plan's `executes` edges to
//!    everyone, their owner A included (`WEX01`, backlog 526f35fd); A takes a
//!    step out of the plan with `delete_step`, under its workflow authority.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::edge_mutation::{do_delete_edge, do_patch_edge};
use epigraph_mcp::tools::link_alternative::do_link_alternative;
use epigraph_mcp::tools::link_hierarchical::do_link_hierarchical;
use epigraph_mcp::types::{
    DeleteEdgeParams, LinkAlternativeParams, LinkHierarchicalParams, PatchEdgeParams,
    StoreWorkflowParams,
};
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_pools(pool: &PgPool) -> (PgPool, ScopedPool) {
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
    (plain, scoped)
}

struct Side {
    server: EpiGraphMcpFull,
    agent: Uuid,
    group: Uuid,
}

impl Side {
    /// The caller's viewer, resolved now (after any membership change).
    async fn viewer(&self) -> Viewer {
        epigraph_mcp::tools::viewer::request_viewer(&self.server, None)
            .await
            .expect("stdio viewer")
    }
}

/// Z's declared signing key, distinct from A's (`build_scoped_test_server`'s).
const Z_SEED: u8 = 0x7B;

async fn sides(pool: &PgPool) -> (Side, Side) {
    let (plain, scoped) = app_role_pools(pool).await;
    let z_server = EpiGraphMcpFull::new(
        plain.clone(),
        AgentSigner::from_bytes(&[Z_SEED; 32]).expect("Z's signer"),
        McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone()),
        /* read_only */ false,
    )
    .with_scoped_pool(scoped.clone());
    let mut out = Vec::new();
    for server in [
        build_scoped_test_server(plain.clone(), scoped.clone()),
        z_server,
    ] {
        let agent = server.server_agent_id().await.expect("server agent");
        let group = personal_group_of(pool, agent).await;
        out.push(Side {
            server,
            agent,
            group,
        });
    }
    let z = out.pop().expect("Z");
    let a = out.pop().expect("A");
    assert_ne!(a.group, z.group, "two writers, two groups");
    (a, z)
}

fn tenancy(visibility: &str, group: Uuid) -> epigraph_ingest::workflow::WorkflowTenancy {
    serde_json::from_value(serde_json::json!({"visibility": visibility, "owner_group_id": group}))
        .expect("a workflow tenancy")
}

/// A workflow stored by `side` through `store_workflow` on the application
/// role, with the given tenancy in its own group.
async fn store(side: &Side, visibility: &str, steps: &[&str]) -> Uuid {
    store_in(side, visibility, side.group, steps).await
}

/// [`store`] into `group`.
async fn store_in(side: &Side, visibility: &str, group: Uuid, steps: &[&str]) -> Uuid {
    let viewer = side.viewer().await;
    let stored = epigraph_mcp::tools::workflows::store_workflow(
        &side.server,
        &viewer,
        StoreWorkflowParams {
            tenancy: Some(tenancy(visibility, group)),
            goal: format!("writer-owned workflow reference probe {}", Uuid::new_v4()),
            steps: steps.iter().map(|s| (*s).to_string()).collect(),
            prerequisites: None,
            expected_outcome: None,
            confidence: None,
            tags: None,
            force_new: None,
        },
        None,
    )
    .await
    .expect("store_workflow on the application role");
    parse_uuid_field(&first_text(&stored), "workflow_id")
}

fn link(source: Uuid, target: Uuid, relationship: &str) -> LinkHierarchicalParams {
    LinkHierarchicalParams {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: relationship.to_string(),
        source_type: Some("workflow".to_string()),
        target_type: Some("workflow".to_string()),
        ..Default::default()
    }
}

fn rivals(a: Uuid, b: Uuid) -> LinkAlternativeParams {
    LinkAlternativeParams {
        claim_a: a.to_string(),
        claim_b: b.to_string(),
        source_type: Some("workflow".to_string()),
        target_type: Some("workflow".to_string()),
        ..Default::default()
    }
}

#[derive(Debug)]
struct Linked {
    edge: Uuid,
    owned_by_caller: Option<bool>,
}

/// Write `relationship` between `w1` and `w2` as `side` (`alternative_of`
/// through `link_alternative`, the rest through `link_hierarchical`).
async fn write(side: &Side, w1: Uuid, w2: Uuid, relationship: &str) -> Result<Linked, String> {
    let viewer = side.viewer().await;
    let result = if relationship == "alternative_of" {
        do_link_alternative(&side.server, &viewer, rivals(w1, w2), None).await
    } else {
        do_link_hierarchical(&side.server, &viewer, link(w1, w2, relationship), None).await
    };
    let json = first_text(&result.map_err(|e| e.message.to_string())?);
    Ok(Linked {
        edge: parse_uuid_field(&json, "edge_id"),
        owned_by_caller: json["owned_by_caller"].as_bool(),
    })
}

/// `(owner_group_id, visibility, co_owner_group_id, valid_to IS NULL)`.
async fn state(pool: &PgPool, edge: Uuid) -> (Uuid, String, Option<Uuid>, bool) {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id, valid_to IS NULL \
           FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge state")
}

/// Every edge between `a` and `b`, either direction, any state.
async fn edges_between(pool: &PgPool, a: Uuid, b: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM edges \
          WHERE (source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

fn patch(e: Uuid) -> PatchEdgeParams {
    PatchEdgeParams {
        edge_id: e.to_string(),
        valid_to: None,
        properties: Some(serde_json::json!({"note": "patched"})),
    }
}

fn delete(e: Uuid) -> DeleteEdgeParams {
    DeleteEdgeParams {
        edge_id: e.to_string(),
    }
}

const REFERENCES: [&str; 4] = ["invokes", "depends_on", "related_to", "alternative_of"];

/// (1) A's both-public workflow edges are A's: the four references and the
/// `executes` edges `store_workflow` writes. Z is refused `not_owner` and
/// writes nothing; A patches and retracts its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writers_public_workflow_references_are_its_own(pool: PgPool) {
    let (a, z) = sides(&pool).await;
    let executes: Vec<(Uuid, String)> = {
        let w = store(&a, "public", &["first public step", "second public step"]).await;
        sqlx::query_as(
            "SELECT owner_group_id, visibility::text FROM edges \
              WHERE source_id = $1 AND relationship = 'executes' AND valid_to IS NULL",
        )
        .bind(w)
        .fetch_all(&pool)
        .await
        .expect("the plan's executes edges")
    };
    assert!(
        !executes.is_empty(),
        "CALIBRATION: the plan has executes edges"
    );
    for (owner, vis) in &executes {
        assert_eq!(
            (*owner, vis.as_str()),
            (a.group, "public"),
            "store_workflow's executes edge onto a public step is its writer's"
        );
    }

    for rel in REFERENCES {
        let w1 = store(&a, "public", &[&format!("{rel} source step")]).await;
        let w2 = store(&a, "public", &[&format!("{rel} target step")]).await;
        let linked = write(&a, w1, w2, rel)
            .await
            .unwrap_or_else(|e| panic!("{rel}: A links two public workflows: {e}"));
        assert_eq!(
            state(&pool, linked.edge).await,
            (a.group, "public".to_string(), None, true),
            "{rel}: owned by A's group, still public"
        );
        if rel != "alternative_of" {
            assert_eq!(linked.owned_by_caller, Some(true), "{rel}: {linked:?}");
        }

        // Z reads it and is refused by name, nothing written.
        let z_viewer = z.viewer().await;
        let e = do_patch_edge(&z.server, &z_viewer, patch(linked.edge), None)
            .await
            .expect_err("not Z's to patch");
        assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{rel}: {e:?}");
        assert_eq!(
            e.data.clone().expect("not_owner data")["rule"],
            "owned_by_another_writer",
            "{rel}: {e:?}"
        );
        let e = do_delete_edge(&z.server, &z_viewer, delete(linked.edge), None)
            .await
            .expect_err("not Z's to retract");
        assert_eq!(
            e.data.clone().expect("not_owner data")["rule"],
            "owned_by_another_writer",
            "{rel}: {e:?}"
        );
        assert!(state(&pool, linked.edge).await.3, "{rel}: still in force");

        // A patches and retracts its own.
        let a_viewer = a.viewer().await;
        do_patch_edge(&a.server, &a_viewer, patch(linked.edge), None)
            .await
            .unwrap_or_else(|e| panic!("{rel}: A patches its reference: {}", e.message));
        do_delete_edge(&a.server, &a_viewer, delete(linked.edge), None)
            .await
            .unwrap_or_else(|e| panic!("{rel}: A retracts its reference: {}", e.message));
        assert!(!state(&pool, linked.edge).await.3, "{rel}: retracted");
        let note: Option<String> =
            sqlx::query_scalar("SELECT properties->>'note' FROM edges WHERE id = $1")
                .bind(linked.edge)
                .fetch_one(&pool)
                .await
                .expect("note");
        assert_eq!(note.as_deref(), Some("patched"), "{rel}");
    }

    // The source end decides, not the target: Z's reference from its own
    // public workflow to A's is Z's group's.
    let wa = store(&a, "public", &["a referenced step"]).await;
    let wz = store(&z, "public", &["a referring step"]).await;
    let linked = write(&z, wz, wa, "invokes")
        .await
        .unwrap_or_else(|e| panic!("Z references A's public workflow from its own: {e}"));
    assert_eq!(
        state(&pool, linked.edge).await,
        (z.group, "public".to_string(), None, true),
        "the referrer (source end) owns its reference"
    );
    assert_eq!(linked.owned_by_caller, Some(true), "{linked:?}");
}

/// (2) A group-private -> group-private reference between two workflows of
/// A's own group is admitted and owned by that group; Z, outside it, cannot
/// find the edge (row security), and no public edge names either workflow.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_reference_within_the_writers_group_is_admitted_and_hidden(pool: PgPool) {
    let (a, z) = sides(&pool).await;
    for rel in REFERENCES {
        let w1 = store(&a, "group", &[&format!("{rel} private source step")]).await;
        let w2 = store(&a, "group", &[&format!("{rel} private target step")]).await;
        let linked = write(&a, w1, w2, rel)
            .await
            .unwrap_or_else(|e| panic!("{rel}: a private-to-private reference: {e}"));
        assert_eq!(
            state(&pool, linked.edge).await,
            (a.group, "group".to_string(), None, true),
            "{rel}: the workflows' group owns it"
        );
        if rel != "alternative_of" {
            assert_eq!(linked.owned_by_caller, Some(true), "{rel}: {linked:?}");
        }

        let z_viewer = z.viewer().await;
        for e in [
            do_patch_edge(&z.server, &z_viewer, patch(linked.edge), None)
                .await
                .expect_err("Z cannot patch what it cannot read"),
            do_delete_edge(&z.server, &z_viewer, delete(linked.edge), None)
                .await
                .expect_err("Z cannot retract what it cannot read"),
        ] {
            assert!(e.message.contains("not found"), "{rel}: {e:?}");
            assert!(
                e.data.as_ref().is_none_or(|d| d.get("rule").is_none()),
                "{rel}: no not_owner oracle: {e:?}"
            );
        }
        let public_naming: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM edges WHERE visibility = 'public' \
               AND (source_id = ANY($1) OR target_id = ANY($1))",
        )
        .bind(vec![w1, w2])
        .fetch_one(&pool)
        .await
        .expect("count public edges");
        assert_eq!(
            public_naming, 0,
            "{rel}: no public edge names either workflow"
        );
    }
}

/// A keyed team group (a keyless one counts only operated agents as live
/// members) with `member` in `role`.
async fn team(pool: &PgPool, member: Uuid, role: &str) -> Uuid {
    let team = Uuid::new_v4();
    let key: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(team)
    .bind(format!("0239f852 read-only team {team}"))
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed a team group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(team)
    .bind(member)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed the membership");
    team
}

async fn set_role(pool: &PgPool, team: Uuid, agent: Uuid, role: &str) {
    sqlx::query("UPDATE group_memberships SET role = $3 WHERE group_id = $1 AND agent_id = $2")
        .bind(team)
        .bind(agent)
        .bind(role)
        .execute(pool)
        .await
        .expect("change the membership role");
}

/// A team `reader` only reads, and a group-private workflow in it.
async fn read_only_team_workflow(pool: &PgPool, reader: Uuid) -> (Uuid, Uuid) {
    let team = team(pool, reader, "reader").await;
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a team goal', 'group', $3)",
    )
    .bind(workflow)
    .bind(format!("0239f852-team-{workflow}"))
    .bind(team)
    .execute(pool)
    .await
    .expect("seed the team's private workflow");
    (team, workflow)
}

/// (3) A reads, but cannot write, the group a workflow is private to. Every
/// reference to it is refused by name with nothing written: from A's public
/// workflow (the meet is the team's: row security would refuse it too) and
/// from A's own private workflow (a CO-OWNED meet, which row security would
/// admit: the refusal is the tool's). Calibration: promoted to writer, A's
/// same calls are admitted, so the refusal came from the write scope.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reference_into_a_group_the_writer_only_reads_is_refused(pool: PgPool) {
    let (a, _z) = sides(&pool).await;
    let public = store(&a, "public", &["public caller step"]).await;
    let private = store(&a, "group", &["private caller step"]).await;
    let (team, theirs) = read_only_team_workflow(&pool, a.agent).await;
    let a_viewer = a.viewer().await;
    assert!(
        epigraph_db::WorkflowRepository::viewer_reads_row(
            &mut pool.acquire().await.expect("conn"),
            &a_viewer,
            theirs
        )
        .await
        .expect("read"),
        "CALIBRATION: A reads the team's workflow"
    );
    assert!(
        !a_viewer.writable_groups().contains(&team),
        "CALIBRATION: A does not write the team"
    );

    for own in [private, public] {
        for rel in REFERENCES {
            let e = write(&a, own, theirs, rel)
                .await
                .expect_err("a reference into a read-only group is refused");
            assert!(
                e.contains("cannot write") && e.contains(&theirs.to_string()),
                "{rel}: refused by name: {e}"
            );
            assert_eq!(
                edges_between(&pool, own, theirs).await,
                0,
                "{rel}: nothing written"
            );
        }
    }

    set_role(&pool, team, a.agent, "writer").await;
    let linked = write(&a, public, theirs, "depends_on")
        .await
        .unwrap_or_else(|e| panic!("a writer of the team may reference its workflow: {e}"));
    assert_eq!(
        state(&pool, linked.edge).await,
        (team, "group".to_string(), None, true),
        "the team's edge"
    );
    let linked = write(&a, private, theirs, "invokes")
        .await
        .unwrap_or_else(|e| panic!("a writer of both groups may co-own the reference: {e}"));
    assert_eq!(
        state(&pool, linked.edge).await,
        (a.group, "group".to_string(), Some(team), true),
        "the co-owned meet"
    );
}

fn executes(plan: Uuid, step: Uuid) -> LinkHierarchicalParams {
    let mut params = link(plan, step, "executes");
    params.target_type = Some("claim".to_string());
    params
}

/// (3, the claim end) An `executes` from A's own private plan onto a step
/// private to a group A only READS is the same co-owned meet row security
/// admits: refused by name with nothing written. The step is A's own and
/// step-shaped (A stored it into the team while a writer there), so only the
/// write scope stands between it and the edge; promoted back, A's same call
/// is admitted, co-owned.
#[sqlx::test(migrations = "../../migrations")]
async fn an_executes_onto_a_step_of_a_group_the_writer_only_reads_is_refused(pool: PgPool) {
    let (a, _z) = sides(&pool).await;
    let team = team(&pool, a.agent, "writer").await;
    let teams = store_in(&a, "group", team, &["a team step"]).await;
    let step: Uuid = sqlx::query_scalar(
        "SELECT e.target_id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' AND c.content = 'a team step' \
            AND e.valid_to IS NULL",
    )
    .bind(teams)
    .fetch_one(&pool)
    .await
    .expect("the team plan's step");
    let (vis, owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(step)
            .fetch_one(&pool)
            .await
            .expect("the step's tenancy");
    assert_eq!((vis.as_str(), owner), ("group", team), "CALIBRATION");
    let plan = store(&a, "group", &["own private step"]).await;
    set_role(&pool, team, a.agent, "reader").await;

    let viewer = a.viewer().await;
    let e = do_link_hierarchical(&a.server, &viewer, executes(plan, step), None)
        .await
        .expect_err("an executes onto a read-only group's step is refused");
    assert!(
        e.message.contains("cannot write") && e.message.contains(&step.to_string()),
        "refused by name: {}",
        e.message
    );
    assert_eq!(edges_between(&pool, plan, step).await, 0, "nothing written");

    set_role(&pool, team, a.agent, "writer").await;
    let viewer = a.viewer().await;
    let linked = do_link_hierarchical(&a.server, &viewer, executes(plan, step), None)
        .await
        .unwrap_or_else(|e| panic!("a writer of both groups may: {}", e.message));
    let edge = parse_uuid_field(&first_text(&linked), "edge_id");
    assert_eq!(
        state(&pool, edge).await,
        (a.group, "group".to_string(), Some(team), true),
        "the co-owned meet"
    );
}

/// (4) Backlog 526f35fd (MAJOR 1 of the 0239f852 review): since 413 a PUBLIC
/// plan's `executes` edges are not world-owned, so row security alone would
/// let their owner rewrite a `plan_index` or retract a membership through the
/// generic edge tools, which look at no relationship and no workflow
/// authority. The guard in the shared repo path refuses both tools on such an
/// edge with `WEX01`, to Z (who reads the plan) and to A (who OWNS the edge,
/// so row security admits it: this is the call that tells the guard from row
/// security), and writes nothing. A takes the step out with `delete_step`,
/// which checks its authority over the workflow and retires the edge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_plans_executes_edges_are_refused_to_the_generic_edge_tools(pool: PgPool) {
    let (a, z) = sides(&pool).await;
    let w = store(&a, "public", &["first guarded step"]).await;
    let name: String = sqlx::query_scalar("SELECT canonical_name FROM workflows WHERE id = $1")
        .bind(w)
        .fetch_one(&pool)
        .await
        .expect("the plan's canonical name");
    let first: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND relationship = 'executes' \
            AND valid_to IS NULL ORDER BY id LIMIT 1",
    )
    .bind(w)
    .fetch_one(&pool)
    .await
    .expect("the stored plan's executes edge");
    // A second step through add_step, which gives it a step lineage that
    // delete_step can name.
    let a_viewer = a.viewer().await;
    let added = epigraph_mcp::tools::step_ops::add_step(
        &a.server,
        &a_viewer,
        epigraph_mcp::tools::step_ops::AddStepParams {
            canonical_name: name.clone(),
            step_text: "second guarded step".to_string(),
            position: None,
        },
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("A adds a step to its public plan: {}", e.message));
    let second_step = parse_uuid_field(&first_text(&added), "step_claim_id");
    let second: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'executes' AND valid_to IS NULL",
    )
    .bind(w)
    .bind(second_step)
    .fetch_one(&pool)
    .await
    .expect("the added step's executes edge");
    assert_eq!(
        state(&pool, first).await,
        (a.group, "public".to_string(), None, true),
        "PREMISE: the edge is A's own, so row security alone would admit A's patch"
    );
    let index_of = |edge: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT properties->>'plan_index' FROM edges WHERE id = $1",
            )
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("plan_index")
        }
    };
    let before = index_of(first).await;
    let reindex = |e: Uuid| PatchEdgeParams {
        edge_id: e.to_string(),
        valid_to: None,
        properties: Some(serde_json::json!({"plan_index": 7})),
    };
    let assert_wex01 = |who: &str, e: epigraph_mcp::errors::McpError| {
        assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{who}: {e:?}");
        let data = e.data.clone().expect("coded data");
        assert_eq!(data["code"], "WEX01", "{who}: {e:?}");
        assert_eq!(data["kind"], "forbidden", "{who}: {e:?}");
        assert!(
            e.message.contains("delete_step"),
            "{who}: names the remedy: {e:?}"
        );
    };

    for side in [&z, &a] {
        let who = if side.agent == a.agent {
            "A (owner)"
        } else {
            "Z"
        };
        let viewer = side.viewer().await;
        let e = do_patch_edge(&side.server, &viewer, reindex(first), None)
            .await
            .expect_err("a public plan's executes edge is not patched by patch_edge");
        assert_wex01(who, e);
        let e = do_delete_edge(&side.server, &viewer, delete(second), None)
            .await
            .expect_err("a public plan's executes edge is not retracted by delete_edge");
        assert_wex01(who, e);
    }
    assert_eq!(index_of(first).await, before, "nothing was rewritten");
    assert!(state(&pool, second).await.3, "nothing was retracted");

    // A, the plan's submitter, takes the step out through delete_step.
    let lineage: Option<Uuid> =
        sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
            .bind(second_step)
            .fetch_one(&pool)
            .await
            .expect("the step's lineage");
    let lineage = lineage.expect("PREMISE: add_step gives the step a lineage");
    epigraph_mcp::tools::step_ops::delete_step(
        &a.server,
        &a_viewer,
        epigraph_mcp::tools::step_ops::DeleteStepParams {
            canonical_name: name,
            step_lineage_id: lineage.to_string(),
        },
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("A takes its step out with delete_step: {}", e.message));
    assert!(
        !state(&pool, second).await.3,
        "delete_step retired the executes edge"
    );
    assert!(
        state(&pool, first).await.3,
        "the other step stays in the plan"
    );
}
