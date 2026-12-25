//! The workflow tools under migration 482 (backlog 63018764): a link out of a
//! public claim belongs to the group that owns the claim, and whoever the plan
//! gate admits still edits the plan. The chain links such an edit writes
//! between the plan's own claims go through 482's definer; no other tool does.
//!
//! The server under test holds the APPLICATION role only. What these pin:
//! * `add_step` and `improve_workflow_hierarchy` by the audited `claims:admin`
//!   arm on a team's public plan: every link out of a claim is owned by that
//!   claim's group;
//! * a team writer edits on after a step another group owns;
//! * a caller the gate refuses writes nothing;
//! * `link_hierarchical` and `link_epistemic` between the same claims, by the
//!   same admin, are refused `LNK01`.
//!
//! The definer's own checks are in
//! `crates/epigraph-db/tests/workflow_plan_claim_link_482.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::step_ops::AddStepParams;
use epigraph_mcp::types::{
    ImproveWorkflowHierarchyParams, IngestWorkflowParams, LinkEpistemicParams,
    LinkHierarchicalParams,
};
use rmcp::model::CallToolResult;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const NAME: &str = "m482-plan-links";

async fn app_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: row security binds epigraph_app");
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    common::build_scoped_test_server(plain, scoped)
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: ["claims:read", "claims:write", "edges:write"]
            .map(String::from)
            .to_vec(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// One phase whose steps are `steps`, in order.
fn extraction(steps: &[&str], generation: u32) -> epigraph_ingest::workflow::WorkflowExtraction {
    let steps: Vec<_> = steps
        .iter()
        .map(|s| {
            json!({"compound": s, "rationale": "r", "operations": [], "generality": [],
                   "confidence": 0.8})
        })
        .collect();
    serde_json::from_value(json!({
        "source": {"canonical_name": NAME, "goal": "Edit a team's public plan",
                   "generation": generation, "metadata": {}},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": "The one phase", "steps": steps}],
        "relationships": []
    }))
    .expect("extraction")
}

struct Cast {
    pool: PgPool,
    server: EpiGraphMcpFull,
    team: Uuid,
    writer: Uuid,
    outsider: Uuid,
    /// A live `claims:admin` token whose agent writes no team.
    admin: AuthContext,
    admin_viewer: Viewer,
}

/// The team's writer has published `NAME` generation 0, public in the team.
async fn cast(pool: PgPool) -> Cast {
    let (lead, _) = fixture::seed_human_operator(&pool, "m482-lead").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "m482-writer").await;
    let (outsider, _) = fixture::seed_human_operator(&pool, "m482-outsider").await;
    let team = fixture::verb_team_group(&pool, "m482 plan team", lead).await;
    fixture::verb_team_group_add(&pool, team, writer, "writer").await;
    let server = app_server(&pool).await;
    let viewer = Viewer::resolve(&pool, writer).await.expect("viewer");
    tools::workflow_ingest::ingest_workflow(
        &server,
        &viewer,
        IngestWorkflowParams {
            extraction: extraction(&["The first step", "The second step"], 0),
            tenancy: Some(common::public_tenancy(team)),
            embed: None,
            force_new: None,
        },
        Some(&token(writer)),
    )
    .await
    .expect("PREMISE: the team's plan");
    let (admin, admin_viewer) = common::granted_server_admin(&server, &pool).await;
    Cast {
        pool,
        server,
        team,
        writer,
        outsider,
        admin,
        admin_viewer,
    }
}

/// One claim -> claim link: `(id, relationship, source content, its owner, the
/// source claim's owner, public, signed)`.
type Link = (Uuid, String, String, Uuid, Uuid, bool, bool);

impl Cast {
    async fn add(&self, who: Option<Uuid>, text: &str) -> Result<CallToolResult, McpError> {
        let params = AddStepParams {
            canonical_name: NAME.to_string(),
            step_text: text.to_string(),
            position: None,
        };
        match who {
            Some(agent) => {
                let viewer = Viewer::resolve(&self.pool, agent).await.expect("viewer");
                tools::step_ops::add_step(&self.server, &viewer, params, Some(&token(agent))).await
            }
            None => {
                tools::step_ops::add_step(
                    &self.server,
                    &self.admin_viewer,
                    params,
                    Some(&self.admin),
                )
                .await
            }
        }
    }

    async fn links(&self) -> Vec<Link> {
        sqlx::query_as(
            "SELECT e.id, e.relationship, s.content, e.owner_group_id, s.owner_group_id, \
                    e.visibility::text = 'public', e.signature IS NOT NULL \
               FROM edges e JOIN claims s ON s.id = e.source_id \
              WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
              ORDER BY e.created_at, e.id",
        )
        .fetch_all(&self.pool)
        .await
        .expect("links")
    }

    /// The links written since `before`, each checked to be public, signed and
    /// its source claim's group's: `(relationship, source content, owner)`.
    async fn new_links(&self, before: &[Link]) -> Vec<(String, String, Uuid)> {
        let mut out: Vec<_> = self
            .links()
            .await
            .into_iter()
            .filter(|l| !before.iter().any(|b| b.0 == l.0))
            .map(|(id, rel, source, owner, source_owner, public, signed)| {
                assert!(public && signed, "{rel} from {source:?} ({id})");
                assert_eq!(owner, source_owner, "{rel} from {source:?}");
                (rel, source, owner)
            })
            .collect();
        out.sort();
        out
    }

    async fn rows(&self) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                    (SELECT count(*) FROM workflows), (SELECT count(*) FROM security_events)",
        )
        .fetch_one(&self.pool)
        .await
        .expect("rows")
    }

    async fn claim(&self, content: &str) -> Uuid {
        sqlx::query_scalar("SELECT id FROM claims WHERE content = $1 ORDER BY created_at LIMIT 1")
            .bind(content)
            .fetch_one(&self.pool)
            .await
            .expect("the claim")
    }
}

fn written(rel: &str, source: &str, owner: Uuid) -> (String, String, Uuid) {
    (rel.to_string(), source.to_string(), owner)
}

#[sqlx::test(migrations = "../../migrations")]
async fn add_step_links_the_plans_own_claims_for_every_admitted_caller(pool: PgPool) {
    let c = cast(pool).await;
    let before = c.links().await;
    c.add(None, "The admin's step")
        .await
        .expect("the admin edits");
    assert_eq!(
        c.new_links(&before).await,
        [
            written("decomposes_to", "The one phase", c.team),
            written("step_follows", "The second step", c.team),
        ],
        "both links start at the team's claims and are the team's"
    );
    let admins: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE content = 'The admin''s step'")
            .fetch_one(&c.pool)
            .await
            .expect("the admin's step");
    assert_ne!(admins, c.team, "PREMISE: another group owns the new step");

    let before = c.links().await;
    c.add(Some(c.writer), "The writer's step")
        .await
        .expect("a team writer edits on");
    assert_eq!(
        c.new_links(&before).await,
        [
            written("decomposes_to", "The one phase", c.team),
            written("step_follows", "The admin's step", admins),
        ],
        "each link is its source claim's group's"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_by_the_admin_arm_links_from_the_teams_reused_claims(pool: PgPool) {
    let c = cast(pool).await;
    let before = c.links().await;
    tools::workflow_ingest::improve_workflow_hierarchy(
        &c.server,
        &c.admin_viewer,
        ImproveWorkflowHierarchyParams {
            parent_canonical_name: NAME.to_string(),
            extraction: extraction(&["The first step", "The second step", "A third step"], 0),
        },
        Some(&c.admin),
    )
    .await
    .expect("the admin improves the plan");
    let new = c.new_links(&before).await;
    for link in [
        written("decomposes_to", "The one phase", c.team),
        written("step_follows", "The second step", c.team),
    ] {
        assert!(new.contains(&link), "{link:?} in {new:?}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_the_plan_gate_refuses_writes_nothing(pool: PgPool) {
    let c = cast(pool).await;
    let before = c.rows().await;
    let refused = c
        .add(Some(c.outsider), "An outsider's step")
        .await
        .expect_err("no writer of the plan's group");
    assert!(
        !refused.message.contains("LNK01"),
        "the gate's: {refused:?}"
    );
    assert_eq!(c.rows().await, before);
}

/// The admin arm is the workflow tools' alone: the same admin, linking two of
/// the plan's own claims through a link tool, meets the rule.
#[sqlx::test(migrations = "../../migrations")]
async fn the_link_tools_keep_the_rule_between_a_plans_claims(pool: PgPool) {
    let c = cast(pool).await;
    let (phase, second) = (
        c.claim("The one phase").await,
        c.claim("The second step").await,
    );
    let before = c.rows().await;
    let mut admin = c.admin.clone();
    admin.scopes = ["claims:admin", "claims:write", "edges:write"]
        .map(String::from)
        .to_vec();
    let hierarchical = tools::link_hierarchical::link_hierarchical(
        &c.server,
        &c.admin_viewer,
        LinkHierarchicalParams {
            source_claim_id: second.to_string(),
            target_claim_id: phase.to_string(),
            relationship: "section_follows".to_string(),
            source_type: None,
            target_type: None,
            at_step: None,
            properties: None,
        },
        Some(&admin),
    )
    .await;
    let epistemic = tools::link_epistemic::link_epistemic(
        &c.server,
        &c.admin_viewer,
        LinkEpistemicParams {
            source_claim_id: phase.to_string(),
            target_claim_id: second.to_string(),
            relationship: "supports".to_string(),
            properties: Some(json!({"strength": 0.8})),
        },
        Some(&admin),
    )
    .await;
    for (tool, outcome) in [
        ("link_hierarchical", hierarchical),
        ("link_epistemic", epistemic),
    ] {
        let refused = outcome.expect_err(tool);
        assert!(refused.message.contains("LNK01"), "{tool}: {refused:?}");
    }
    assert_eq!(c.rows().await, before, "nothing written");
}
