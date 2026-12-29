//! The workflow tools under migration 482 (backlog 63018764): a link out of a
//! public claim belongs to the group that owns the claim, and whoever the plan
//! gate admits still edits the plan. The chain links such an edit writes
//! between the plan's own claims, and the one a mid-chain insert takes out, go
//! through 482's definers; no other tool does.
//!
//! The server under test holds the APPLICATION role only. What these pin:
//! * `add_step` and `improve_workflow_hierarchy` by the audited `claims:admin`
//!   arm on a team's public plan: every link out of a claim is owned by that
//!   claim's group;
//! * a team writer edits on after a step another group owns;
//! * a step inserted between two others, or put back after its removal, leaves
//!   one unbroken chain, whoever owns the link it replaces;
//! * a caller the gate refuses writes nothing;
//! * a second team's generation orders and nests its plan around the first
//!   team's reused claims, and states nothing else out of them (523);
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
    /// The workflow the calls below are about: `NAME`, unless a test makes more.
    name: std::sync::Mutex<String>,
    server: EpiGraphMcpFull,
    /// Another application-role pool, for a second session.
    scoped: ScopedPool,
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
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    Cast {
        pool,
        name: NAME.to_string().into(),
        server,
        scoped,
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
    fn name(&self) -> String {
        self.name.lock().expect("name").clone()
    }

    async fn add(&self, who: Option<Uuid>, text: &str) -> Result<CallToolResult, McpError> {
        self.add_at(who, text, None).await
    }

    async fn add_at(
        &self,
        who: Option<Uuid>,
        text: &str,
        position: Option<u32>,
    ) -> Result<CallToolResult, McpError> {
        let params = AddStepParams {
            canonical_name: self.name(),
            step_text: text.to_string(),
            position,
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

    /// The steps in `step_follows` order, which must be one unbroken chain:
    /// no step has two successors or two predecessors, and one walk meets
    /// every link.
    async fn chain(&self) -> Vec<String> {
        let links: Vec<(String, String)> = sqlx::query_as(
            "SELECT s.content, t.content FROM edges e \
               JOIN claims s ON s.id = e.source_id JOIN claims t ON t.id = e.target_id \
              WHERE e.relationship = 'step_follows'",
        )
        .fetch_all(&self.pool)
        .await
        .expect("the chain");
        let next: std::collections::HashMap<_, _> = links.iter().cloned().collect();
        assert_eq!(next.len(), links.len(), "one successor each: {links:?}");
        let heads: Vec<_> = next
            .keys()
            .filter(|s| !next.values().any(|t| t == *s))
            .collect();
        let [head] = heads.as_slice() else {
            panic!("one first step: {links:?}")
        };
        let mut out = vec![(*head).clone()];
        while let Some(t) = next.get(out.last().expect("a step")) {
            out.push(t.clone());
        }
        assert_eq!(out.len(), links.len() + 1, "one chain: {links:?}");
        out
    }

    /// The removals 482's definer recorded: `(arm, source content, its owner)`.
    async fn removals(&self) -> Vec<(String, String, Uuid)> {
        sqlx::query_as(
            "SELECT ev.details->>'arm', s.content, (ev.details->>'edge_owner')::uuid \
               FROM security_events ev \
               JOIN claims s ON s.id = (ev.details->>'source_claim_id')::uuid \
              WHERE ev.event_type = 'workflows.plan_step_link_remove' ORDER BY ev.created_at",
        )
        .fetch_all(&self.pool)
        .await
        .expect("removals")
    }

    /// The group that owns the step `content`.
    async fn owner(&self, content: &str) -> Uuid {
        sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE content = $1")
            .bind(content)
            .fetch_one(&self.pool)
            .await
            .expect("the step's owner")
    }

    /// A live admin member of the team.
    async fn lead(&self) -> Uuid {
        let (lead, _) = fixture::seed_human_operator(&self.pool, "m482-lead2").await;
        fixture::verb_team_group_add(&self.pool, self.team, lead, "admin").await;
        lead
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
    for position in [None, Some(1)] {
        let refused = c
            .add_at(Some(c.outsider), "An outsider's step", position)
            .await
            .expect_err("no writer of the plan's group");
        assert!(
            !refused.message.contains("LNK01"),
            "the gate's: {refused:?}"
        );
        assert_eq!(c.rows().await, before);
    }
}

/// A team writer, then a team admin, insert after a step the admin arm added,
/// whose links are the admin's own group's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_teams_members_insert_after_a_step_another_group_owns(pool: PgPool) {
    let c = cast(pool).await;
    c.add(None, "X").await.expect("the admin appends");
    c.add(Some(c.writer), "Y")
        .await
        .expect("the writer appends");
    let admins = c.owner("X").await;
    assert_ne!(admins, c.team, "PREMISE: the link X -> Y is no team link");
    c.add_at(Some(c.writer), "Between", Some(3))
        .await
        .expect("a team writer inserts between X and Y");
    let removal = || ("owner_group_writer".to_string(), "X".to_string(), admins);
    assert_eq!(
        c.chain().await,
        ["The first step", "The second step", "X", "Between", "Y"]
    );
    assert_eq!(c.removals().await, [removal()]);
    let lead = c.lead().await;
    c.add_at(Some(lead), "Led", Some(3))
        .await
        .expect("a team admin inserts after X too");
    assert_eq!(
        c.chain().await,
        [
            "The first step",
            "The second step",
            "X",
            "Led",
            "Between",
            "Y"
        ]
    );
    assert_eq!(c.removals().await, [removal(), removal()]);
}

/// The admin arm inserts before the step it appended, and between two steps
/// the team ingested: both links are the team's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_arm_inserts_after_the_teams_steps(pool: PgPool) {
    let c = cast(pool).await;
    c.add(None, "X").await.expect("the admin appends");
    c.add_at(None, "Before X", Some(2))
        .await
        .expect("the admin inserts before its own step");
    assert_eq!(
        c.chain().await,
        ["The first step", "The second step", "Before X", "X"]
    );
    let removal = |after: &str| ("admin".to_string(), after.to_string(), c.team);
    assert_eq!(c.removals().await, [removal("The second step")]);
    c.add_at(None, "Early", Some(1))
        .await
        .expect("the admin inserts between two team steps");
    assert_eq!(
        c.chain().await,
        [
            "The first step",
            "Early",
            "The second step",
            "Before X",
            "X"
        ]
    );
    assert_eq!(
        c.removals().await,
        [removal("The second step"), removal("The first step")]
    );
}

/// After the admin arm's new generation, the admin inserts between a step it
/// kept from the team and its own next one. The pair both generations execute
/// keeps its link.
#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_arm_inserts_in_its_own_new_generation(pool: PgPool) {
    let c = cast(pool).await;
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
    c.add_at(None, "Between", Some(2))
        .await
        .expect("the admin inserts before its own third step");
    assert_eq!(
        c.chain().await,
        [
            "The first step",
            "The second step",
            "Between",
            "A third step"
        ]
    );
    let removals = c.removals().await;
    assert_eq!(removals.len(), 1, "{removals:?}");
    assert_eq!(
        (removals[0].1.as_str(), removals[0].2),
        ("The second step", c.team)
    );

    let shared = c.links().await;
    c.add_at(None, "Shared", Some(1))
        .await
        .expect("an insert between two steps the older generation shares");
    let kept = c.links().await;
    assert!(
        shared.iter().all(|l| kept.iter().any(|k| k.0 == l.0)),
        "no link of the older generation's chain is removed"
    );
    assert_eq!(c.removals().await.len(), 1);
}

/// A step put back elsewhere after its removal: the links of its old slot,
/// one of the team's and one of the admin's group's, go first.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_put_back_leaves_one_chain(pool: PgPool) {
    let c = cast(pool).await;
    c.add(None, "X").await.expect("the admin appends");
    c.add(Some(c.writer), "Y")
        .await
        .expect("the writer appends");
    let lead = c.lead().await;
    let lineage: Uuid =
        sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE content = 'X'")
            .fetch_one(&c.pool)
            .await
            .expect("X's lineage");
    let viewer = Viewer::resolve(&c.pool, lead).await.expect("viewer");
    tools::step_ops::delete_step(
        &c.server,
        &viewer,
        tools::step_ops::DeleteStepParams {
            canonical_name: NAME.to_string(),
            step_lineage_id: lineage.to_string(),
        },
        Some(&token(lead)),
    )
    .await
    .expect("a team admin takes X out");
    c.add(Some(c.writer), "X")
        .await
        .expect("the writer puts X back at the end");
    assert_eq!(
        c.chain().await,
        ["The first step", "The second step", "Y", "X"]
    );
    assert!(
        c.removals()
            .await
            .iter()
            .any(|r| r.0 == "owner_group_writer" && r.1 == "X" && r.2 != c.team),
        "X -> Y was the admin's group's"
    );
}

/// A link its source's group does not own (written before 482) refuses the
/// insert with nothing written, and the refusal says who can act.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_some_other_group_owns_refuses_the_insert(pool: PgPool) {
    let c = cast(pool).await;
    sqlx::query(
        "UPDATE edges SET owner_group_id = m.group_id FROM group_memberships m \
           JOIN groups g ON g.id = m.group_id AND g.kind = 'personal' \
          WHERE m.agent_id = $1 AND relationship = 'step_follows'",
    )
    .bind(c.writer)
    .execute(&c.pool)
    .await
    .expect("the link is its writer's, as before 482");
    let before = c.rows().await;
    let refused = c
        .add_at(None, "Early", Some(1))
        .await
        .expect_err("the link is neither the admin's nor the step's group's");
    assert!(
        refused.message.contains("step_follows")
            && refused
                .message
                .contains("ask a writer of the group that owns that edge"),
        "{refused:?}"
    );
    assert_eq!(c.rows().await, before, "nothing written");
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
    let succession = tools::link_epistemic::link_epistemic(
        &c.server,
        &c.admin_viewer,
        LinkEpistemicParams {
            source_claim_id: phase.to_string(),
            target_claim_id: second.to_string(),
            relationship: "shifted_to".to_string(),
            properties: None,
        },
        Some(&admin),
    )
    .await;
    let alternative = tools::link_alternative::link_alternative(
        &c.server,
        &c.admin_viewer,
        serde_json::from_value(json!({
            "claim_a": phase.to_string(),
            "claim_b": second.to_string(),
        }))
        .expect("params"),
        Some(&admin),
    )
    .await;
    for (tool, outcome) in [
        ("link_hierarchical", hierarchical),
        ("link_epistemic", epistemic),
        ("link_epistemic shifted_to", succession),
        ("link_alternative", alternative),
    ] {
        let refused = outcome.expect_err(tool);
        assert!(refused.message.contains("LNK01"), "{tool}: {refused:?}");
    }
    assert_eq!(c.rows().await, before, "nothing written");
}

/// A cross-reference of an extraction, from step `source` to step `target`.
fn cross_reference(
    mut e: epigraph_ingest::workflow::WorkflowExtraction,
    source: usize,
    target: usize,
    relationship: &str,
) -> epigraph_ingest::workflow::WorkflowExtraction {
    e.relationships = vec![serde_json::from_value(json!({
        "source_path": format!("phases/0/steps/{source}"),
        "target_path": format!("phases/0/steps/{target}"),
        "relationship": relationship,
        "rationale": "stated",
    }))
    .expect("relationship")];
    e
}

/// A new generation repeats the links its reused steps already have, in
/// whatever relationship the team wrote them. A NEW link in a relationship the
/// definer does not write is the caller's payload error: `INVALID_PARAMS`
/// naming the relationship and the accepted ones, nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_repeats_a_stored_cross_reference(pool: PgPool) {
    let c = cast(pool).await;
    let improve =
        |parent: &str, steps: &[&str], link: (usize, usize, &str)| ImproveWorkflowHierarchyParams {
            parent_canonical_name: parent.to_string(),
            extraction: cross_reference(extraction(steps, 0), link.0, link.1, link.2),
        };
    let steps = ["The first step", "The second step", "A third step"];
    let viewer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
    tools::workflow_ingest::improve_workflow_hierarchy(
        &c.server,
        &viewer,
        improve(NAME, &steps, (0, 1, "enables")),
        Some(&token(c.writer)),
    )
    .await
    .expect("the team's own generation");
    let stored = |links: Vec<Link>| -> Vec<Uuid> {
        links
            .into_iter()
            .filter(|l| l.1 == "enables")
            .map(|l| l.0)
            .collect()
    };
    let before = stored(c.links().await);
    assert_eq!(before.len(), 1, "PREMISE: the team wrote the link");

    let steps = [steps[0], steps[1], steps[2], "The admin's step"];
    tools::workflow_ingest::improve_workflow_hierarchy(
        &c.server,
        &c.admin_viewer,
        improve(NAME, &steps, (0, 1, "enables")),
        Some(&c.admin),
    )
    .await
    .expect("the admin's generation repeats it");
    assert_eq!(stored(c.links().await), before, "one link, the team's");

    let rows = c.rows().await;
    let refused = tools::workflow_ingest::improve_workflow_hierarchy(
        &c.server,
        &c.admin_viewer,
        improve(NAME, &steps, (1, 0, "enables")),
        Some(&c.admin),
    )
    .await
    .expect_err("a new link in that relationship");
    assert_eq!(refused.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    for text in ["WFO08", "\"enables\"", "supports", "relates_to"] {
        assert!(refused.message.contains(text), "{text}: {refused:?}");
    }
    assert_eq!(c.rows().await, rows, "nothing written");
}

/// A plan states what a reviewer rejected: the rejected row may be spelled in
/// upper case or, for a symmetric relationship, filed the other way round. The
/// answer names it, and so does one audit row by the caller. A rejected link of
/// another relationship is not named. `improve_workflow_hierarchy` answers as
/// `ingest_workflow` does, and says where the new generation landed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_that_restores_a_rejected_link_says_so(pool: PgPool) {
    let c = cast(pool).await;
    let steps = ["The first step", "The second step"];
    let (first, second) = (c.claim(steps[0]).await, c.claim(steps[1]).await);
    let viewer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
    let reject = |source: Uuid, target: Uuid, relationship: &'static str| {
        let (pool, writer) = (c.pool.clone(), c.writer);
        async move {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, candidate_state) \
                 VALUES ($1, 'claim', $2, 'claim', $3, 'candidate') RETURNING id",
            )
            .bind(source)
            .bind(target)
            .bind(relationship)
            .fetch_one(&pool)
            .await
            .expect("staged");
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
                .bind(writer.to_string())
                .execute(&mut *tx)
                .await
                .expect("the reviewer");
            sqlx::query(
                "UPDATE edges SET candidate_state = 'rejected', candidate_decided_by = $2, \
                                  candidate_reason = 'a test', valid_to = now() WHERE id = $1",
            )
            .bind(id)
            .bind(writer)
            .execute(&mut *tx)
            .await
            .expect("rejected");
            tx.commit().await.expect("commit");
            id
        }
    };
    let upper = reject(first, second, "CONTRADICTS").await;
    let turned = reject(second, first, "alternative_of").await;
    let refuted = reject(first, second, "REFUTES").await;
    reject(first, second, "elaborates").await;

    for (generation, relationship, rejected) in [
        (1, "contradicts", Some(upper)),
        (2, "alternative_of", Some(turned)),
        (3, "supports", None),
        (4, "refutes", Some(refuted)),
    ] {
        let extraction = cross_reference(extraction(&steps, generation), 0, 1, relationship);
        let token = token(c.writer);
        let improves = generation == 4;
        let answer = if improves {
            tools::workflow_ingest::improve_workflow_hierarchy(
                &c.server,
                &viewer,
                ImproveWorkflowHierarchyParams {
                    parent_canonical_name: NAME.to_string(),
                    extraction,
                },
                Some(&token),
            )
            .await
        } else {
            let params = IngestWorkflowParams {
                extraction,
                tenancy: None,
                embed: None,
                force_new: None,
            };
            tools::workflow_ingest::ingest_workflow(&c.server, &viewer, params, Some(&token)).await
        }
        .unwrap_or_else(|e| panic!("{relationship}: {e:?}"));
        let answer = common::first_text(&answer);
        if improves {
            assert_eq!(answer["new_generation"], json!(generation), "{answer}");
            assert_eq!(answer["visibility"], json!("public"), "{answer}");
            assert_eq!(answer["owner_group_id"], json!(c.team), "{answer}");
        }
        let live: Uuid = sqlx::query_scalar(
            "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                AND relationship = $3 AND candidate_state = 'committed'",
        )
        .bind(first)
        .bind(second)
        .bind(relationship)
        .fetch_one(&c.pool)
        .await
        .expect("the live link");
        let named = rejected.map(|rejected| {
            json!([{"edge_id": live, "rejected_edge_id": rejected, "source_id": first,
                    "target_id": second, "relationship": relationship}])
        });
        assert_eq!(
            answer.get("restores_rejected_links"),
            named.as_ref(),
            "{relationship}: {answer}"
        );
        let recorded: Vec<(serde_json::Value, Uuid)> = sqlx::query_as(
            "SELECT details->'links', agent_id FROM security_events \
              WHERE event_type = 'workflows.rejected_link_restated' \
                AND details->>'workflow_id' = $1",
        )
        .bind(answer["workflow_id"].as_str())
        .fetch_all(&c.pool)
        .await
        .expect("the record");
        let expected: Vec<_> = named.into_iter().map(|links| (links, c.writer)).collect();
        assert_eq!(recorded, expected, "{relationship}");
    }
}

/// A rejected link the caller cannot read is not in the answer, and no audit
/// row tells of it. The lookup itself leaves it out: row security, which does
/// not filter the connection asked last, is not the only guard.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rejected_link_the_caller_cannot_read_is_not_named(pool: PgPool) {
    let c = cast(pool).await;
    let steps = ["The first step", "The second step"];
    let (first, second) = (c.claim(steps[0]).await, c.claim(steps[1]).await);
    let viewer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
    let (stranger, elsewhere) = fixture::seed_agent_with_group(&c.pool, "m482-stranger").await;
    let rejected: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', 'contradicts', 'candidate') RETURNING id",
    )
    .bind(first)
    .bind(second)
    .fetch_one(&c.pool)
    .await
    .expect("staged");
    let mut tx = c.pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    sqlx::query(
        "UPDATE edges SET candidate_state = 'rejected', candidate_decided_by = $2, \
                          candidate_reason = 'a test', valid_to = now(), \
                          visibility = 'group', owner_group_id = $3 WHERE id = $1",
    )
    .bind(rejected)
    .bind(stranger)
    .bind(elsewhere)
    .execute(&mut *tx)
    .await
    .expect("rejected elsewhere");
    tx.commit().await.expect("commit");

    let answer = tools::workflow_ingest::ingest_workflow(
        &c.server,
        &viewer,
        IngestWorkflowParams {
            extraction: cross_reference(extraction(&steps, 1), 0, 1, "contradicts"),
            tenancy: None,
            embed: None,
            force_new: None,
        },
        Some(&token(c.writer)),
    )
    .await
    .expect("the plan");
    let answer = common::first_text(&answer);
    assert_eq!(answer.get("restores_rejected_links"), None, "{answer}");
    assert!(
        !answer.to_string().contains(&rejected.to_string()),
        "{answer}"
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'workflows.rejected_link_restated'",
    )
    .fetch_one(&c.pool)
    .await
    .expect("the record");
    assert_eq!(recorded, 0);

    let live: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'contradicts' AND candidate_state = 'committed'",
    )
    .bind(first)
    .bind(second)
    .fetch_one(&c.pool)
    .await
    .expect("the live link");
    let theirs = Viewer::resolve(&c.pool, stranger).await.expect("viewer");
    let mut unfiltered = c.pool.acquire().await.expect("conn");
    for (reader, seen) in [(&viewer, vec![]), (&theirs, vec![rejected])] {
        let found = epigraph_db::CandidateStateRepository::rejected_beside(
            &mut unfiltered,
            reader,
            &[live],
        )
        .await
        .expect("the lookup");
        let found: Vec<Uuid> = found.iter().map(|l| l.rejected_edge_id).collect();
        assert_eq!(found, seen);
    }
}

/// An admin's new generation states an alternative and a succession between two
/// of the team's reused steps: each link is the team's. The next generation
/// states the alternative the other way round and finds the same link; the
/// succession reversed contradicts the stored one, and the caller reads why.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_states_alternatives_and_successions(pool: PgPool) {
    let c = cast(pool).await;
    let steps = ["The first step", "The second step", "A third step"];
    let improve = |steps: &[&str], links: &[(usize, usize, &str)]| {
        let relationships: Vec<_> = links
            .iter()
            .flat_map(|l| cross_reference(extraction(steps, 0), l.0, l.1, l.2).relationships)
            .collect();
        let mut e = extraction(steps, 0);
        e.relationships = relationships;
        tools::workflow_ingest::improve_workflow_hierarchy(
            &c.server,
            &c.admin_viewer,
            ImproveWorkflowHierarchyParams {
                parent_canonical_name: NAME.to_string(),
                extraction: e,
            },
            Some(&c.admin),
        )
    };
    let pair_links = |links: Vec<Link>| -> Vec<Link> {
        links
            .into_iter()
            .filter(|l| l.1 == "alternative_of" || l.1 == "shifted_to")
            .collect()
    };
    let before = c.links().await;
    improve(&steps, &[(0, 1, "alternative_of"), (0, 1, "shifted_to")])
        .await
        .expect("the admin's generation");
    let new = c.new_links(&before).await;
    for relationship in ["alternative_of", "shifted_to"] {
        let link = written(relationship, "The first step", c.team);
        assert!(new.contains(&link), "{link:?} in {new:?}");
    }
    let stored = pair_links(c.links().await);
    assert_eq!(stored.len(), 2, "PREMISE: {stored:?}");
    // The generation is the admin's own group's; the statements are recorded
    // under the admin act that opened them.
    let act = ("admin".to_string(), Some(c.admin.client_id.to_string()));
    for relationship in ["alternative_of", "shifted_to"] {
        assert_eq!(c.link_acts(relationship).await, std::slice::from_ref(&act));
    }

    let steps = [steps[0], steps[1], steps[2], "A fourth step"];
    improve(&steps, &[(1, 0, "alternative_of"), (0, 1, "shifted_to")])
        .await
        .expect("the same pair, stated the other way round");
    assert_eq!(pair_links(c.links().await), stored, "one link each");

    let rows = c.rows().await;
    let steps = [steps[0], steps[1], steps[2], steps[3], "A fifth step"];
    let refused = improve(&steps, &[(1, 0, "shifted_to")])
        .await
        .expect_err("a succession stated both ways");
    assert_eq!(refused.code, rmcp::model::ErrorCode::INVALID_REQUEST);
    assert!(
        refused
            .message
            .contains("already carry an in-force `shifted_to`"),
        "{refused:?}"
    );
    assert_eq!(c.rows().await, rows, "nothing written");
}

/// `e` with a further phase per title, each of one step.
fn with_phases(
    mut e: epigraph_ingest::workflow::WorkflowExtraction,
    titles: &[&str],
) -> epigraph_ingest::workflow::WorkflowExtraction {
    for title in titles {
        e.phases.push(
            serde_json::from_value(json!({
                "title": title, "summary": title,
                "steps": [{"compound": format!("{title}, its step"), "rationale": "r",
                           "operations": [], "generality": [], "confidence": 0.8}],
            }))
            .expect("phase"),
        );
    }
    e
}

/// A second team, `(team, its writer, its admin)`, that owns the plan's newest
/// generation, which reuses every claim of the first team's.
async fn second_team(
    c: &Cast,
    extraction: epigraph_ingest::workflow::WorkflowExtraction,
) -> (Uuid, Uuid, Uuid) {
    let (lead, _) = fixture::seed_human_operator(&c.pool, "m523-lead").await;
    let (writer, _) = fixture::seed_human_operator(&c.pool, "m523-writer").await;
    let team = fixture::verb_team_group(&c.pool, "m523 plan team", lead).await;
    fixture::verb_team_group_add(&c.pool, team, writer, "writer").await;
    hand_over(c, extraction, team).await;
    (team, writer, lead)
}

/// The admin makes the plan's next generation, which is then `team`'s.
async fn hand_over(
    c: &Cast,
    extraction: epigraph_ingest::workflow::WorkflowExtraction,
    team: Uuid,
) {
    tools::workflow_ingest::improve_workflow_hierarchy(
        &c.server,
        &c.admin_viewer,
        ImproveWorkflowHierarchyParams {
            parent_canonical_name: c.name(),
            extraction,
        },
        Some(&c.admin),
    )
    .await
    .expect("PREMISE: the admin makes the next generation");
    let moved = sqlx::query(
        "WITH g AS (UPDATE workflows SET owner_group_id = $1 \
                     WHERE canonical_name = $2 \
                       AND generation = (SELECT max(generation) FROM workflows \
                                          WHERE canonical_name = $2) \
                    RETURNING id) \
         UPDATE edges e SET owner_group_id = $1 FROM g \
          WHERE e.source_id = g.id AND e.source_type = 'workflow'",
    )
    .bind(team)
    .bind(c.name())
    .execute(&c.pool)
    .await
    .expect("the second team owns it")
    .rows_affected();
    assert!(moved >= 4, "PREMISE: thesis, phase and two steps: {moved}");
}

impl Cast {
    async fn improve(
        &self,
        agent: Uuid,
        extraction: epigraph_ingest::workflow::WorkflowExtraction,
    ) -> Result<CallToolResult, McpError> {
        self.improve_with(&token(agent), extraction).await
    }

    async fn improve_with(
        &self,
        auth: &AuthContext,
        extraction: epigraph_ingest::workflow::WorkflowExtraction,
    ) -> Result<CallToolResult, McpError> {
        let agent = auth.agent_id.expect("an agent's token");
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("viewer");
        tools::workflow_ingest::improve_workflow_hierarchy(
            &self.server,
            &viewer,
            ImproveWorkflowHierarchyParams {
                parent_canonical_name: self.name(),
                extraction,
            },
            Some(auth),
        )
        .await
    }

    /// The `(arm, client id)` each plan link of `relationship` is recorded under.
    async fn link_acts(&self, relationship: &str) -> Vec<(String, Option<String>)> {
        sqlx::query_as(
            "SELECT details->>'arm', details->>'client_id' FROM security_events \
              WHERE event_type = 'workflows.plan_claim_link_write' \
                AND details->>'relationship' = $1",
        )
        .bind(relationship)
        .fetch_all(&self.pool)
        .await
        .expect("audit rows")
    }

    async fn admin_writes(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM security_events WHERE event_type = 'workflows.admin_write'",
        )
        .fetch_one(&self.pool)
        .await
        .expect("admin writes")
    }
}

/// The second team appends and inserts after the first team's steps, takes a
/// step of its own out (the link that closes the gap starts at a reused step),
/// and adds a phase after the reused one. The links are the first team's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_teams_generation_keeps_its_plan_in_order(pool: PgPool) {
    let c = cast(pool).await;
    let (team, writer, lead) =
        second_team(&c, extraction(&["The first step", "The second step"], 0)).await;
    let before = c.links().await;
    c.add(Some(writer), "Appended").await.expect("append");
    c.add(Some(writer), "Last").await.expect("append again");
    assert_eq!(c.owner("Appended").await, team, "PREMISE: its own step");
    assert_eq!(
        c.new_links(&before).await,
        [
            written("decomposes_to", "The one phase", c.team),
            written("decomposes_to", "The one phase", c.team),
            written("step_follows", "Appended", team),
            written("step_follows", "The second step", c.team),
        ]
    );
    c.add_at(Some(writer), "Between", Some(2))
        .await
        .expect("insert after a reused step");
    assert_eq!(
        c.chain().await,
        [
            "The first step",
            "The second step",
            "Between",
            "Appended",
            "Last"
        ]
    );

    let before = c.links().await;
    let lineage: Uuid =
        sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE content = 'Between'")
            .fetch_one(&c.pool)
            .await
            .expect("lineage");
    let viewer = Viewer::resolve(&c.pool, lead).await.expect("viewer");
    tools::step_ops::delete_step(
        &c.server,
        &viewer,
        tools::step_ops::DeleteStepParams {
            canonical_name: NAME.to_string(),
            step_lineage_id: lineage.to_string(),
        },
        Some(&token(lead)),
    )
    .await
    .expect("the second team's admin takes its step out");
    assert_eq!(
        c.new_links(&before).await,
        [written("step_follows", "The second step", c.team)],
        "the gap is closed out of the reused step"
    );

    let before = c.links().await;
    c.improve(
        writer,
        with_phases(
            extraction(&["The first step", "The second step"], 0),
            &["A new phase"],
        ),
    )
    .await
    .expect("a new phase after the reused one");
    let new = c.new_links(&before).await;
    assert!(
        new.contains(&written("phase_follows", "The one phase", c.team)),
        "{new:?}"
    );
}

/// The second team's new generation is refused as a whole, with the code and
/// nothing written, where it gives a reused step an operation, states a
/// relationship out of one, or turns the first team's steps or phases round.
/// Repeating what the first team wrote is no new link.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_teams_generation_states_nothing_out_of_a_reused_step(pool: PgPool) {
    let c = cast(pool).await;
    // The first team's own plan has two phases and an operation.
    let steps = ["The first step", "The second step"];
    let plan = || {
        let mut e = with_phases(extraction(&steps, 0), &["The other phase"]);
        e.phases[0].steps[0].operations = vec!["The team's operation".to_string()];
        e.phases[0].steps[0].generality = vec![0];
        e
    };
    c.improve(c.writer, plan())
        .await
        .expect("PREMISE: the first team's next generation");
    let (_, writer, _) = second_team(&c, plan()).await;

    let operation = {
        let mut e = plan();
        e.phases[0].steps[1].operations = vec!["Another operation".to_string()];
        e.phases[0].steps[1].generality = vec![0];
        e
    };
    let turned_steps = {
        let mut e = plan();
        e.phases[0].steps.reverse();
        e
    };
    let turned_phases = {
        let mut e = plan();
        e.phases.reverse();
        e
    };
    let before = c.rows().await;
    for (what, extraction) in [
        ("an operation", operation),
        ("a statement", cross_reference(plan(), 0, 1, "supports")),
        (
            "an alternative",
            cross_reference(plan(), 0, 1, "alternative_of"),
        ),
        (
            "an order with a rationale",
            cross_reference(plan(), 1, 0, "step_follows"),
        ),
        ("the steps turned round", turned_steps),
        ("the phases turned round", turned_phases),
    ] {
        let refused = c.improve(writer, extraction).await.expect_err(what);
        assert_eq!(
            refused.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{what}: {refused:?}"
        );
        assert!(refused.message.contains("LNK01"), "{what}: {refused:?}");
        assert!(
            !refused.message.contains(&c.team.to_string()),
            "{what}: {refused:?}"
        );
        assert_eq!(c.rows().await, before, "{what}: nothing written");
    }
    let compound: bool = sqlx::query_scalar("SELECT public.epigraph_claim_is_compound($1)")
        .bind(c.claim("The second step").await)
        .fetch_one(&c.pool)
        .await
        .expect("compound?");
    assert!(!compound, "the reused step's belief is still its own");

    c.improve(writer, plan())
        .await
        .expect("the plan as the first team wrote it, repeated");
}

/// A team writer's cross-reference out of a step the admin arm added, which
/// the admin's own group owns, is refused; the step is still built on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_writer_states_nothing_out_of_a_step_another_group_owns(pool: PgPool) {
    let c = cast(pool).await;
    c.add(None, "X").await.expect("the admin appends");
    assert_ne!(c.owner("X").await, c.team, "PREMISE");
    let steps = ["The first step", "The second step", "X"];
    let before = c.rows().await;
    let refused = c
        .improve(
            c.writer,
            cross_reference(extraction(&steps, 0), 2, 0, "supports"),
        )
        .await
        .expect_err("X is not the team's");
    assert_eq!(refused.code, rmcp::model::ErrorCode::INVALID_REQUEST);
    assert!(refused.message.contains("LNK01"), "{refused:?}");
    assert_eq!(c.rows().await, before, "nothing written");
    c.improve(
        c.writer,
        cross_reference(
            extraction(&[steps[0], steps[1], steps[2], "Y"], 0),
            0,
            2,
            "supports",
        ),
    )
    .await
    .expect("a step after X, and a statement out of the team's own step");
}

/// A writer of the second team that also holds a live `claims:admin` token
/// states a link out of the first team's reused step by that arm, asked for
/// the link itself: writing for the second team never stands in for it, and a
/// token that does not pass the workflow gate's admin checks is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_generations_writer_links_out_of_a_reused_step_by_the_admin_arm_alone(pool: PgPool) {
    use epigraph_auth::{AdminScopePosture, ElevationRef};
    let c = cast(pool).await;
    let steps = ["The first step", "The second step"];
    let (second, writer, _) = second_team(&c, extraction(&steps, 0)).await;
    let (agent, _) = fixture::seed_human_operator(&c.pool, "m523-admin").await;
    fixture::verb_team_group_add(&c.pool, second, agent, "writer").await;
    let mut granted = token(agent);
    granted.scopes.push("claims:admin".to_string());
    common::seed_admin_grant(&c.pool, &granted).await;
    let next = |third: &str| {
        cross_reference(
            extraction(&[steps[0], steps[1], third], 0),
            0,
            1,
            "supports",
        )
    };
    let admin = |change: &dyn Fn(&mut AuthContext)| {
        let mut auth = granted.clone();
        change(&mut auth);
        auth
    };
    let refused = [
        ("a plain writer of the second team", token(writer)),
        (
            "the admin, by a token without the scope",
            admin(&|a| a.scopes.retain(|s| s != "claims:admin")),
        ),
        (
            "the admin, by a client record that grants nothing",
            admin(&|a| a.client_id = Uuid::new_v4()),
        ),
        (
            "the admin, not elevated under the armed switch",
            admin(&|a| a.admin_scopes = AdminScopePosture::Armed),
        ),
        // No write transaction is elevated, so the armed gate admits no admin
        // write, whatever the request says of itself.
        (
            "the admin, on a transaction the database does not hold elevated",
            admin(&|a| {
                a.admin_scopes = AdminScopePosture::Armed;
                a.elevation = Some(ElevationRef {
                    session_id: Uuid::new_v4(),
                    family_id: Uuid::new_v4(),
                });
            }),
        ),
    ];
    let before = c.rows().await;
    let admin_writes = c.admin_writes().await;
    for (who, auth) in &refused {
        let answer = c
            .improve_with(auth, next("A third step"))
            .await
            .expect_err(who);
        assert_eq!(
            answer.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{who}: {answer:?}"
        );
        assert!(answer.message.contains("LNK01"), "{who}: {answer:?}");
        assert_eq!(c.rows().await, before, "{who}: nothing written");
        assert!(c.link_acts("supports").await.is_empty(), "{who}");
    }

    c.improve_with(&granted, next("A third step"))
        .await
        .expect("the admin arm, for the link");
    let act = ("admin".to_string(), Some(granted.client_id.to_string()));
    assert_eq!(c.link_acts("supports").await, [act], "one audited act");
    assert_eq!(
        c.admin_writes().await,
        admin_writes,
        "the workflow gate admitted a writer of the second team"
    );
    let owner: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE relationship = 'supports'")
            .fetch_one(&c.pool)
            .await
            .expect("the link");
    assert_eq!(owner, c.team, "the first team's, as its claim is");

    // The checks close the statement alone: the plan's own order stays open.
    for (who, auth) in &refused {
        c.improve_with(auth, extraction(&[steps[0], steps[1], who], 0))
            .await
            .unwrap_or_else(|e| panic!("{who}: a step of its own: {e:?}"));
    }
}

/// The first team runs three steps in order. A generation of the second team
/// does not order the last before the first, but orders a step of its own
/// between them, and takes it out again: the removal succeeds and leaves the
/// gap open, because closing it would order the two against the first team. The
/// answer names the gap.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_is_removed_where_the_owner_has_no_such_order(pool: PgPool) {
    let c = cast(pool).await;
    let steps = ["The first step", "The second step", "The third step"];
    c.improve(c.writer, extraction(&steps, 0))
        .await
        .expect("PREMISE: the first team's three steps");
    let (team, writer, lead) = second_team(&c, extraction(&steps, 0)).await;
    let before = c.rows().await;
    let refused = c
        .improve(writer, extraction(&[steps[2], steps[0]], 0))
        .await
        .expect_err("the last before the first");
    assert!(refused.message.contains("LNK01"), "{refused:?}");
    assert!(
        refused
            .message
            .contains("does not lead from this one to that one"),
        "{refused:?}"
    );
    assert_eq!(c.rows().await, before, "nothing written");

    c.improve(writer, extraction(&[steps[2], "Mine", steps[0]], 0))
        .await
        .expect("a step of its own between them");
    let before = c.links().await;
    let answer = c
        .delete(lead, "Mine")
        .await
        .expect("the second team's admin takes its step out");
    assert_eq!(
        body(&answer)["gap_left_open"],
        json!([[c.claim(steps[2]).await, c.claim(steps[0]).await]]),
        "{answer:?}"
    );
    assert!(c.new_links(&before).await.is_empty(), "the gap stays open");
    let plan = c.order(team).await;
    assert_eq!(plan, [steps[2], steps[0]], "still in the plan's own order");
}

/// Any other refusal of the link that closes the gap fails the removal, and
/// nothing is written: here another workflow has come to run the step before it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_fails_with_any_other_refusal_of_its_link(pool: PgPool) {
    let c = cast(pool).await;
    c.add(None, "X").await.expect("PREMISE: the admin's step");
    for step in ["Mine", "After"] {
        c.add(Some(c.writer), step).await.expect("PREMISE");
    }
    sqlx::query(
        "WITH other AS ( \
             INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                    owner_group_id) \
             SELECT gen_random_uuid(), 'm523-another', 0, 'other', '{}'::jsonb, 'public', g.id \
               FROM groups g WHERE g.kind = 'personal' AND g.created_by_agent_id = $1 \
             RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT other.id, 'workflow', c.id, 'claim', 'executes', '{\"level\": 2}'::jsonb \
           FROM other, claims c WHERE c.content = 'X'",
    )
    .bind(c.outsider)
    .execute(&c.pool)
    .await
    .expect("another workflow executes X");
    let lead = c.lead().await;
    let before = c.rows().await;
    let refused = c
        .delete(lead, "Mine")
        .await
        .expect_err("the link that closes the gap is refused");
    assert!(refused.message.contains("LNK01"), "{refused:?}");
    assert!(!refused.message.contains("both claims"), "{refused:?}");
    assert_eq!(c.rows().await, before, "nothing written");
    assert_eq!(
        c.order(c.team).await,
        ["The first step", "The second step", "X", "Mine", "After"]
    );
}

fn body(answer: &CallToolResult) -> serde_json::Value {
    let text = serde_json::to_value(answer).expect("an answer")["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_string();
    serde_json::from_str(&text).expect("JSON")
}

impl Cast {
    async fn delete(&self, agent: Uuid, text: &str) -> Result<CallToolResult, McpError> {
        let lineage: Uuid =
            sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE content = $1")
                .bind(text)
                .fetch_one(&self.pool)
                .await
                .expect("lineage");
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("viewer");
        tools::step_ops::delete_step(
            &self.server,
            &viewer,
            tools::step_ops::DeleteStepParams {
                canonical_name: self.name(),
                step_lineage_id: lineage.to_string(),
            },
            Some(&token(agent)),
        )
        .await
    }

    async fn evolve(
        &self,
        agent: Uuid,
        parent: &str,
        text: &str,
    ) -> Result<CallToolResult, McpError> {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("viewer");
        tools::evolve_step::evolve_step(
            &self.server,
            &viewer,
            tools::evolve_step::EvolveStepParams {
                parent_id: self.claim(parent).await.to_string(),
                canonical_name: None,
                step_index: None,
                step_lineage_id: String::new(),
                content: text.to_string(),
                edge_type: "supersedes".to_string(),
                rationale: None,
                level: None,
            },
            Some(&token(agent)),
        )
        .await
    }

    /// The steps of the newest generation `team` owns, as `get_workflow_plan`
    /// orders them for a member of the first team.
    async fn order(&self, team: Uuid) -> Vec<String> {
        self.order_read_by(self.writer, team).await
    }

    async fn order_read_by(&self, reader: Uuid, team: Uuid) -> Vec<String> {
        let newest: Uuid = sqlx::query_scalar(
            "SELECT id FROM workflows WHERE owner_group_id = $1 AND canonical_name = $2 \
              ORDER BY generation DESC LIMIT 1",
        )
        .bind(team)
        .bind(self.name())
        .fetch_one(&self.pool)
        .await
        .expect("the team's newest generation");
        let viewer = Viewer::resolve(&self.pool, reader).await.expect("viewer");
        let answer = tools::workflow_plan::get_workflow_plan(
            &self.server,
            &viewer,
            epigraph_mcp::types::GetWorkflowPlanParams {
                workflow_id: newest.to_string(),
            },
        )
        .await
        .expect("the plan");
        let ids: Vec<Uuid> =
            serde_json::from_value(body(&answer)["chain_order"].clone()).expect("chain_order");
        sqlx::query_scalar(
            "SELECT c.content FROM unnest($1::uuid[]) WITH ORDINALITY AS u (id, n) \
               JOIN claims c ON c.id = u.id ORDER BY u.n",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .expect("the steps")
    }

    /// Refused by the order rule's own text; nothing written, and the first
    /// team's plan reads as before.
    async fn no_order(
        &self,
        what: &str,
        agent: Uuid,
        plan: epigraph_ingest::workflow::WorkflowExtraction,
    ) {
        let why = "does not lead from this one to that one";
        self.refused_by(what, agent, plan, why).await;
    }

    async fn refused_by(
        &self,
        what: &str,
        agent: Uuid,
        plan: epigraph_ingest::workflow::WorkflowExtraction,
        why: &str,
    ) {
        let (rows, order) = (self.rows().await, self.order(self.team).await);
        let refused = self.improve(agent, plan).await.expect_err(what);
        assert_eq!(
            refused.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{what}: {refused:?}"
        );
        assert!(refused.message.contains(why), "{what}: {refused:?}");
        assert_eq!(self.rows().await, rows, "{what}: nothing written");
        assert_eq!(self.order(self.team).await, order, "{what}");
    }
}

const CHECK: &str = "Check, its step";
const NOT_NESTED: &str = "does not have that one under this one";

/// The first team's plan of two phases: `steps`, then one.
fn two_phases(steps: &[&str]) -> epigraph_ingest::workflow::WorkflowExtraction {
    with_phases(extraction(steps, 0), &["Check"])
}

/// A second team's generation orders the first team's steps and phases as the
/// first team's plan does, across its phases too, and in no other way. That
/// plan has a step its team inserted. It reads the same throughout.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_generation_orders_reused_steps_across_phases_as_their_team_does(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    c.add_at(Some(c.writer), "Inserted", Some(1))
        .await
        .expect("PREMISE: the first team inserts");
    let kept = c.order(c.team).await;
    assert_eq!(kept, [PAIR[0], "Inserted", PAIR[1], CHECK]);
    let (team, writer, _) = second_team(&c, two_phases(&PAIR)).await;

    for (what, steps) in [
        ("a later phase's step first", [CHECK, PAIR[1]]),
        ("a later phase's step within a phase", [PAIR[0], CHECK]),
        ("the phases in one", [PAIR[1], CHECK]),
    ] {
        c.refused_by(what, writer, extraction(&steps, 0), NOT_NESTED)
            .await;
    }
    let turned = extraction(&[PAIR[1], PAIR[0]], 0);
    c.no_order("the phase turned round", writer, turned).await;
    let mut turned = two_phases(&PAIR);
    turned.phases.reverse();
    c.no_order("the phases turned round", writer, turned).await;

    c.improve(writer, two_phases(&PAIR))
        .await
        .expect("the same plan");
    c.improve(writer, two_phases(&[PAIR[0], "Mine", PAIR[1]]))
        .await
        .expect("a step of its own between reused ones");
    assert_eq!(c.order(team).await, [PAIR[0], "Mine", PAIR[1], CHECK]);
    assert_eq!(c.order(c.team).await, kept, "the first team's own order");
}

/// Two teams have live generations over the same steps. Each goes on editing
/// its own in every way: insert, append, evolve, remove, a new generation. The
/// steps' own team also puts them in another order.
#[sqlx::test(migrations = "../../migrations")]
async fn both_teams_go_on_editing_their_plans(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let (team, writer, lead) = second_team(&c, two_phases(&PAIR)).await;
    let first_lead = c.lead().await;

    for (group, who, admin, tag) in [
        (team, writer, lead, "second"),
        (c.team, c.writer, first_lead, "first"),
    ] {
        if group == c.team {
            hand_over(&c, two_phases(&PAIR), group).await;
        }
        let (put, last) = (format!("{tag}: put in"), format!("{tag}: last"));
        c.add_at(Some(who), &put, Some(1)).await.expect(tag);
        c.add(Some(who), &last).await.expect(tag);
        assert_eq!(
            c.order(group).await,
            [PAIR[0], &put, PAIR[1], CHECK, &last],
            "{tag}"
        );
        let evolved = format!("{tag}: put in, evolved");
        c.evolve(who, &put, &evolved).await.expect(tag);
        for step in [&evolved, &last] {
            let answer = c.delete(admin, step).await.expect(tag);
            assert_eq!(body(&answer)["gap_left_open"], json!([]), "{tag}: {step}");
        }
        assert_eq!(c.order(group).await, [PAIR[0], PAIR[1], CHECK], "{tag}");
        c.improve(who, two_phases(&PAIR)).await.expect(tag);
    }

    // The steps' own team turns them round, and takes one out.
    let mut turned = two_phases(&[PAIR[1], PAIR[0]]);
    turned.phases.reverse();
    c.improve(c.writer, turned)
        .await
        .expect("the first team's own reordering");
    c.delete(first_lead, PAIR[0])
        .await
        .expect("a reused step is taken out");
}

/// Where the first team's live plan stores no link between its phases, a second
/// team's generation writes none for it either. Once a writer of the first team
/// has, the second team's generation repeats it.
#[sqlx::test(migrations = "../../migrations")]
async fn phases_their_team_left_unlinked_are_linked_by_their_team(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let (team, writer, _) = second_team(&c, two_phases(&PAIR)).await;
    sqlx::query("DELETE FROM edges WHERE relationship = 'phase_follows'")
        .execute(&c.pool)
        .await
        .expect("PREMISE: no link between the phases");
    c.no_order("a phase link of its own", writer, two_phases(&PAIR))
        .await;
    c.improve(writer, extraction(&PAIR, 0))
        .await
        .expect("one phase of it, reused");
    hand_over(&c, extraction(&PAIR, 0), c.team).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("the first team links its phases");
    hand_over(&c, extraction(&PAIR, 0), team).await;
    c.improve(writer, two_phases(&PAIR))
        .await
        .expect("the same plan");
}

/// The first team's live plan also runs a step the admin added to it, which
/// another group owns. A second team's generation of the same name orders that
/// step only as the first team's plan does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_an_admin_added_keeps_its_place_in_the_first_teams_plan(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    c.add(None, "X").await.expect("PREMISE: the admin's step");
    c.add_at(Some(c.writer), "Inserted", Some(1))
        .await
        .expect("PREMISE: the first team inserts");
    assert_ne!(c.owner("X").await, c.team, "PREMISE");
    let kept = c.order(c.team).await;
    assert_eq!(kept, [PAIR[0], "Inserted", PAIR[1], CHECK, "X"]);
    let (team, writer, _) = second_team(&c, two_phases(&PAIR)).await;
    for step in [PAIR[0], PAIR[1], "Inserted"] {
        c.no_order(step, writer, extraction(&["X", step], 0)).await;
    }
    c.improve(writer, extraction(&[PAIR[0], "Mine", PAIR[1]], 0))
        .await
        .expect("the first team's order, with a step of its own");
    assert_eq!(c.order(team).await, [PAIR[0], "Mine", PAIR[1]]);
    assert_eq!(c.order(c.team).await, kept);
}

/// The team that owns the steps has no live plan any more; a second team's
/// generation is live. A third team's of the same name orders the steps as the
/// second team's does, and both go on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_third_team_orders_reused_steps_as_the_live_plan_does(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let (second, second_writer, _) = second_team(&c, two_phases(&PAIR)).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE owner_group_id = $1")
        .bind(c.team)
        .execute(&c.pool)
        .await
        .expect("PREMISE: the first team's generations are retired");
    let kept = c.order(second).await;
    assert_eq!(kept, [PAIR[0], PAIR[1], CHECK], "PREMISE");

    let (lead, _) = fixture::seed_human_operator(&c.pool, "m523-third-lead").await;
    let (writer, _) = fixture::seed_human_operator(&c.pool, "m523-third-writer").await;
    let third = fixture::verb_team_group(&c.pool, "m523 third team", lead).await;
    fixture::verb_team_group_add(&c.pool, third, writer, "writer").await;
    hand_over(&c, two_phases(&PAIR), third).await;
    let turned = extraction(&[PAIR[1], PAIR[0]], 0);
    c.no_order("against the live plan", writer, turned).await;
    let moved = extraction(&[CHECK, PAIR[0]], 0);
    c.refused_by("in another phase", writer, moved, NOT_NESTED)
        .await;
    assert_eq!(c.order(second).await, kept);
    c.improve(writer, two_phases(&[PAIR[0], "Third's", PAIR[1]]))
        .await
        .expect("the live plan's order, with a step of its own");
    assert_eq!(c.order(third).await, [PAIR[0], "Third's", PAIR[1], CHECK]);
    hand_over(&c, two_phases(&PAIR), second).await;
    c.improve(
        second_writer,
        extraction(&[PAIR[0], PAIR[1], "Second's"], 0),
    )
    .await
    .expect("the second team goes on");
    assert_eq!(
        c.order(second).await,
        [PAIR[0], PAIR[1], "Second's"],
        "the second team's own"
    );
}

/// An order link taken out of force orders nothing: withdrawing a wrong one
/// gives the plan its order back, in the plan's read and in a run started on it.
#[sqlx::test(migrations = "../../migrations")]
async fn withdrawing_an_order_link_gives_the_plan_its_order_back(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let kept = c.order(c.team).await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'step_follows') RETURNING id",
    )
    .bind(c.claim(CHECK).await)
    .bind(c.claim(PAIR[0]).await)
    .fetch_one(&c.pool)
    .await
    .expect("a wrong order link");
    assert_ne!(c.order(c.team).await, kept, "PREMISE: it moves a step");

    let lead = c.lead().await;
    let viewer = Viewer::resolve(&c.pool, lead).await.expect("viewer");
    tools::edge_mutation::delete_edge(
        &c.server,
        &viewer,
        serde_json::from_value(json!({"edge_id": edge.to_string()})).expect("params"),
        Some(&token(lead)),
    )
    .await
    .expect("the steps' team withdraws it");
    let withdrawn: bool = sqlx::query_scalar("SELECT valid_to <= now() FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(&c.pool)
        .await
        .expect("the row is kept");
    assert!(withdrawn, "PREMISE");
    assert_eq!(c.order(c.team).await, kept, "get_workflow_plan");

    let newest: Uuid = sqlx::query_scalar(
        "SELECT id FROM workflows WHERE owner_group_id = $1 ORDER BY generation DESC LIMIT 1",
    )
    .bind(c.team)
    .fetch_one(&c.pool)
    .await
    .expect("the newest generation");
    let writer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
    let run = tools::workflow_run::start_workflow_run(
        &c.server,
        &writer,
        serde_json::from_value(json!({"workflow_id": newest.to_string()})).expect("params"),
    )
    .await
    .expect("a run");
    let mut want = Vec::new();
    for step in &kept {
        want.push(c.claim(step).await);
    }
    assert_eq!(body(&run)["plan"]["chain_order"], json!(want), "the run");

    c.add_at(Some(c.writer), "Inserted", Some(1))
        .await
        .expect("an insert reads the same order");
    let now = [PAIR[0], "Inserted", PAIR[1], CHECK];
    assert_eq!(c.order(c.team).await, now);

    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', 'step_follows', 'candidate')",
    )
    .bind(c.claim(CHECK).await)
    .bind(c.claim(PAIR[0]).await)
    .execute(&c.pool)
    .await
    .expect("an order link that is not committed");
    assert_eq!(c.order(c.team).await, now, "it orders nothing either");
    c.add_at(Some(c.writer), "Another", Some(1))
        .await
        .expect("an insert reads the same order");
    assert_eq!(
        c.order(c.team).await,
        [PAIR[0], "Another", "Inserted", PAIR[1], CHECK]
    );
}

/// A second team's generation nests the first team's steps under its phases
/// only as the first team's plan does. The first team nests them anew itself.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_generation_nests_reused_steps_as_their_team_does(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let (team, writer, _) = second_team(&c, two_phases(&PAIR)).await;
    let moved = extraction(&[CHECK], 0);
    c.refused_by("under another phase", writer, moved, NOT_NESTED)
        .await;
    c.improve(writer, two_phases(&["Mine"]))
        .await
        .expect("a step of its own under a reused phase");
    assert_eq!(c.order(team).await, ["Mine", CHECK]);

    hand_over(&c, two_phases(&PAIR), c.team).await;
    let mut moved = two_phases(&[PAIR[0]]);
    let second = extraction(&[PAIR[1]], 0).phases.remove(0).steps.remove(0);
    moved.phases[1].steps.push(second);
    c.improve(c.writer, moved)
        .await
        .expect("their own team nests them anew");
    assert_eq!(c.order(c.team).await, [PAIR[0], CHECK, PAIR[1]]);
}

/// A second team takes a step it reuses out of its own plan and puts it back at
/// its place: the step is under its own phase and the plan reads as before. A
/// place the step's team does not give it is refused, and nothing is written.
async fn put_back(pool: PgPool, at: u32) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let kept = c.order(c.team).await;
    assert_eq!(kept, [PAIR[0], PAIR[1], CHECK]);
    let (team, writer, lead) = second_team(&c, two_phases(&PAIR)).await;
    let nested = c.nested().await;
    let step = kept[at as usize].as_str();

    c.delete(lead, step).await.expect("PREMISE: taken out");
    let rest: Vec<_> = kept.iter().filter(|s| *s != step).cloned().collect();
    assert_eq!(c.order(team).await, rest, "PREMISE: taken out");
    for elsewhere in (0..3).filter(|p| *p != at) {
        c.not_put_back(team, writer, step, elsewhere).await;
    }
    c.add_at(Some(writer), step, Some(at))
        .await
        .expect("put back at its place");
    assert_eq!(c.order(team).await, kept, "it is back");
    assert_eq!(c.order(c.team).await, kept, "the first team's own order");
    assert_eq!(c.nested().await, nested, "under its own phase");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_second_team_puts_back_the_first_step(pool: PgPool) {
    put_back(pool, 0).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_second_team_puts_back_the_last_step_of_a_phase(pool: PgPool) {
    put_back(pool, 1).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_second_team_puts_back_a_step_of_a_later_phase(pool: PgPool) {
    put_back(pool, 2).await;
}

/// A second team's plan runs a phase it reuses, but not the first team's step
/// under it. An `add_step` with that step's text adds it under that phase.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_team_adds_a_step_another_team_has_under_a_later_phase(pool: PgPool) {
    let c = cast(pool).await;
    c.improve(c.writer, two_phases(&PAIR))
        .await
        .expect("PREMISE: two phases");
    let kept = c.order(c.team).await;
    let mut plan = two_phases(&PAIR);
    plan.phases[1].steps = extraction(&["Mine"], 0).phases.remove(0).steps;
    let (team, writer, _) = second_team(&c, plan).await;
    assert_eq!(c.order(team).await, [PAIR[0], PAIR[1], "Mine"]);
    let nested = c.nested().await;

    c.add(Some(writer), CHECK).await.expect("the reused step");
    assert_eq!(c.order(team).await, [PAIR[0], PAIR[1], "Mine", CHECK]);
    assert_eq!(c.order(c.team).await, kept, "the first team's own order");
    assert_eq!(c.nested().await, nested, "under its own phase");
}

/// A step alone in a phase between two others is put back in its place, beside
/// a step of the second team's own too. A put-back that would move other steps
/// is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_is_put_back_only_where_the_whole_plan_keeps_its_order(pool: PgPool) {
    let c = cast(pool).await;
    let plan = || with_phases(extraction(&PAIR, 0), &["Check", "Close"]);
    const CLOSE: &str = "Close, its step";
    c.improve(c.writer, plan())
        .await
        .expect("PREMISE: three phases");
    let (team, writer, lead) = second_team(&c, plan()).await;

    c.delete(lead, CHECK).await.expect("PREMISE: taken out");
    c.add_at(Some(writer), CHECK, Some(2))
        .await
        .expect("between the other phases");
    assert_eq!(c.order(team).await, [PAIR[0], PAIR[1], CHECK, CLOSE]);
    c.delete(lead, CHECK).await.expect("PREMISE: taken out");
    c.add_at(Some(writer), "Mine", Some(2))
        .await
        .expect("PREMISE: a step of its own");
    c.add_at(Some(writer), CHECK, Some(3))
        .await
        .expect("behind its own step");
    assert_eq!(
        c.order(team).await,
        [PAIR[0], PAIR[1], "Mine", CHECK, CLOSE]
    );

    c.delete(lead, PAIR[0]).await.expect("PREMISE: taken out");
    assert_eq!(c.order(team).await, [PAIR[1], "Mine", CHECK, CLOSE]);
    c.not_put_back(team, writer, PAIR[0], 2).await;
    c.add_at(Some(writer), PAIR[0], Some(0))
        .await
        .expect("its own place");
    assert_eq!(
        c.order(team).await,
        [PAIR[0], PAIR[1], "Mine", CHECK, CLOSE]
    );
}

const STEPS: [&str; 3] = ["Step a", "Step b", "Step c"];

/// One change of the second team's plan: a step taken out, or put in at a slot
/// (`None`: where the plan had it).
enum Edit {
    Out(String),
    In(String, Option<usize>),
    /// A step of the team's own, and its successor's text: the plan keeps the
    /// step it froze, in its place.
    Evolve(String, String),
}

/// The second team's plan, edited step by step, against the order it must read
/// in. After each edit every reader gives that order; an edit that cannot keep
/// it is refused with nothing written, or names the steps it put apart.
struct Edited<'a> {
    c: &'a Cast,
    team: Uuid,
    writer: Uuid,
    lead: Uuid,
    whole: Vec<String>,
    now: Vec<String>,
}

impl<'a> Edited<'a> {
    async fn new(c: &'a Cast, plan: epigraph_ingest::workflow::WorkflowExtraction) -> Self {
        let (team, writer, lead) = team_two(c).await;
        Self::of(c, (team, writer, lead), plan).await
    }

    /// `plan`, published by the first team under its own name, and its newest
    /// generation `(team, writer, lead)`'s: the first team's or another's.
    async fn of(
        c: &'a Cast,
        (team, writer, lead): (Uuid, Uuid, Uuid),
        plan: epigraph_ingest::workflow::WorkflowExtraction,
    ) -> Self {
        *c.name.lock().expect("name") = plan.source.canonical_name.clone();
        let viewer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
        tools::workflow_ingest::ingest_workflow(
            &c.server,
            &viewer,
            IngestWorkflowParams {
                extraction: plan.clone(),
                tenancy: Some(common::public_tenancy(c.team)),
                embed: None,
                force_new: None,
            },
            Some(&token(c.writer)),
        )
        .await
        .expect("PREMISE: the first team's plan");
        let whole = c.order(c.team).await;
        assert_eq!(whole.len(), 4, "PREMISE: four steps");
        if team != c.team {
            hand_over(c, plan, team).await;
        }
        let now = whole.clone();
        Self {
            c,
            team,
            writer,
            lead,
            whole,
            now,
        }
    }

    /// The order as `get_workflow_plan`, `add_step`, the step texts of a search
    /// and the outcome reports' step index give it.
    async fn read(&self, what: &str) -> Vec<String> {
        let order = self.c.order_read_by(self.writer, self.team).await;
        let pool = &self.c.pool;
        let newest: Uuid = sqlx::query_scalar(
            "SELECT id FROM workflows WHERE owner_group_id = $1 AND canonical_name = $2 \
              ORDER BY generation DESC LIMIT 1",
        )
        .bind(self.team)
        .bind(self.c.name())
        .fetch_one(pool)
        .await
        .expect("the newest generation");
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT c.id FROM unnest($1::text[]) WITH ORDINALITY t(step, k) \
               JOIN claims c ON c.content = t.step ORDER BY k",
        )
        .bind(&order)
        .fetch_all(pool)
        .await
        .expect("the steps");
        let viewer = Viewer::resolve(pool, self.writer).await.expect("viewer");
        let mut conn = pool.acquire().await.expect("acquire");
        let placed = epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, newest)
            .await
            .expect("ordered_steps");
        assert_eq!(placed, ids, "{what}: add_step's order");
        let reported =
            epigraph_db::WorkflowRepository::plan_step_claim_ids(&mut conn, &viewer, newest)
                .await
                .expect("plan_step_claim_ids");
        assert_eq!(reported, ids, "{what}: what a report indexes");
        let texts = epigraph_db::WorkflowRepository::step_texts_for_hierarchical(
            &mut conn,
            &viewer,
            &[newest],
        )
        .await
        .expect("step texts")
        .remove(&newest)
        .unwrap_or_default();
        assert_eq!(texts, order, "{what}: the step texts");
        let heads = epigraph_db::WorkflowRepository::resolve_steps_to_heads_conn(
            &mut conn, &viewer, newest,
        )
        .await
        .expect("heads");
        let heads: Vec<_> = heads.iter().map(|s| s.frozen_claim_id).collect();
        assert_eq!(heads, ids, "{what}: the steps a finder lists");
        order
    }

    /// Whether the plan keeps its order; a slot of `None` always does.
    async fn edit(&mut self, what: &str, edit: Edit) -> bool {
        match edit {
            Edit::Out(step) => {
                let answer = self.c.delete(self.lead, &step).await;
                let answer = answer.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                self.now.retain(|s| *s != step);
                let read = self.read(what).await;
                let mut apart = Vec::new();
                for w in self.now.windows(2) {
                    if !read.windows(2).any(|r| r == w) {
                        apart.push(json!([
                            self.c.claim(&w[0]).await,
                            self.c.claim(&w[1]).await
                        ]));
                    }
                }
                let gap = body(&answer)["gap_left_open"].clone();
                let gap = gap.as_array().expect("gap_left_open");
                for pair in &apart {
                    assert!(gap.contains(pair), "{what}: {read:?} and {answer:?}");
                }
                let kept = read == self.now;
                self.now = read;
                kept
            }
            Edit::In(step, slot) => {
                let at = slot.unwrap_or_else(|| {
                    let home = |s: &String| self.whole.iter().position(|w| w == s);
                    self.now.iter().filter(|s| home(s) < home(&step)).count()
                });
                let rows = self.c.rows().await;
                let position = u32::try_from(at).ok();
                let answer = self.c.add_at(Some(self.writer), &step, position).await;
                if let Err(refused) = &answer {
                    assert!(slot.is_some(), "{what}: {refused:?}");
                    assert!(
                        refused.message.contains("cannot be put back at position")
                            || refused.message.contains("cannot be added at position"),
                        "{what}: {refused:?}"
                    );
                    assert_eq!(self.c.rows().await, rows, "{what}: nothing written");
                } else {
                    self.now.insert(at, step);
                }
                assert_eq!(self.read(what).await, self.now, "{what}");
                answer.is_ok()
            }
            Edit::Evolve(step, text) => {
                let answer = self.c.evolve(self.writer, &step, &text).await;
                answer.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                assert_eq!(self.read(what).await, self.now, "{what}");
                true
            }
        }
    }
}

/// A plan of its own name and texts, in two phases or in three.
fn plan_of(tag: &str, shape: usize) -> epigraph_ingest::workflow::WorkflowExtraction {
    let steps = STEPS.map(|s| format!("{tag} {s}"));
    let steps: Vec<&str> = steps.iter().map(String::as_str).collect();
    let (check, close) = (format!("{tag} Check"), format!("{tag} Close"));
    let mut plan = if shape == 0 {
        with_phases(extraction(&steps, 0), &[&check])
    } else {
        with_phases(extraction(&steps[..2], 0), &[&check, &close])
    };
    plan.source.canonical_name = format!("m523 {tag}");
    plan
}

/// A second team, `(team, its writer, its admin)`.
async fn team_two(c: &Cast) -> (Uuid, Uuid, Uuid) {
    let (lead, _) = fixture::seed_human_operator(&c.pool, "m523-lead").await;
    let (writer, _) = fixture::seed_human_operator(&c.pool, "m523-writer").await;
    let team = fixture::verb_team_group(&c.pool, "m523 plan team", lead).await;
    fixture::verb_team_group_add(&c.pool, team, writer, "writer").await;
    (team, writer, lead)
}

/// Steps taken out and put back where they were, in any order: the plan keeps
/// its order all the way, across its phases too, and no gap is left.
async fn put_back_in_any_order(pool: PgPool, shape: usize) {
    let c = cast(pool).await;
    let mut plan = Edited::new(&c, plan_of("any", shape)).await;
    let [a, b, m, z] = <[String; 4]>::try_from(plan.whole.clone()).expect("four steps");
    let mut n = 0;
    for (one_by_one, then_out) in [
        (vec![&b, &m, &z], &a),
        (vec![&z, &m, &b], &m),
        (vec![&a, &b], &b),
        (vec![&m, &a, &z, &b], &z),
    ] {
        for step in one_by_one {
            for edit in [Edit::Out(step.clone()), Edit::In(step.clone(), None)] {
                n += 1;
                assert!(plan.edit(&format!("edit {n}: {step}"), edit).await);
            }
        }
        n += 1;
        let what = format!("edit {n}: {then_out} out");
        assert!(plan.edit(&what, Edit::Out(then_out.clone())).await);
        n += 1;
        let what = format!("edit {n}: {then_out} back");
        assert!(plan.edit(&what, Edit::In(then_out.clone(), None)).await);
    }
    // Several out at a time.
    for (out, back) in [
        ([&b, &m], [&m, &b]),
        ([&a, &z], [&a, &z]),
        ([&m, &z], [&m, &z]),
        ([&a, &b], [&b, &a]),
    ] {
        for step in out {
            n += 1;
            assert!(
                plan.edit(&format!("edit {n}: {step} out"), Edit::Out(step.clone()))
                    .await
            );
        }
        for step in back {
            n += 1;
            let edit = Edit::In(step.clone(), None);
            assert!(plan.edit(&format!("edit {n}: {step} back"), edit).await);
        }
    }
    assert_eq!(plan.now, plan.whole);
    assert_eq!(c.order(c.team).await, plan.whole, "the first team's plan");
}

#[sqlx::test(migrations = "../../migrations")]
async fn steps_of_two_phases_are_put_back_in_any_order(pool: PgPool) {
    put_back_in_any_order(pool, 0).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn steps_of_three_phases_are_put_back_in_any_order(pool: PgPool) {
    put_back_in_any_order(pool, 1).await;
}

/// A plan with one `executes` link that only its team may read: a step put back
/// stands where the plan had it, or the call is refused with nothing written.
/// Its own `executes` link is public and so names no place.
async fn put_back_beside_a_private_step_link(pool: PgPool, shape: usize) {
    let c = cast(pool).await;
    let mut plan = Edited::new(&c, plan_of("private", shape)).await;
    let steps = plan.whole.clone();
    let private: Vec<bool> = sqlx::query_scalar(
        "UPDATE edges SET visibility = 'group' \
          WHERE owner_group_id = $1 AND source_type = 'workflow' \
            AND relationship = 'executes' AND target_id = $2 \
         RETURNING visibility::text = 'group'",
    )
    .bind(plan.team)
    .bind(c.claim(&steps[0]).await)
    .fetch_all(&c.pool)
    .await
    .expect("one private link");
    assert_eq!(private, [true], "PREMISE");
    assert_eq!(plan.read("PREMISE").await, steps, "the same order");

    let mut back = 0;
    for step in &steps[1..] {
        let what = format!("{step} out of {:?}", plan.now);
        plan.edit(&what, Edit::Out(step.clone())).await;
        let home = |s: &String| steps.iter().position(|w| w == s);
        let at = plan.now.iter().filter(|s| home(s) < home(step)).count();
        let what = format!("{step} into {:?} at {at}", plan.now);
        if plan.edit(&what, Edit::In(step.clone(), Some(at))).await {
            back += 1;
        } else {
            println!("refused: {what}");
        }
        let placed: Vec<bool> = sqlx::query_scalar(
            "SELECT properties->>'plan_index' IS NOT NULL FROM edges \
              WHERE owner_group_id = $1 AND source_type = 'workflow' \
                AND relationship = 'executes' AND target_id = $2 AND valid_to IS NULL",
        )
        .bind(plan.team)
        .bind(c.claim(step).await)
        .fetch_all(&c.pool)
        .await
        .expect("its links");
        assert!(placed.iter().all(|p| !p), "{what}: {placed:?}");
    }
    println!("{back} of {} put back", steps.len() - 1);
    assert!(back > 0, "PREMISE: a step is put back");
    assert_eq!(c.order(c.team).await, steps, "the first team's plan");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_of_two_phases_with_a_private_step_link_keeps_its_order(pool: PgPool) {
    put_back_beside_a_private_step_link(pool, 0).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_of_three_phases_with_a_private_step_link_keeps_its_order(pool: PgPool) {
    put_back_beside_a_private_step_link(pool, 1).await;
}

/// Runs of 40 edits, steps of the team's own and other slots among them, on a
/// plan of `shape` each, by the first team alone or by a second one. No answer
/// hides a changed order. A failure names its seed.
async fn no_edit_changes_the_order_unsaid(
    pool: PgPool,
    shape: u32,
    alone: bool,
    evolves: bool,
    runs: std::ops::Range<u32>,
) {
    let c = cast(pool).await;
    let editors = if alone {
        (c.team, c.writer, c.lead().await)
    } else {
        team_two(&c).await
    };
    let (mut kept, mut said) = (0, 0);
    let started = std::time::Instant::now();
    for i in runs {
        let seed = 0x0123_4567_u32
            .wrapping_mul(i + 1)
            .wrapping_mul(shape + 3)
            .wrapping_add(0x009e_3779);
        let tag = format!("{seed:#x}");
        let mut plan = Edited::of(&c, editors, plan_of(&tag, shape as usize)).await;
        let mut steps = plan.whole.clone();
        steps.extend(["Mine", "Mine too"].map(|s| format!("{tag} {s}")));
        let mut evolved = [false; 6];
        let mut state = seed;
        let mut roll = |below: usize| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize % below
        };
        for n in 0..40 {
            let at = roll(steps.len());
            let step = steps[at].clone();
            let edit = if !plan.now.contains(&step) {
                Edit::In(step.clone(), Some(roll(plan.now.len() + 1)))
            } else if evolves && at >= 4 && !evolved[at] {
                evolved[at] = true;
                Edit::Evolve(step.clone(), format!("{step}, evolved"))
            } else if plan.now.len() > 2 {
                Edit::Out(step.clone())
            } else {
                continue;
            };
            let what = format!("seed {tag}, edit {n}: {step} in {:?}", plan.now);
            if plan.edit(&what, edit).await {
                kept += 1;
            } else {
                said += 1;
            }
        }
        if !alone {
            let first = c.order(c.team).await;
            assert_eq!(first, plan.whole, "seed {tag}: the first team's plan");
        }
    }
    println!(
        "ORDER shape {shape} alone {alone} evolves {evolves}: {kept} kept, {said} said, {:?}",
        started.elapsed()
    );
    assert!(kept > 2 * said, "most edits are taken: {kept} and {said}");
}

/// Short sequences, each on a plan of its own and by either team. `-b` takes a
/// step out, `b@1` puts it in at slot 1; `m` and `n` are the team's own.
#[sqlx::test(migrations = "../../migrations")]
async fn short_runs_of_edits_keep_their_order_or_say_so(pool: PgPool) {
    let c = cast(pool).await;
    let first = (c.team, c.writer, c.lead().await);
    let second = team_two(&c).await;
    for (i, (shape, edits)) in [
        (0, "m@1 -b b@1"),
        (0, "-z n@2 -a a@2"),
        (1, "-a n@1 -y -z y@1 a@2"),
        (1, "-z m@0 -y -b b@2 z@0 -m y@2 -a n@1 -n"),
        (1, "-b b@0 -a"),
    ]
    .into_iter()
    .enumerate()
    {
        for (who, editors) in [("first", first), ("second", second)] {
            let tag = format!("{who} {i}");
            let mut plan = Edited::of(&c, editors, plan_of(&tag, shape)).await;
            // Three steps then `z`, or two then `y` and `z`.
            let names = if shape == 0 { "abcz" } else { "abyz" };
            let mut steps: std::collections::HashMap<char, String> =
                names.chars().zip(plan.whole.clone()).collect();
            steps.extend(['m', 'n'].map(|s| (s, format!("{tag} {s}"))));
            for (n, edit) in edits.split(' ').enumerate() {
                let what = format!("{tag}, edit {n}: {edit} of {edits}, in {:?}", plan.now);
                let edit = if let Some(step) = edit.strip_prefix('-') {
                    Edit::Out(steps[&step.chars().next().expect("a step")].clone())
                } else {
                    let (step, at) = edit.split_once('@').expect("a slot");
                    let step = &steps[&step.chars().next().expect("a step")];
                    // After a refusal or a delete that said so, the rest of the
                    // run still counts slots in the plan as it reads.
                    if plan.now.contains(step) {
                        continue;
                    }
                    let at = at.parse::<usize>().expect("a slot").min(plan.now.len());
                    Edit::In(step.clone(), Some(at))
                };
                if matches!(&edit, Edit::Out(step) if !plan.now.contains(step)) {
                    continue;
                }
                plan.edit(&what, edit).await;
            }
        }
    }
}

macro_rules! edit_runs {
    ($($test:ident: $shape:expr, $alone:expr, $evolves:expr, $runs:expr;)*) => {$(
        #[sqlx::test(migrations = "../../migrations")]
        async fn $test(pool: PgPool) {
            no_edit_changes_the_order_unsaid(pool, $shape, $alone, $evolves, $runs).await;
        }
    )*};
}

edit_runs! {
    no_edit_changes_the_order_unsaid_in_two_phases_a: 0, false, false, 0..8;
    no_edit_changes_the_order_unsaid_in_two_phases_b: 0, false, false, 8..16;
    no_edit_changes_the_order_unsaid_in_three_phases_a: 1, false, false, 0..8;
    no_edit_changes_the_order_unsaid_in_three_phases_b: 1, false, false, 8..16;
    no_edit_changes_the_order_unsaid_for_one_team_in_two_phases: 0, true, false, 0..4;
    no_edit_changes_the_order_unsaid_for_one_team_in_three_phases: 1, true, false, 0..4;
    no_edit_changes_the_order_unsaid_where_steps_evolve: 0, false, true, 16..20;
    no_edit_changes_the_order_unsaid_where_one_team_evolves_steps: 1, true, true, 16..20;
}

/// Steps and phases without a `plan_index` are read by the age of their edge,
/// not of their claim, and every edit counts slots in the order they are shown
/// in: here each has an older claim on a newer edge than the one after it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edit_sees_an_unindexed_plan_in_the_order_it_is_shown(pool: PgPool) {
    let c = cast(pool).await;
    let lead = c.lead().await;
    let mut plan = Edited::of(&c, (c.team, c.writer, lead), plan_of("old", 0)).await;
    sqlx::raw_sql(
        "DELETE FROM edges WHERE relationship = 'step_follows'; \
         WITH n AS (SELECT id, target_id, \
                           row_number() OVER (ORDER BY (properties->>'plan_index')::int) AS k \
                      FROM edges WHERE relationship = 'executes'), \
              e AS (UPDATE edges SET properties = properties - 'plan_index', \
                                     created_at = now() - n.k * interval '1 minute' \
                      FROM n WHERE n.id = edges.id) \
         UPDATE claims SET created_at = now() - interval '1 day' + n.k * interval '1 minute' \
           FROM n WHERE n.target_id = claims.id",
    )
    .execute(&c.pool)
    .await
    .expect("a plan from before plan_index");
    let mut shown = plan.whole.clone();
    shown.reverse();
    assert_eq!(
        c.order(c.team).await,
        shown,
        "the order the plan is shown in"
    );
    plan.now = shown;
    assert_eq!(plan.read("before any edit").await, plan.now);

    let nested = c.nested().await;
    let at = Edit::In("In the middle".into(), Some(2));
    assert!(plan.edit("in the middle", at).await);
    assert!(plan.edit("last", Edit::In("Last".into(), Some(5))).await);
    let new: Vec<_> = c.nested().await;
    let phases: Vec<_> = new
        .iter()
        .filter(|n| !nested.contains(n))
        .map(|(phase, _)| phase.as_str())
        .collect();
    assert_eq!(phases, ["old Check"; 2], "under the phase shown first");
}

/// Two links lead out of one step: the plan has no chain to follow and reads by
/// `plan_index`. An insert between two steps is refused, names that step and
/// says what to do; an append is taken, and either way out the text names lets
/// the insert through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_forked_plan_says_how_to_edit_it(pool: PgPool) {
    let c = cast(pool).await;
    let lead = c.lead().await;
    let editors = (c.team, c.writer, lead);
    for (tag, withdraw) in [("withdrawn", true), ("put back", false)] {
        let mut plan = Edited::of(&c, editors, plan_of(tag, 1)).await;
        let [a, b, check, _] = <[String; 4]>::try_from(plan.whole.clone()).expect("four steps");
        let fork: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                visibility, owner_group_id) \
             SELECT $1, 'claim', $2, 'claim', 'step_follows', visibility, owner_group_id \
               FROM claims WHERE id = $1 RETURNING id",
        )
        .bind(c.claim(&a).await)
        .bind(c.claim(&check).await)
        .fetch_one(&c.pool)
        .await
        .expect("a second link out of the first step");
        assert_eq!(plan.read("forked").await, plan.whole, "by plan_index");

        let put_in = format!("{tag} put in");
        let rows = c.rows().await;
        let refused = c
            .add_at(Some(c.writer), &put_in, Some(1))
            .await
            .expect_err("no one place for it");
        assert_eq!(c.rows().await, rows, "nothing written");
        for part in [
            "cannot be added at position 1".to_string(),
            format!(
                "step {} would have two step_follows links after it",
                c.claim(&a).await
            ),
            c.claim(&check).await.to_string(),
            "Append the step instead".to_string(),
            "(delete_edge)".to_string(),
            "(delete_step) and put it back".to_string(),
        ] {
            assert!(refused.message.contains(&part), "{part}: {refused:?}");
        }
        let last = Edit::In(format!("{tag} last"), Some(4));
        assert!(plan.edit("an append", last).await);

        if withdraw {
            sqlx::query("UPDATE edges SET valid_to = now() - interval '1 second' WHERE id = $1")
                .bind(fork)
                .execute(&c.pool)
                .await
                .expect("the wrong link withdrawn");
        } else {
            assert!(plan.edit("taken out", Edit::Out(check.clone())).await);
            assert!(plan.edit("put back", Edit::In(check, None)).await);
        }
        let edit = Edit::In(put_in.clone(), Some(1));
        assert!(plan.edit("the insert goes through", edit).await);
        assert_eq!(plan.now[..3], [a, put_in, b]);
    }
}

impl Cast {
    /// `step` cannot stand at `position` of `team`'s plan: the writer is told,
    /// and nothing is written.
    async fn not_put_back(&self, team: Uuid, writer: Uuid, step: &str, position: u32) {
        let (rows, order) = (self.rows().await, self.order(team).await);
        let answer = self.add_at(Some(writer), step, Some(position)).await;
        assert_eq!(self.rows().await, rows, "{step} at {position}: {answer:?}");
        assert_eq!(self.order(team).await, order, "{step} at {position}");
        let refused = answer.expect_err("another place");
        assert!(
            refused.message.contains("cannot be put back at position"),
            "{step} at {position}: {refused:?}"
        );
    }

    /// Every `(phase, step)` nesting.
    async fn nested(&self) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT s.content, t.content FROM edges e \
               JOIN claims s ON s.id = e.source_id JOIN claims t ON t.id = e.target_id \
              WHERE e.relationship = 'decomposes_to' ORDER BY 1, 2",
        )
        .fetch_all(&self.pool)
        .await
        .expect("the nesting")
    }
}

const PAIR: [&str; 2] = ["The first step", "The second step"];

impl Cast {
    /// A new generation of `NAME` with `steps` and one cross-reference, by the
    /// team's writer (the ordinary insert) or the admin (the definer).
    async fn state(
        &self,
        admin: bool,
        steps: &[&str],
        (source, target, relationship): (usize, usize, &str),
    ) -> Result<CallToolResult, McpError> {
        let params = ImproveWorkflowHierarchyParams {
            parent_canonical_name: NAME.to_string(),
            extraction: cross_reference(extraction(steps, 0), source, target, relationship),
        };
        let writer = token(self.writer);
        let writer_viewer = Viewer::resolve(&self.pool, self.writer)
            .await
            .expect("viewer");
        let (viewer, auth) = if admin {
            (&self.admin_viewer, &self.admin)
        } else {
            (&writer_viewer, &writer)
        };
        tools::workflow_ingest::improve_workflow_hierarchy(&self.server, viewer, params, Some(auth))
            .await
    }

    /// The source of every `alternative_of` link.
    async fn alternatives(&self) -> Vec<String> {
        self.links()
            .await
            .into_iter()
            .filter(|l| l.1 == "alternative_of")
            .map(|l| l.2)
            .collect()
    }
}

/// `alternative_of` stated the other way round finds the stored link, by the
/// team's writer as by the admin.
#[sqlx::test(migrations = "../../migrations")]
async fn an_alternative_stated_the_other_way_round_is_the_stored_one(pool: PgPool) {
    let c = cast(pool).await;
    for (i, (admin, source, target)) in [(false, 0, 1), (false, 1, 0), (true, 1, 0), (true, 0, 1)]
        .into_iter()
        .enumerate()
    {
        let own = format!("Step of call {i}");
        c.state(
            admin,
            &[PAIR[0], PAIR[1], &own],
            (source, target, "alternative_of"),
        )
        .await
        .unwrap_or_else(|e| panic!("call {i}: {e:?}"));
        assert_eq!(c.alternatives().await, [PAIR[0]], "call {i}");
    }
}

/// A link of the pair the caller cannot read: one `INVALID_REQUEST` conflict
/// for both relationships, from the ingest on both write paths and from the
/// link tools, that does not say a link is stored; nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_link_the_caller_cannot_read_is_a_neutral_conflict(pool: PgPool) {
    let c = cast(pool).await;
    let (first, second) = (c.claim(PAIR[0]).await, c.claim(PAIR[1]).await);
    for relationship in ["alternative_of", "shifted_to"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
        )
        .bind(first)
        .bind(second)
        .bind(relationship)
        .fetch_one(&c.pool)
        .await
        .expect("a link");
        let sealed: String = sqlx::query_scalar(
            "UPDATE edges SET visibility = 'group', owner_group_id = \
                    (SELECT g.id FROM groups g \
                      WHERE g.kind = 'personal' AND g.created_by_agent_id = $2) \
              WHERE id = $1 RETURNING visibility::text",
        )
        .bind(id)
        .bind(c.outsider)
        .fetch_one(&c.pool)
        .await
        .expect("the outsider's private link");
        assert_eq!(sealed, "group", "PREMISE");
    }
    let before = c.rows().await;
    let check = |what: String, refused: McpError| {
        assert_eq!(
            refused.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{what}: {refused:?}"
        );
        assert_eq!(
            refused.data.as_ref().map(|d| d["kind"].clone()),
            Some(json!("conflict")),
            "{what}"
        );
        assert!(
            refused.message.ends_with(epigraph_db::PAIR_LINK_REFUSAL),
            "{what}: {refused:?}"
        );
        for word in ["already", "alternative_of", "shifted_to", "uniq"] {
            assert!(!refused.message.contains(word), "{what}: {refused:?}");
        }
        refused.message.to_string()
    };
    let mut texts = std::collections::BTreeSet::new();
    for admin in [false, true] {
        for relationship in ["alternative_of", "shifted_to"] {
            for (source, target) in [(0, 1), (1, 0)] {
                let refused = c
                    .state(
                        admin,
                        &[PAIR[0], PAIR[1], "Another step"],
                        (source, target, relationship),
                    )
                    .await
                    .expect_err("the pair is taken");
                let what = format!("admin {admin} {relationship} {source} > {target}");
                texts.insert(check(what, refused));
            }
        }
    }
    assert_eq!(texts.len(), 1, "one answer for all: {texts:?}");

    let viewer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
    let alternative = tools::link_alternative::link_alternative(
        &c.server,
        &viewer,
        serde_json::from_value(json!({
            "claim_a": first.to_string(),
            "claim_b": second.to_string(),
        }))
        .expect("params"),
        Some(&token(c.writer)),
    )
    .await
    .expect_err("link_alternative");
    let succession = tools::link_epistemic::link_epistemic(
        &c.server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: second.to_string(),
            target_claim_id: first.to_string(),
            relationship: "shifted_to".to_string(),
            properties: None,
        },
        Some(&token(c.writer)),
    )
    .await
    .expect_err("link_epistemic");
    assert_eq!(
        check("link_alternative".into(), alternative),
        check("link_epistemic".into(), succession)
    );
    assert_eq!(c.rows().await, before, "nothing written");
}

/// An ingest that meets the opposite `alternative_of` of a session still in
/// flight waits, then finds that link.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_waits_for_the_opposite_alternative_in_flight(pool: PgPool) {
    let c = cast(pool).await;
    let (first, second) = (c.claim(PAIR[0]).await, c.claim(PAIR[1]).await);
    let viewer = Viewer::resolve(&c.pool, c.writer).await.expect("viewer");
    for admin in [false, true] {
        sqlx::query("DELETE FROM edges WHERE relationship = 'alternative_of'")
            .execute(&c.pool)
            .await
            .expect("a pair with no link");
        let mut held = c.scoped.begin_as(&viewer).await.expect("begin_as");
        epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
            &mut held,
            None,
            first,
            "claim",
            second,
            "claim",
            "alternative_of",
            None,
            None,
            None,
        )
        .await
        .expect("the link in flight");
        let own = format!("Step, admin {admin}");
        let steps = [PAIR[0], PAIR[1], own.as_str()];
        let release = async {
            a_session_waits(&c.pool).await;
            held.commit().await.expect("commit");
        };
        let (stated, ()) = tokio::join!(c.state(admin, &steps, (1, 0, "alternative_of")), release);
        stated.unwrap_or_else(|e| panic!("admin {admin}: {e:?}"));
        assert_eq!(c.alternatives().await, [PAIR[0]], "admin {admin}");
    }
}

/// Returns once a session of this database waits for another's transaction.
async fn a_session_waits(pool: &PgPool) {
    for _ in 0..600 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                             WHERE a.datname = current_database() \
                               AND cardinality(pg_blocking_pids(a.pid)) > 0)",
        )
        .fetch_one(pool)
        .await
        .expect("read the waits");
        if blocked {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no session waited: the two writers never met");
}
