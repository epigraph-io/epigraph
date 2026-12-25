//! The review-queue tools (migration 417, backlog d24e7189) on the
//! application role: a staged claim or link moves no other claim's belief
//! until another writer of the owning team commits it, and then it ends where
//! `submit_claim` and `link_epistemic` would have put it.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::tools::candidates;
use epigraph_mcp::types::{
    DecideCandidatesParams, LinkEpistemicParams, ListCandidatesParams, SubmitClaimParams,
};
use epigraph_mcp::{tools, EpiGraphMcpFull};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// (belief, plausibility, betp).
type Cache = (Option<f64>, Option<f64>, Option<f64>);

struct World {
    server: EpiGraphMcpFull,
    pool: PgPool,
    team: Uuid,
    author: Uuid,
    colleague: Uuid,
    reader: Uuid,
}

async fn world(pool: PgPool) -> World {
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x3du8; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped);

    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'review-team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .execute(&pool)
    .await
    .expect("seed team");
    let mut agents = Vec::new();
    for (label, role) in [
        ("review-author", "writer"),
        ("review-colleague", "writer"),
        ("review-reader", "reader"),
    ] {
        let (agent, _) = fixture::seed_agent_with_group(&pool, label).await;
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(team)
        .bind(agent)
        .bind(role)
        .execute(&pool)
        .await
        .expect("seed membership");
        agents.push(agent);
    }
    World {
        server,
        pool,
        team,
        author: agents[0],
        colleague: agents[1],
        reader: agents[2],
    }
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: ["claims:read", "claims:write", "edges:write"]
            .map(str::to_string)
            .to_vec(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn json_of(result: &CallToolResult) -> Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

fn uuid(value: &Value) -> Uuid {
    value
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no uuid in {value}"))
}

impl World {
    async fn viewer(&self, agent: Uuid) -> Viewer {
        Viewer::resolve(&self.pool, agent).await.expect("viewer")
    }

    async fn submit(&self, content: &str, staged: bool) -> Result<Value, McpError> {
        // Its own evidence, so a repeat is not refused for the evidence's sake.
        let record = if staged {
            "the draft's note"
        } else {
            "the log line"
        };
        let params = SubmitClaimParams {
            content: content.into(),
            methodology: "direct_observation".into(),
            evidence_data: format!("{record} for: {content}"),
            evidence_type: "empirical".into(),
            confidence: 0.8,
            source_url: None,
            reasoning: None,
            labels: vec![],
            novelty_threshold: None,
            visibility: Some("team".into()),
            group_id: Some(self.team.to_string()),
            dataset: None,
        };
        let (viewer, auth) = (self.viewer(self.author).await, token(self.author));
        if staged {
            candidates::stage_candidate_claim(&self.server, &viewer, params, Some(&auth)).await
        } else {
            tools::claims::submit_claim(&self.server, &viewer, params, Some(&auth)).await
        }
        .map(|r| json_of(&r))
    }

    async fn claim(&self, content: &str, staged: bool) -> Uuid {
        uuid(&self.submit(content, staged).await.expect("write the claim")["claim_id"])
    }

    async fn link(&self, source: Uuid, target: Uuid, staged: bool) -> Result<Value, McpError> {
        let params = LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".into(),
            properties: None,
        };
        let (viewer, auth) = (self.viewer(self.author).await, token(self.author));
        if staged {
            candidates::stage_candidate_edge(&self.server, &viewer, params, Some(&auth)).await
        } else {
            tools::link_epistemic::link_epistemic(&self.server, &viewer, params, Some(&auth)).await
        }
        .map(|r| json_of(&r))
    }

    async fn queue(&self, agent: Uuid) -> Vec<(Uuid, bool)> {
        let params = ListCandidatesParams {
            kind: None,
            limit: None,
            after: None,
        };
        let out = candidates::list_candidates(&self.server, &self.viewer(agent).await, params)
            .await
            .expect("list the queue");
        json_of(&out)["candidates"]
            .as_array()
            .expect("candidates")
            .iter()
            .map(|r| (uuid(&r["id"]), r["can_decide"].as_bool().expect("flag")))
            .collect()
    }

    async fn decide(&self, edges: bool, agent: Uuid, decision: &str, ids: &[Uuid]) -> Value {
        let params = DecideCandidatesParams {
            ids: ids.iter().map(Uuid::to_string).collect(),
            decision: decision.into(),
            reason: Some("reviewed".into()),
        };
        let (viewer, auth) = (self.viewer(agent).await, token(agent));
        let out = if edges {
            candidates::decide_candidate_edges(&self.server, &viewer, params, Some(&auth)).await
        } else {
            candidates::decide_candidate_claims(&self.server, &viewer, params, Some(&auth)).await
        };
        json_of(&out.expect("decide"))
    }

    async fn cache(&self, claim: Uuid) -> Cache {
        sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("read the cache")
    }

    /// `(claims, edges, evidence)` rows.
    async fn rows(&self) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                    (SELECT count(*) FROM evidence)",
        )
        .fetch_one(&self.pool)
        .await
        .expect("count rows")
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_staged_pair_ends_where_the_live_tools_put_it_once_a_colleague_commits(pool: PgPool) {
    let w = world(pool).await;
    let target = w.claim("the pump failed at noon", false).await;
    let live_target = w
        .claim("the pump failed at noon in the twin plant", false)
        .await;
    let before = w.cache(target).await;
    assert!(
        before.0.is_some(),
        "PREMISE: a submitted claim has a belief"
    );
    assert_eq!(before, w.cache(live_target).await, "PREMISE: equal twins");

    let source = w.claim("the pressure log drops at noon", true).await;
    let staged = w.link(source, target, true).await.expect("stage the link");
    assert_eq!(staged["candidate_state"], json!("candidate"));
    let edge = uuid(&staged["edge_id"]);
    assert_eq!(
        w.cache(target).await,
        before,
        "staging moves no other claim"
    );

    // Its authorship, evidence and trace edges are not up for review.
    assert_eq!(
        w.queue(w.colleague).await,
        vec![(source, true), (edge, true)]
    );
    assert_eq!(
        w.queue(w.reader).await,
        vec![(source, false), (edge, false)]
    );

    let out = w.decide(false, w.reader, "commit", &[source]).await;
    assert_eq!(
        out["not_decided"],
        json!([source]),
        "a reader decides nothing"
    );
    assert_eq!(w.queue(w.author).await.len(), 2);

    let out = w.decide(false, w.colleague, "commit", &[source]).await;
    assert_eq!(out["decided"], json!([source]));
    assert_eq!(w.cache(target).await, before, "the link still waits");
    let out = w.decide(true, w.colleague, "commit", &[edge]).await;
    assert_eq!(out["wired_edges"], json!([edge]));
    assert_eq!(out["refolded_targets"], json!([target]));

    let live_source = w
        .claim("the pressure log drops at noon in the twin plant", false)
        .await;
    w.link(live_source, live_target, false).await.expect("link");
    let live = w.cache(live_target).await;
    assert_ne!(live, before, "PREMISE: the live link moves its target");
    assert_eq!(w.cache(target).await, live);
    assert!(w.queue(w.author).await.is_empty());
}

#[sqlx::test(migrations = "../../migrations")]
async fn staging_what_is_already_there_is_refused_and_writes_nothing(pool: PgPool) {
    let w = world(pool).await;
    let a = w.claim("the door was shut", false).await;
    let b = w.claim("the door was locked", false).await;
    let edge = uuid(&w.link(a, b, false).await.expect("link")["edge_id"]);
    let before = w.rows().await;

    let refused = w
        .submit("the door was shut", true)
        .await
        .expect_err("the claim exists");
    assert!(refused.message.contains(&a.to_string()), "{refused:?}");
    let refused = w.link(a, b, true).await.expect_err("the link exists");
    assert!(refused.message.contains(&edge.to_string()), "{refused:?}");

    assert_eq!(w.rows().await, before);
    assert!(w.queue(w.author).await.is_empty());
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rejection_needs_a_reason(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.claim("the valve was open", true).await;
    let (viewer, auth) = (w.viewer(w.author).await, token(w.author));
    let refused = candidates::decide_candidate_claims(
        &w.server,
        &viewer,
        DecideCandidatesParams {
            ids: vec![claim.to_string()],
            decision: "reject".into(),
            reason: None,
        },
        Some(&auth),
    )
    .await
    .expect_err("no reason");
    assert!(refused.message.contains("reason"), "{refused:?}");
    assert_eq!(w.queue(w.author).await, vec![(claim, true)]);

    let out = w.decide(false, w.author, "reject", &[claim]).await;
    assert_eq!(out["decided"], json!([claim]));
    assert!(w.queue(w.author).await.is_empty());
}
