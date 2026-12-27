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
    ConsolidateClaimsParams, DecideCandidatesParams, LinkEpistemicParams, ListCandidatesParams,
    SubmitClaimParams, SupersedeClaimParams,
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
    /// In no group with the others.
    outsider: Uuid,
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
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "review-outsider").await;
    World {
        server,
        pool,
        team,
        author: agents[0],
        colleague: agents[1],
        reader: agents[2],
        outsider,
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
        self.link_by(self.author, source, target, staged).await
    }

    async fn link_by(
        &self,
        agent: Uuid,
        source: Uuid,
        target: Uuid,
        staged: bool,
    ) -> Result<Value, McpError> {
        let params = LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".into(),
            properties: None,
        };
        let (viewer, auth) = (self.viewer(agent).await, token(agent));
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

/// Who owns and signed a row, and the review decision on it.
type Record = (
    Option<Uuid>,
    Option<Uuid>,
    bool,
    String,
    Option<Uuid>,
    Option<String>,
);

async fn record(w: &World, table: &str, id: Uuid) -> Record {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, signer_id, signature IS NOT NULL, candidate_state::text, \
                candidate_decided_by, candidate_reason FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("read the record")
}

/// Over a rejected claim and link the live tools write what they write where
/// nothing was staged: owner, signature, belief. The rejections stand.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_write_over_a_rejected_candidate_is_a_fresh_live_write(pool: PgPool) {
    let w = world(pool).await;
    let target = w.claim("the fan stopped at dusk", false).await;
    let twin_target = w.claim("the twin fan stopped at dusk", false).await;

    let old_claim = w.claim("the fan log ends at dusk", true).await;
    w.decide(false, w.colleague, "reject", &[old_claim]).await;
    let old_claim_record = record(&w, "claims", old_claim).await;
    assert_eq!(old_claim_record.4, Some(w.colleague));

    let source = w.claim("the fan log ends at dusk", false).await;
    let twin_source = w.claim("the twin fan log ends at dusk", false).await;
    assert_ne!(source, old_claim);
    let fresh = record(&w, "claims", twin_source).await;
    assert_eq!(fresh.0, Some(w.team));
    assert_eq!(fresh.3, "committed");
    assert_eq!(record(&w, "claims", source).await, fresh);
    assert_eq!(w.cache(source).await, w.cache(twin_source).await);

    let old_link = uuid(&w.link(source, target, true).await.expect("stage")["edge_id"]);
    w.decide(true, w.colleague, "reject", &[old_link]).await;
    let old_link_record = record(&w, "edges", old_link).await;
    let link = w.link_by(w.colleague, source, target, false).await;
    let link = uuid(&link.expect("the live link")["edge_id"]);
    let twin = w
        .link_by(w.colleague, twin_source, twin_target, false)
        .await;
    let twin = uuid(&twin.expect("the twin link")["edge_id"]);
    assert_ne!(link, old_link);
    let fresh = record(&w, "edges", twin).await;
    assert!(fresh.2, "PREMISE: a live link is signed");
    assert_eq!(record(&w, "edges", link).await, fresh);
    assert_eq!(w.cache(target).await, w.cache(twin_target).await);

    assert_eq!(record(&w, "claims", old_claim).await, old_claim_record);
    assert_eq!(record(&w, "edges", old_link).await, old_link_record);
}

/// The live tools refuse what is waiting, naming the candidate, and write
/// nothing, as the HTTP routes do.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_write_over_a_waiting_candidate_is_refused_with_its_id(pool: PgPool) {
    let w = world(pool).await;
    let a = w.claim("the lamp was lit", false).await;
    let b = w.claim("the room was bright", false).await;
    let claim = w.claim("the switch was on", true).await;
    let edge = uuid(&w.link(a, b, true).await.expect("stage")["edge_id"]);
    let before = (w.rows().await, w.cache(b).await);

    for (candidate, answer) in [
        (claim, w.submit("the switch was on", false).await),
        (edge, w.link_by(w.colleague, a, b, false).await),
    ] {
        let refused = answer.expect_err("it is waiting");
        assert!(
            refused.message.contains(&candidate.to_string()),
            "{refused:?}"
        );
        assert!(
            refused.message.contains("waiting for review"),
            "{refused:?}"
        );
    }
    assert_eq!((w.rows().await, w.cache(b).await), before);
    assert_eq!(w.queue(w.author).await.len(), 2);

    // The candidate still commits.
    let out = w.decide(true, w.colleague, "commit", &[edge]).await;
    assert_eq!(out["wired_edges"], json!([edge]));
}

/// What the database holds once per pair is not staged: waiting, it would
/// stand in the way of a live write.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_held_once_per_pair_is_not_staged(pool: PgPool) {
    let w = world(pool).await;
    let a = w.claim("the tariff is ten", false).await;
    let b = w.claim("the tariff is twelve", false).await;
    let before = w.rows().await;
    for (relationship, properties) in [
        ("shifted_to", None),
        (
            "contradicts",
            Some(json!({"source": "cross_source_matcher"})),
        ),
    ] {
        let params = LinkEpistemicParams {
            source_claim_id: a.to_string(),
            target_claim_id: b.to_string(),
            relationship: relationship.into(),
            properties,
        };
        let (viewer, auth) = (w.viewer(w.author).await, token(w.author));
        candidates::stage_candidate_edge(&w.server, &viewer, params, Some(&auth))
            .await
            .expect_err("not stageable");
    }
    assert_eq!(w.rows().await, before);
}

/// Every row a reader returns that is not committed says so, a committed row
/// does not, and a waiting `contradicts` link contests nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn readers_mark_what_is_not_committed(pool: PgPool) {
    fn p<T: serde::de::DeserializeOwned>(value: Value) -> T {
        serde_json::from_value(value).expect("params")
    }
    /// `candidate_state` of the row whose `key` is `id`.
    fn mark(rows: &Value, key: &str, id: Uuid) -> Value {
        rows.as_array()
            .expect("rows")
            .iter()
            .find(|r| r[key] == json!(id))
            .unwrap_or_else(|| panic!("no {id} in {rows}"))
            .get("candidate_state")
            .cloned()
            .unwrap_or(Value::Null)
    }
    let w = world(pool).await;
    let target = w.claim("the quorbulator hummed all night", false).await;
    let source = w.claim("the quorbulator was silent all night", false).await;
    let waiting = w.claim("the quorbulator was unplugged", true).await;
    let rejected = w.claim("the quorbulator was never built", true).await;
    w.decide(false, w.colleague, "reject", &[rejected]).await;
    let viewer = w.viewer(w.reader).await;
    let belief = |claim: Uuid| {
        let params = p(json!({"claim_id": claim}));
        tools::ds::get_belief(&w.server, &viewer, params)
    };
    let before = json_of(&belief(target).await.expect("belief"));

    let params = LinkEpistemicParams {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: "contradicts".into(),
        properties: None,
    };
    let (author, auth) = (w.viewer(w.author).await, token(w.author));
    let staged = candidates::stage_candidate_edge(&w.server, &author, params, Some(&auth)).await;
    let edge = uuid(&json_of(&staged.expect("stage"))["edge_id"]);
    let from_waiting = uuid(&w.link(waiting, target, false).await.expect("link")["edge_id"]);

    let after = json_of(&belief(target).await.expect("belief"));
    assert_eq!(after, before, "the link moves no belief");

    let expected = [
        (target, Value::Null),
        (waiting, json!("candidate")),
        (rejected, json!("rejected")),
    ];
    for (claim, state) in &expected {
        let params = p(json!({"claim_id": claim}));
        let got = tools::claims::get_claim(&w.server, &viewer, params).await;
        assert_eq!(json_of(&got.expect("get_claim"))["candidate_state"], *state);
        let params = p(json!({"claim_id": claim}));
        let got = tools::claims::verify_claim(&w.server, &viewer, params).await;
        let got = json_of(&got.expect("verify_claim"));
        assert_eq!(got["candidate_state"], *state, "{got}");
    }
    let listed = tools::claims::query_claims(&w.server, &viewer, p(json!({"limit": 50}))).await;
    let listed = json_of(&listed.expect("query_claims"));
    let recalled = tools::memory::recall(
        &w.server,
        &viewer,
        p(json!({"query": "quorbulator", "min_truth": 0.0, "limit": 10})),
    )
    .await;
    let recalled = json_of(&recalled.expect("recall"))["results"].clone();
    for (claim, state) in &expected {
        assert_eq!(mark(&listed, "id", *claim), *state);
        assert_eq!(mark(&recalled, "claim_id", *claim), *state);
    }
    let prefix = |id: Uuid, kind: &str| {
        let params = p(json!({"prefix": id, "kind": kind}));
        tools::claim_ids::resolve_claim_id_prefix(&w.server, &viewer, params)
    };
    for (claim, state) in &expected {
        let believed = json_of(&belief(*claim).await.expect("belief"));
        let marked = believed.get("candidate_state").cloned();
        assert_eq!(marked.unwrap_or(Value::Null), *state);
        let resolved = json_of(&prefix(*claim, "claim").await.expect("prefix"));
        assert_eq!(mark(&resolved["matches"], "id", *claim), *state);
    }
    for (link, state) in [(edge, json!("candidate")), (from_waiting, Value::Null)] {
        let resolved = json_of(&prefix(link, "edge").await.expect("prefix"));
        assert_eq!(mark(&resolved["matches"], "id", link), state);
    }
    let hit = recalled.as_array().expect("hits").iter();
    let hit = hit.clone().find(|h| h["claim_id"] == json!(target));
    assert_eq!(hit.expect("the target").get("is_contested"), None);

    let params = p(json!({"node_id": target, "relationship": "contradicts"}));
    let near = tools::graph::get_neighborhood(&w.server, &viewer, params).await;
    let near = json_of(&near.expect("get_neighborhood"));
    assert_eq!(mark(&near["edges"], "edge_id", edge), json!("candidate"));
    let params = p(json!({"node_id": target, "relationship": "supports"}));
    let near = tools::graph::get_neighborhood(&w.server, &viewer, params).await;
    let near = json_of(&near.expect("get_neighborhood"));
    assert_eq!(mark(&near["edges"], "edge_id", from_waiting), Value::Null);

    for (start, state, link_state) in [
        (source, Value::Null, json!("candidate")),
        (waiting, json!("candidate"), Value::Null),
    ] {
        let params = p(json!({"start_id": start, "max_depth": 1}));
        let walk = tools::graph::traverse(&w.server, &viewer, params).await;
        let walk = json_of(&walk.expect("traverse"));
        assert_eq!(mark(&walk["nodes"], "id", start), state);
        assert_eq!(mark(&walk["nodes"], "id", target), Value::Null);
        assert_eq!(mark(&walk["edges"], "target_id", target), link_state);
    }
}

/// The readers of beliefs, lineage, themes, workflows and match pairs mark what
/// is not committed as the claim reads above do.
#[sqlx::test(migrations = "../../migrations")]
async fn belief_lineage_and_listing_readers_mark_what_is_not_committed(pool: PgPool) {
    fn p<T: serde::de::DeserializeOwned>(value: Value) -> T {
        serde_json::from_value(value).expect("params")
    }
    let w = world(pool).await;
    let claims = [
        w.claim("The gauge rose. The valve opened.", false).await,
        w.claim("The gauge fell. The valve closed.", true).await,
        w.claim("The gauge broke. The valve jammed.", true).await,
    ];
    // A flat workflow is a claim whose content is its plan.
    let plan = |n: u8| json!({"goal": format!("read gauge {n}"), "steps": ["look"]}).to_string();
    let flows = [
        w.claim(&plan(1), false).await,
        w.claim(&plan(2), true).await,
        w.claim(&plan(3), true).await,
    ];
    let rejected = [claims[2], flows[2]];
    w.decide(false, w.colleague, "reject", &rejected).await;
    let expected = vec![Value::Null, json!("candidate"), json!("rejected")];
    // The mark of each claim's row, found by `key`.
    let marks = |rows: &Value, key: &str, claims: &[Uuid]| -> Vec<Value> {
        let state = |claim: &Uuid| {
            rows.as_array()
                .unwrap_or_else(|| panic!("no rows in {rows}"))
                .iter()
                .find(|r| {
                    r[key]
                        .as_str()
                        .is_some_and(|k| k.ends_with(&claim.to_string()))
                })
                .unwrap_or_else(|| panic!("no {claim} by {key} in {rows}"))["candidate_state"]
                .clone()
        };
        claims.iter().map(state).collect()
    };
    let viewer = w.viewer(w.reader).await;
    let (server, viewer) = (&w.server, &viewer);

    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description) VALUES ('pumps', 'test') RETURNING id",
    )
    .fetch_one(&w.pool)
    .await
    .expect("theme");
    let perspective: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id) VALUES ('pumps', $1) RETURNING id",
    )
    .bind(w.reader)
    .fetch_one(&w.pool)
    .await
    .expect("perspective");
    let frame: Uuid =
        sqlx::query_scalar("SELECT frame_id FROM mass_functions WHERE claim_id = $1 LIMIT 1")
            .bind(claims[0])
            .fetch_one(&w.pool)
            .await
            .expect("the frame a submission writes to");
    for (sql, with) in [
        ("UPDATE claims SET theme_id = $2 WHERE id = ANY($1)", theme),
        (
            "INSERT INTO ds_combined_beliefs (claim_id, frame_id, scope_type, scope_id, belief, \
                                              plausibility, pignistic_prob) \
             SELECT c, (SELECT frame_id FROM mass_functions WHERE claim_id = c LIMIT 1), \
                    'perspective', $2, 0.6, 1.0, 0.8 FROM unnest($1::uuid[]) c",
            perspective,
        ),
        (
            "INSERT INTO ds_bayesian_divergence (claim_id, frame_id, pignistic_prob, \
                                                 bayesian_posterior, kl_divergence) \
             SELECT unnest($1::uuid[]), $2, 0.8, 0.5, 0.2",
            frame,
        ),
    ] {
        sqlx::query(sql)
            .bind(claims.to_vec())
            .bind(with)
            .execute(&w.pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    sqlx::query("UPDATE claims SET labels = ARRAY['workflow'] WHERE id = ANY($1)")
        .bind(flows.to_vec())
        .execute(&w.pool)
        .await
        .expect("the workflow label");

    // One claim per call.
    let mut singles: std::collections::BTreeMap<&str, Vec<Value>> = Default::default();
    for claim in claims {
        let mut scoped = json!({
            "claim_id": claim, "scope_type": "perspective", "scope_id": perspective,
        });
        let stored = tools::ds::scoped_belief(server, viewer, p(scoped.clone())).await;
        scoped["frame_id"] = json!(frame);
        let computed = tools::ds::scoped_belief(server, viewer, p(scoped)).await;
        let diverged = tools::ds::get_divergence(server, viewer, p(json!({"claim_id": claim})));
        let compared = tools::ds::compare_methods(
            server,
            viewer,
            p(json!({"claim_id": claim, "frame_id": frame, "hypothesis_index": 0})),
        );
        for (name, got) in [
            ("scoped_belief, stored", stored),
            ("scoped_belief, computed", computed),
            ("get_divergence", diverged.await),
            ("compare_methods", compared.await),
        ] {
            let got = json_of(&got.unwrap_or_else(|e| panic!("{name}: {e:?}")));
            singles
                .entry(name)
                .or_default()
                .push(got["candidate_state"].clone());
        }
    }
    for (name, got) in singles {
        assert_eq!(got, expected, "{name}");
    }

    // Lineage: a bundle or a chain per claim, whose root is the claim.
    for (shape, rows, key) in [("bundle", "entities", "@id"), ("chain", "nodes", "id")] {
        let mut found = Vec::new();
        for claim in claims {
            let params = p(json!({"claim_id": claim, "shape": shape}));
            let got = tools::provenance::get_provenance(server, viewer, params).await;
            let got = json_of(&got.expect("get_provenance"));
            let list = got[rows].as_array();
            let list = list.unwrap_or_else(|| panic!("{shape}: no {rows} in {got}"));
            let own = |r: &&Value| {
                r[key]
                    .as_str()
                    .is_some_and(|k| k.ends_with(&claim.to_string()))
            };
            let root = list.iter().find(own);
            found.push(root.unwrap_or_else(|| panic!("{got}"))["candidate_state"].clone());
        }
        assert_eq!(found, expected, "{shape}");
    }

    // Lists.
    let screened =
        tools::atomicity::screen_claim_atomicity(server, viewer, p(json!({"claim_ids": claims})))
            .await;
    let screened = json_of(&screened.expect("screen"));
    assert_eq!(marks(&screened["claims"], "claim_id", &claims), expected);
    let compound = tools::atomicity::query_compound_claims(
        server,
        viewer,
        p(json!({"population": "all", "min_conjuncts": 2, "limit": 50})),
    )
    .await;
    let compound = json_of(&compound.expect("query_compound_claims"));
    assert_eq!(marks(&compound["claims"], "claim_id", &claims), expected);
    let themed = tools::themes::get_theme(
        server,
        viewer,
        p(json!({"theme_id": theme, "members_limit": 10})),
    )
    .await;
    let themed = json_of(&themed.expect("get_theme"));
    assert_eq!(marks(&themed["members"], "claim_id", &claims), expected);
    let found = tools::workflows::find_workflow(
        server,
        viewer,
        p(json!({"goal": "read gauge", "min_truth": 0.0, "limit": 20})),
    )
    .await;
    let found = json_of(&found.expect("find_workflow"));
    assert_eq!(marks(&found, "workflow_id", &flows), expected);
    let listed =
        tools::workflow_hierarchical::list_workflows(server, viewer, p(json!({"limit": 50}))).await;
    let listed = json_of(&listed.expect("list_workflows"));
    assert_eq!(marks(&listed["workflows"], "workflow_id", &flows), expected);

    // A pair marks each side.
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        sqlx::query(
            "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
             VALUES (LEAST($1, $2), GREATEST($1, $2), 0.9, '{}'::jsonb, 'pending')",
        )
        .bind(claims[a])
        .bind(claims[b])
        .execute(&w.pool)
        .await
        .expect("pair");
    }
    let pending = tools::matching::list_match_candidates(server, viewer, p(json!({}))).await;
    let matched = tools::matching::find_cross_source_matches(
        server,
        viewer,
        p(json!({"claim_id": claims[0]})),
    )
    .await;
    let pending = json_of(&pending.expect("list_match_candidates"));
    let matched = json_of(&matched.expect("find_cross_source_matches"))["candidates"].clone();
    for (rows, pairs) in [(&pending, 3), (&matched, 2)] {
        let rows = rows.as_array().unwrap_or_else(|| panic!("{rows}"));
        assert_eq!(rows.len(), pairs, "{rows:?}");
        for row in rows {
            for side in ["claim_a", "claim_b"] {
                let at = claims.iter().position(|c| row[side] == json!(c));
                let state = &row[format!("{side}_candidate_state")];
                assert_eq!(*state, expected[at.expect("a known claim")], "{row}");
            }
        }
    }
}

/// A link that waits for another group's review stops none of the tools that
/// write it live, and committing it afterwards names the live one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_link_does_not_wait_for_another_groups_review(pool: PgPool) {
    use epigraph_mcp::types::{
        BatchLinkEpistemicEdge, BatchLinkEpistemicParams, DecideMatchCandidateParams,
    };
    let w = world(pool).await;
    for tool in [
        "link_epistemic",
        "batch_link_epistemic",
        "decide_match_candidate",
    ] {
        let mut ends = Vec::new();
        for end in ["first", "second"] {
            let text = format!("the {end} end for {tool}");
            let id = fixture::seed_public_claim(&w.pool, w.author, &text).await;
            ends.push(id);
        }
        ends.sort();
        let (a, b) = (ends[0], ends[1]);
        let relationship = "contradicts";
        let stage = LinkEpistemicParams {
            source_claim_id: b.to_string(),
            target_claim_id: a.to_string(),
            relationship: relationship.into(),
            properties: None,
        };
        let out = candidates::stage_candidate_edge(
            &w.server,
            &w.viewer(w.outsider).await,
            stage,
            Some(&token(w.outsider)),
        )
        .await
        .unwrap_or_else(|e| panic!("{tool}: stage: {e:?}"));
        let staged = uuid(&json_of(&out)["edge_id"]);

        let (viewer, auth) = (w.viewer(w.colleague).await, token(w.colleague));
        let out = match tool {
            "link_epistemic" => {
                let params = LinkEpistemicParams {
                    source_claim_id: a.to_string(),
                    target_claim_id: b.to_string(),
                    relationship: relationship.into(),
                    properties: None,
                };
                tools::link_epistemic::link_epistemic(&w.server, &viewer, params, Some(&auth)).await
            }
            "batch_link_epistemic" => {
                let params = BatchLinkEpistemicParams {
                    edges: vec![BatchLinkEpistemicEdge {
                        source_claim_id: a.to_string(),
                        target_claim_id: b.to_string(),
                        relationship: relationship.into(),
                        properties: None,
                    }],
                    mode: None,
                    dry_run: None,
                };
                tools::batch_link_epistemic::batch_link_epistemic(
                    &w.server,
                    &viewer,
                    params,
                    Some(&auth),
                )
                .await
            }
            _ => {
                let pair: Uuid = sqlx::query_scalar(
                    "INSERT INTO match_candidates (claim_a, claim_b, score, features, status, \
                                                   verifier_verdict) \
                     VALUES ($1, $2, 0.9, '{}', 'pending', 'contradicts') RETURNING id",
                )
                .bind(a)
                .bind(b)
                .fetch_one(&w.pool)
                .await
                .expect("a pending pair");
                let params = DecideMatchCandidateParams {
                    candidate_id: pair.to_string(),
                    verdict: "promote".into(),
                };
                tools::matching::decide_match_candidate(&w.server, &viewer, params, Some(&auth))
                    .await
            }
        }
        .unwrap_or_else(|e| panic!("{tool}: {e:?}"));
        assert!(
            !json_of(&out).to_string().contains(&staged.to_string()),
            "{tool}: {out:?}"
        );
        let live: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM edges WHERE relationship = 'contradicts' \
                AND source_id IN ($1, $2) AND candidate_state = 'committed'",
        )
        .bind(a)
        .bind(b)
        .fetch_all(&w.pool)
        .await
        .expect("the live links");
        assert_eq!(live.len(), 1, "{tool}");
        assert!(w.queue(w.outsider).await.contains(&(staged, true)));
        let out = w.decide(true, w.outsider, "commit", &[staged]).await;
        assert_eq!(
            out["live_twins"],
            json!([{"id": staged, "live_id": live[0]}]),
            "{tool}"
        );
    }
}

/// Every tool that supersedes or consolidates.
const RETIRING_TOOLS: &[&str] = &[
    "supersede_claim",
    "evolve_step",
    "merge",
    "abstract",
    "identity: a duplicate",
    "identity: the survivor",
];

impl World {
    /// `tool` on `claim`, with `other` where it takes two claims, by the
    /// team's author.
    async fn retire(
        &self,
        tool: &str,
        claim: Uuid,
        other: Uuid,
    ) -> Result<CallToolResult, McpError> {
        let (viewer, auth) = (self.viewer(self.author).await, token(self.author));
        let content = format!("in place of {claim}");
        let mut params = ConsolidateClaimsParams {
            source_claim_ids: vec![other.to_string(), claim.to_string()],
            merged_content: content.clone(),
            mode: String::new(),
            survivor_claim_id: None,
            reason: "one text".into(),
            confidence: Some(0.6),
        };
        match tool {
            "supersede_claim" => {
                let params = SupersedeClaimParams {
                    claim_id: claim.to_string(),
                    content,
                    truth_value: 0.6,
                    reason: "reworded".into(),
                    cause: None,
                };
                return tools::supersede::supersede_claim(
                    &self.server,
                    &viewer,
                    params,
                    Some(&auth),
                )
                .await;
            }
            "evolve_step" => {
                let params = tools::evolve_step::EvolveStepParams {
                    parent_id: claim.to_string(),
                    canonical_name: None,
                    step_index: None,
                    step_lineage_id: String::new(),
                    content,
                    edge_type: "supersedes".into(),
                    rationale: None,
                    level: None,
                };
                return tools::evolve_step::evolve_step(&self.server, &viewer, params, Some(&auth))
                    .await;
            }
            "merge" | "abstract" => params.mode = tool.into(),
            "identity: a duplicate" | "identity: the survivor" => {
                let survivor = if tool.ends_with("survivor") {
                    claim
                } else {
                    other
                };
                params.mode = "identity".into();
                params.merged_content = String::new();
                params.survivor_claim_id = Some(survivor.to_string());
                params.confidence = None;
            }
            other => panic!("no tool {other}"),
        }
        tools::consolidate::consolidate_claims(&self.server, &viewer, params, Some(&auth)).await
    }
}

/// No tool supersedes or consolidates a claim that waits for review or was
/// rejected: the answer is a conflict that names it, and nothing is written.
/// Once a colleague commits the waiting one, the same call goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_is_not_committed_is_not_superseded_or_consolidated(pool: PgPool) {
    let w = world(pool).await;
    for &tool in RETIRING_TOOLS {
        let other = w.claim(&format!("a live text beside {tool}"), false).await;
        let waiting = w.claim(&format!("a waiting text for {tool}"), true).await;
        let rejected = w.claim(&format!("a rejected text for {tool}"), true).await;
        w.decide(false, w.colleague, "reject", &[rejected]).await;
        let before = w.rows().await;
        for (claim, why) in [
            (waiting, "waiting for review"),
            (rejected, "was rejected in review"),
        ] {
            let refused = w.retire(tool, claim, other).await.expect_err(tool);
            let said = &refused.message;
            assert!(said.contains(&claim.to_string()), "{tool}: {said}");
            assert!(said.contains(why), "{tool}: {said}");
            let kind = refused.data.as_ref().map(|d| d["kind"].clone());
            assert_eq!(kind, Some(json!("conflict")), "{tool}: {refused:?}");
        }
        assert_eq!(w.rows().await, before, "{tool}");

        w.decide(false, w.colleague, "commit", &[waiting]).await;
        w.retire(tool, waiting, other)
            .await
            .unwrap_or_else(|e| panic!("{tool}, once committed: {e:?}"));
    }
}
