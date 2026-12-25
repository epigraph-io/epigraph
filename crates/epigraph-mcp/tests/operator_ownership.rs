//! Operator links (migration 107) and claims: what a link still decides
//! after ownership P1 (backlog 2e2c3ec3, "teams own, writers get credit").
//!
//! Before P1 `require_owner_or_admin` carried OPERATOR arms keyed on the
//! claim's AUTHOR: an agent could retire its operator's and its sibling
//! agents' claims, and the operator its agents' claims, whatever group owned
//! them. P1 deleted those arms (control is the claim's OWNER GROUP, never the
//! author or a link to it), and with them this file's tests of them. What they
//! pinned is now pinned on the application role by `owner_group_control_gates.rs`:
//! an operator or delegate with no membership of the owning group is refused,
//! world-owned claims are no one's to control, and a linked agent writes what
//! its operator's group owns because the link's membership row makes it a
//! writer there.
//!
//! What stays here is what the link still decides:
//!
//! * the AUTHORING half: an operated agent's new claim is owned by its
//!   operator's personal group, which the operator then controls;
//! * operated agents are stdio-only: `request_viewer` gives an operated (or a
//!   retired) agent's HTTP principal no viewer at all.
//!
//! The operator's HTTP principal is a stand-in agent, not the production
//! operator's id: this repository is public.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_crypto::AgentSigner;
use epigraph_db::AgentRepository;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools::claims::submit_claim;
use epigraph_mcp::tools::supersede::supersede_claim;
use epigraph_mcp::types::{SubmitClaimParams, SupersedeClaimParams};
use epigraph_mcp::EpiGraphMcpFull;
use sqlx::PgPool;
use uuid::Uuid;

/// A declared-signer server (`--agent-key` / `--agent-model`, rungs 1-3) with a
/// stamped pool, and the agent id it signs as.
async fn server_with_seed(pool: &PgPool, seed: u8) -> (EpiGraphMcpFull, Uuid) {
    let scoped = fixture::scoped_pool(pool).await;
    let signer = AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    let server =
        EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped);
    let id = server.server_agent_id().await.expect("server agent id");
    (server, id)
}

async fn agent(pool: &PgPool, label: &str) -> Uuid {
    fixture::seed_agent_with_group(pool, label).await.0
}

/// A registered human operator (migration 122: a link can be recorded only to
/// one).
async fn operator_agent(pool: &PgPool, label: &str) -> Uuid {
    fixture::seed_human_operator(pool, label).await.0
}

async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("link on the privileged harness connection");
    assert!(out.membership_live && out.link_live);
}

async fn link_retired(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = AgentRepository::link_retired_agent(&mut conn, agent, operator)
        .await
        .expect("retired link on the privileged harness connection");
    assert!(out.link_retired && !out.membership_live, "{out:?}");
}

async fn personal_group(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("personal group")
}

fn http_auth(agent_id: Option<Uuid>) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id,
        // The login principal (owner_id) is NOT the graph agent; the existing
        // `principal == target` arm compares this, and must not be what admits.
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("is_current")
}

/// The authoring half, end to end through `submit_claim`: an operated agent's
/// new claim is owned by the operator's personal group, and the operator's
/// HTTP principal may then retire it.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_claim_from_an_operated_agent_is_owned_by_the_operator(pool: PgPool) {
    let operator = operator_agent(&pool, "operator").await;
    let (server, me) = server_with_seed(&pool, 0x55).await;
    link(&pool, me, operator).await;

    let out = submit_claim(
        &server,
        &fixture::public_viewer(&pool).await,
        SubmitClaimParams {
            content: format!("operated agent claim {}", Uuid::new_v4()),
            methodology: "direct_observation".to_string(),
            evidence_data: "operator ownership e2e".to_string(),
            evidence_type: "empirical".to_string(),
            confidence: 0.8,
            source_url: None,
            reasoning: Some("operator ownership".to_string()),
            labels: Vec::new(),
            novelty_threshold: Some(0.0),
            visibility: Some("public".to_string()),
            group_id: None,
            dataset: None,
        },
        None,
    )
    .await
    .expect("submit_claim");
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    let body: serde_json::Value = serde_json::from_str(&text).expect("json");
    let claim_id: Uuid = body["claim_id"]
        .as_str()
        .expect("claim_id")
        .parse()
        .expect("uuid");

    let (author, owner): (Uuid, Uuid) =
        sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!(author, me, "authorship stays with the agent");
    assert_eq!(
        owner,
        personal_group(&pool, operator).await,
        "an operated agent's claim must be OWNED by the operator's personal group"
    );

    // Over HTTP the operator's request carries ITS OWN viewer (as
    // `request_viewer` resolves it), which writes the operator's personal
    // group: that write authority is what admits the supersede (batch OA1's
    // claim-act rule), and the act runs on the operator's own stamp.
    let (other_server, _) = server_with_seed(&pool, 0x56).await;
    let operator_viewer = epigraph_db::visibility::Viewer::resolve(&pool, operator)
        .await
        .expect("the operator's viewer");
    assert!(operator_viewer.writable_groups().contains(&owner));
    supersede_claim(
        &other_server,
        &operator_viewer,
        SupersedeClaimParams {
            claim_id: claim_id.to_string(),
            content: format!("replacement for {claim_id}"),
            truth_value: 0.7,
            reason: "operator-ownership test".to_string(),
            cause: None,
        },
        Some(&http_auth(Some(operator))),
    )
    .await
    .expect("the operator may retire what its agent wrote into the operator's group");
    assert!(!is_current(&pool, claim_id).await);
}

/// Operated agents are stdio-only over HTTP, even for a token minted BEFORE
/// the link (stage-2 review: A3 is enforced at mint): `request_viewer` gives
/// an operated HTTP principal no viewer at all, and neither does a RETIRED
/// one (the refusal keys on the link record). CALIBRATION: the operator's own
/// HTTP principal gets a viewer. Before P1 this test also pinned the deleted
/// actor arm's refusal over HTTP; the viewer half is what remains.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_has_no_operator_authority_over_http(pool: PgPool) {
    let operator = operator_agent(&pool, "operator").await;
    let (_actor_server, actor) = server_with_seed(&pool, 0x5E).await;
    link(&pool, actor, operator).await;
    let (http_server, _) = server_with_seed(&pool, 0x5F).await;

    let refused =
        epigraph_mcp::tools::viewer::request_viewer(&http_server, Some(&http_auth(Some(actor))))
            .await;
    let err = refused.expect_err("an operated HTTP principal was given a viewer");
    assert!(err.message.contains("stdio-only"), "{}", err.message);

    // A RETIRED link is refused too. The acting read says "not acting" for it
    // (the PREMISE), so a refusal keyed on that read gave the retired agent a
    // viewer, and with it any writer row it held in the operator's group.
    let retired = agent(&pool, "retired").await;
    link_retired(&pool, retired, operator).await;
    assert!(
        AgentRepository::operator_actor_pool(&pool, retired)
            .await
            .expect("actor read")
            .is_none(),
        "PREMISE: a retired link is never an acting one"
    );
    let refused =
        epigraph_mcp::tools::viewer::request_viewer(&http_server, Some(&http_auth(Some(retired))))
            .await;
    let err = refused.expect_err("a retired agent's HTTP principal was given a viewer");
    assert!(err.message.contains("stdio-only"), "{}", err.message);

    epigraph_mcp::tools::viewer::request_viewer(&http_server, Some(&http_auth(Some(operator))))
        .await
        .expect("CALIBRATION: the operator's HTTP principal gets a viewer");
}
