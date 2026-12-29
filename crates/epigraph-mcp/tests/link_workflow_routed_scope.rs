//! `link_hierarchical`, `link_alternative` and a closing `patch_edge` over HTTP:
//! an edge with a workflow at either end asks for `claims:write` beside
//! `edges:write`, the scope of `add_step` and `evolve_step` (backlog c2dbcf27).
//! Between two claims `edges:write` is enough, and so is it for a `patch_edge`
//! of properties alone. Stdio carries no token and has no scope
//! gate; `link_hierarchical_workflow_refs.rs` drives these edges there.

use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/routed_listener.rs"]
mod routed;

use routed::{call, listener, token};

const EDGES_ONLY: &[&str] = &["claims:read", "edges:write"];
const BOTH: &[&str] = &["claims:read", "claims:write", "edges:write"];

async fn public_claim(pool: &PgPool, owner: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("routed edge endpoint {id}"))
    .bind(&hash)
    .bind(owner)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

/// A public one-step workflow of `owner`'s, and its step claim.
async fn workflow(pool: &PgPool, url: &str, owner: Uuid, group: Uuid) -> (Uuid, Uuid) {
    let stored = call(
        url,
        &token(owner, BOTH),
        "store_workflow",
        serde_json::json!({
            "goal": format!("routed workflow end {}", Uuid::new_v4()),
            "steps": [format!("the only step {}", Uuid::new_v4())],
            "tenancy": {"visibility": "public", "owner_group_id": group}
        }),
    )
    .await;
    let text = stored["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("store_workflow is served: {stored}"));
    let body: serde_json::Value = serde_json::from_str(text).expect("the JSON reply");
    let id: Uuid = body["workflow_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("a workflow id: {body}"));
    let step = sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'executes'",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the workflow's step");
    (id, step)
}

async fn in_force(pool: &PgPool, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE relationship = $1 AND valid_to IS NULL")
        .bind(relationship)
        .fetch_one(pool)
        .await
        .expect("count edges")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_end_asks_for_claims_write_as_well(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-workflow-owner").await;
    let url = listener(&pool).await;
    let (a, step) = workflow(&pool, &url, owner, group).await;
    let (b, _) = workflow(&pool, &url, owner, group).await;
    // The plan has lost its step: `executes` is a repair.
    sqlx::query("UPDATE edges SET valid_to = now() WHERE source_id = $1 AND target_id = $2")
        .bind(a)
        .bind(step)
        .execute(&pool)
        .await
        .expect("drop the executes edge");
    let hierarchical = |source: Uuid, from: &str, target: Uuid, to: &str, relationship: &str| {
        serde_json::json!({
            "source_claim_id": source, "source_type": from,
            "target_claim_id": target, "target_type": to, "relationship": relationship
        })
    };
    for (tool, relationship, args) in [
        (
            "link_hierarchical",
            "executes",
            hierarchical(a, "workflow", step, "claim", "executes"),
        ),
        // A step source: only the target is a workflow.
        (
            "link_hierarchical",
            "invokes",
            hierarchical(step, "claim", b, "workflow", "invokes"),
        ),
        (
            "link_hierarchical",
            "depends_on",
            hierarchical(a, "workflow", b, "workflow", "depends_on"),
        ),
        (
            "link_hierarchical",
            "related_to",
            hierarchical(a, "workflow", b, "workflow", "related_to"),
        ),
        (
            "link_alternative",
            "alternative_of",
            serde_json::json!({
                "claim_a": a, "source_type": "workflow", "claim_b": b, "target_type": "workflow"
            }),
        ),
    ] {
        let before = in_force(&pool, relationship).await;
        // The scope is asked before the rest of the request is looked at, the
        // write identity included: a self-loop gets the scope answer too.
        let mut looped = args.clone();
        if tool == "link_alternative" {
            looped["claim_b"] = looped["claim_a"].clone();
        } else {
            looped["target_claim_id"] = looped["source_claim_id"].clone();
        }
        for arguments in [&args, &looped] {
            let refused = call(&url, &token(owner, EDGES_ONLY), tool, arguments.clone()).await;
            let message = refused["error"]["message"].as_str().unwrap_or_default();
            assert!(
                message.contains(&format!("tool '{tool}' requires scope 'claims:write'")),
                "{relationship}: {refused}"
            );
        }
        let refused = call(&url, &token(owner, BOTH), tool, looped).await;
        let message = refused["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("self-loops"), "CALIBRATION: {refused}");
        assert_eq!(
            in_force(&pool, relationship).await,
            before,
            "{relationship}"
        );
        let served = call(&url, &token(owner, BOTH), tool, args).await;
        assert_eq!(
            in_force(&pool, relationship).await,
            before + 1,
            "CALIBRATION: {relationship} with both scopes: {served}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_claims_are_linked_with_edges_write_alone(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-claim-owner").await;
    let a = public_claim(&pool, owner, group).await;
    let b = public_claim(&pool, owner, group).await;
    let url = listener(&pool).await;
    for (tool, relationship, args) in [
        (
            "link_hierarchical",
            "decomposes_to",
            serde_json::json!({
                "source_claim_id": a, "target_claim_id": b, "relationship": "decomposes_to"
            }),
        ),
        (
            "link_alternative",
            "alternative_of",
            serde_json::json!({ "claim_a": a, "claim_b": b }),
        ),
    ] {
        let served = call(&url, &token(owner, EDGES_ONLY), tool, args).await;
        assert_eq!(in_force(&pool, relationship).await, 1, "{tool}: {served}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn closing_a_workflow_reference_asks_for_claims_write_as_well(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-close-owner").await;
    let url = listener(&pool).await;
    let (a, _) = workflow(&pool, &url, owner, group).await;
    let (b, _) = workflow(&pool, &url, owner, group).await;
    let linked = call(
        &url,
        &token(owner, BOTH),
        "link_hierarchical",
        serde_json::json!({
            "source_claim_id": a, "source_type": "workflow",
            "target_claim_id": b, "target_type": "workflow", "relationship": "depends_on"
        }),
    )
    .await;
    let edge: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE relationship = 'depends_on' AND valid_to IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or_else(|e| panic!("the reference is linked: {e}: {linked}"));

    let close = serde_json::json!({ "edge_id": edge, "valid_to": "now" });
    let refused = call(&url, &token(owner, EDGES_ONLY), "patch_edge", close.clone()).await;
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("tool 'patch_edge' requires scope 'claims:write'"),
        "{refused}"
    );
    assert_eq!(in_force(&pool, "depends_on").await, 1, "nothing was closed");

    let noted = call(
        &url,
        &token(owner, EDGES_ONLY),
        "patch_edge",
        serde_json::json!({ "edge_id": edge, "properties": { "note": "still needed" } }),
    )
    .await;
    assert!(noted["error"].is_null(), "properties alone: {noted}");
    let note: Option<String> =
        sqlx::query_scalar("SELECT properties->>'note' FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("the note");
    assert_eq!(note.as_deref(), Some("still needed"), "{noted}");

    let served = call(&url, &token(owner, BOTH), "patch_edge", close).await;
    assert_eq!(in_force(&pool, "depends_on").await, 0, "both: {served}");
}
