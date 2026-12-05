//! Backlog cfebefb5 (ruling on 44f88de7), through the MCP tools: a `supports`
//! edge into a vacuous claim labelled `workflow_step` is no obstruction and no
//! consistency gap, while the same edge into an UNLABELLED vacuous claim still
//! is one (the control that tells a filter from a dead scan).
//!
//! Numbers (scientific profile, supports 0.8): a supporter at Bel 0.9 floors
//! its target's belief at 0.8 * 0.9 = 0.72, so a vacuous target (Bel 0,
//! Pl 1) falls 0.72 short.

mod common;
#[path = "viewer_fixture.rs"]
mod fixture;

use common::{build_test_server, seed_agent};
use epigraph_mcp::tools::sheaf::{check_sheaf_consistency, sheaf_cohomology};
use epigraph_mcp::types::{CheckSheafConsistencyParams, SheafCohomologyParams};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// A public, current claim with an explicit belief interval, BetP =
/// (bel + pl) / 2, and `labels`.
async fn claim(pool: &PgPool, bel: f64, pl: f64, labels: &[&str]) -> Uuid {
    let agent = seed_agent(pool).await;
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, \
                             belief, plausibility, pignistic_prob, is_current, labels) \
         VALUES ($1, $2, $3, $4, 0.5, $5, $6, $7, true, $8)",
    )
    .bind(id)
    .bind(format!("sheaf workflow-step target probe {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(bel)
    .bind(pl)
    .bind((bel + pl) / 2.0)
    .bind(&labels)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn supports(pool: &PgPool, source: Uuid, target: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, properties) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'supports', '{}'::jsonb)",
    )
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("insert edge");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_supports_edge_into_a_workflow_step_is_no_obstruction(pool: PgPool) {
    // Control: an unlabelled vacuous target.
    let ctl_src = claim(&pool, 0.9, 0.9, &[]).await;
    let ctl_tgt = claim(&pool, 0.0, 1.0, &["claim"]).await;
    supports(&pool, ctl_src, ctl_tgt).await;
    // The reported shape: a vacuous workflow step.
    let src = claim(&pool, 0.9, 0.9, &[]).await;
    let step = claim(&pool, 0.0, 1.0, &["claim", "workflow_step"]).await;
    supports(&pool, src, step).await;

    let server = build_test_server(pool.clone());
    let viewer = fixture::public_viewer(&pool).await;

    let out = sheaf_cohomology(
        &server,
        &viewer,
        SheafCohomologyParams {
            threshold: Some(0.05),
        },
    )
    .await
    .expect("sheaf_cohomology");
    let body = common::first_text(&out);
    let obstructions = body["obstructions"].as_array().expect("obstructions array");
    let on = |s: Uuid, t: Uuid| -> Option<&Value> {
        obstructions
            .iter()
            .find(|o| o["source_id"] == s.to_string() && o["target_id"] == t.to_string())
    };
    let control = on(ctl_src, ctl_tgt).expect(
        "control: a supports edge into an unlabelled vacuous claim must be an obstruction, \
         otherwise this test cannot tell the filter from a dead scan",
    );
    assert!(
        (control["edge_inconsistency"]
            .as_f64()
            .expect("edge_inconsistency")
            - 0.72)
            .abs()
            < 1e-9,
        "control: floor 0.8*0.9 - 0 = 0.72, got {control}"
    );
    assert!(
        on(src, step).is_none(),
        "a supports edge into a workflow step must not be an obstruction; got {obstructions:?}"
    );

    let out = check_sheaf_consistency(
        &server,
        &viewer,
        CheckSheafConsistencyParams {
            min_radius: Some(0.0),
            limit: Some(200),
            profile: None,
        },
    )
    .await
    .expect("check_sheaf_consistency");
    let body = common::first_text(&out);
    let sections = body["sections"].as_array().expect("sections array");
    let section = |id: Uuid| sections.iter().find(|s| s["node_id"] == id.to_string());
    let ctl = section(ctl_tgt).expect("control: the unlabelled target gets a section");
    assert!(
        (ctl["consistency_radius"].as_f64().expect("radius") - 0.72).abs() < 1e-9,
        "control: the unlabelled target falls 0.72 short of its floor; got {ctl}"
    );
    if let Some(s) = section(step) {
        assert!(
            s["consistency_radius"].as_f64().expect("radius") < 1e-9 && s["neighbor_count"] == 0,
            "a workflow step reads no positive in-edge, so it has no gap; got {s}"
        );
    }
}

async fn corroborates(pool: &PgPool, source: Uuid, target: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, properties) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'corroborates', '{}'::jsonb)",
    )
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("insert corroborates edge");
}

/// `corroborates` is symmetric: the consistency scan floors BOTH ends of one,
/// so a vacuous step that corroborates a believed claim is floored by that
/// claim, the same gap-only obstruction as a positive edge into a step. The
/// control is the same edge from an UNLABELLED vacuous claim, which keeps its
/// gap.
#[sqlx::test(migrations = "../../migrations")]
async fn a_corroborates_edge_from_a_workflow_step_is_no_gap(pool: PgPool) {
    let ctl_src = claim(&pool, 0.0, 1.0, &["claim"]).await;
    let ctl_tgt = claim(&pool, 0.9, 0.9, &[]).await;
    corroborates(&pool, ctl_src, ctl_tgt).await;
    let step = claim(&pool, 0.0, 1.0, &["claim", "workflow_step"]).await;
    let tgt = claim(&pool, 0.9, 0.9, &[]).await;
    corroborates(&pool, step, tgt).await;

    let server = build_test_server(pool.clone());
    let viewer = fixture::public_viewer(&pool).await;
    let out = check_sheaf_consistency(
        &server,
        &viewer,
        CheckSheafConsistencyParams {
            min_radius: Some(0.0),
            limit: Some(200),
            profile: None,
        },
    )
    .await
    .expect("check_sheaf_consistency");
    let body = common::first_text(&out);
    let sections = body["sections"].as_array().expect("sections array");
    let section = |id: Uuid| sections.iter().find(|s| s["node_id"] == id.to_string());
    let ctl = section(ctl_src).expect("control: the unlabelled source gets a section");
    assert!(
        ctl["consistency_radius"].as_f64().expect("radius") > 1e-6,
        "control: a vacuous claim that corroborates a believed one is floored by it \
         (otherwise this test cannot tell the filter from a dead scan); got {ctl}"
    );
    if let Some(s) = section(step) {
        assert!(
            s["consistency_radius"].as_f64().expect("radius") < 1e-9 && s["neighbor_count"] == 0,
            "a workflow step reads no corroborates edge, so it has no gap; got {s}"
        );
    }
}
