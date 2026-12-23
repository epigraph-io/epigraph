//! An analysis's inputs are read from its `evidence --interpreted_by-->
//! analysis` edges, with `analyses.input_evidence_ids` still read beside them
//! (backlog 6e68279f).
//!
//! The edge is the graph's record of what an analysis interpreted: every
//! writer of an analysis writes it (`AnalysisRepository::persist_bundle`, and
//! the experiment loop's `analyze`). The array column is the older record and
//! is due to be dropped, so until then a read takes BOTH:
//!
//! * an analysis whose inputs are edges only (the array empty) reports them
//!   (before this the read returned the array alone, so it reported none);
//! * a legacy analysis whose inputs are in the array only still reports them;
//! * an input named both ways is reported once, the array's order first and
//!   then each edge-only input;
//! * the edge read takes the caller's viewer: an `interpreted_by` edge the
//!   viewer cannot see is not reported to it, while the bypass viewer sees it.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{AnalysisRecord, AnalysisRepository};
use sqlx::PgPool;
use uuid::Uuid;

fn record(agent: Uuid, input_evidence_ids: Vec<Uuid>) -> AnalysisRecord {
    AnalysisRecord {
        id: Uuid::new_v4(),
        analysis_type: "6e68279f inputs".to_string(),
        method_description: "fixture".to_string(),
        inference_path: "novel".to_string(),
        constraints: None,
        coverage_context: serde_json::json!({}),
        input_evidence_ids,
        agent_id: agent,
        properties: serde_json::json!({}),
        created_at: chrono::Utc::now(),
    }
}

async fn inputs_by_id(pool: &PgPool, analysis: Uuid) -> Vec<Uuid> {
    AnalysisRepository::get(pool, analysis)
        .await
        .expect("get")
        .expect("the analysis exists")
        .input_evidence_ids
}

async fn inputs_for_claim(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
    analysis: Uuid,
) -> Vec<Uuid> {
    let rows = AnalysisRepository::get_for_claim(pool, viewer, claim)
        .await
        .expect("get_for_claim");
    rows.into_iter()
        .find(|r| r.id == analysis)
        .unwrap_or_else(|| panic!("analysis {analysis} concludes {claim}"))
        .input_evidence_ids
}

/// Edge-only, array-only and both: each read reports the union, once each,
/// the array's order first.
#[sqlx::test(migrations = "../../migrations")]
async fn analysis_inputs_are_the_interpreted_by_edges_and_the_legacy_array(pool: PgPool) {
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(agent.as_bytes().repeat(2))
        .execute(&pool)
        .await
        .expect("seed agent");
    let claim = fixture::seed_public_claim(&pool, agent, "6e68279f concluded claim").await;
    let mut ev = Vec::new();
    for (i, t) in [
        "document",
        "observation",
        "testimony",
        "computation",
        "figure",
    ]
    .into_iter()
    .enumerate()
    {
        let on = fixture::seed_public_claim(&pool, agent, &format!("6e68279f source {i}")).await;
        ev.push(fixture::seed_evidence(&pool, on, t).await);
    }

    // Written today: the edge, and an empty array.
    let edge_only = AnalysisRepository::persist_bundle(
        &mut pool.acquire().await.expect("connection"),
        None,
        &record(agent, Vec::new()),
        &[claim],
        &[ev[0]],
    )
    .await
    .expect("edge-only analysis");
    // Legacy: the array, and no edge.
    let array_only = AnalysisRepository::persist_bundle(
        &mut pool.acquire().await.expect("connection"),
        None,
        &record(agent, vec![ev[1]]),
        &[claim],
        &[],
    )
    .await
    .expect("array-only analysis");
    // Both, overlapping on ev[3].
    let both = AnalysisRepository::persist_bundle(
        &mut pool.acquire().await.expect("connection"),
        None,
        &record(agent, vec![ev[2], ev[3]]),
        &[claim],
        &[ev[3], ev[4]],
    )
    .await
    .expect("analysis named both ways");

    for (analysis, want, what) in [
        (edge_only, vec![ev[0]], "an edge-only input is reported"),
        (
            array_only,
            vec![ev[1]],
            "a legacy array input is still reported",
        ),
        (
            both,
            vec![ev[2], ev[3], ev[4]],
            "the union, the array first, an input named both ways once",
        ),
    ] {
        assert_eq!(inputs_by_id(&pool, analysis).await, want, "get: {what}");
        assert_eq!(
            inputs_for_claim(&pool, &bypass, claim, analysis).await,
            want,
            "get_for_claim: {what}"
        );
    }
}

/// The edge half of the read is filtered by the viewer: a group-private
/// input's edge is not reported to the public viewer, while the bypass viewer
/// sees it (calibration: the edge exists and the analysis is visible to both).
#[sqlx::test(migrations = "../../migrations")]
async fn an_interpreted_by_edge_the_viewer_cannot_see_is_not_reported(pool: PgPool) {
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "6e68279f-private-input").await;
    let claim = fixture::seed_public_claim(&pool, agent, "6e68279f public conclusion").await;
    let open_source = fixture::seed_public_claim(&pool, agent, "6e68279f open source").await;
    let open = fixture::seed_evidence(&pool, open_source, "document").await;
    let hidden_source =
        fixture::seed_group_claim(&pool, agent, group, "6e68279f private source").await;
    let hidden = fixture::seed_evidence(&pool, hidden_source, "document").await;

    let analysis = AnalysisRepository::persist_bundle(
        &mut pool.acquire().await.expect("connection"),
        None,
        &record(agent, Vec::new()),
        &[claim],
        &[open, hidden],
    )
    .await
    .expect("analysis");

    let mut seen_by_bypass = inputs_for_claim(&pool, &bypass, claim, analysis).await;
    seen_by_bypass.sort();
    let mut both = vec![open, hidden];
    both.sort();
    assert_eq!(
        seen_by_bypass, both,
        "CALIBRATION: both interpreted_by edges exist"
    );
    assert_eq!(
        inputs_for_claim(&pool, &public, claim, analysis).await,
        vec![open],
        "the public viewer is told of the public input only"
    );
}
