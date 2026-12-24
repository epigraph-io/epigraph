//! An analysis's inputs are its `evidence --interpreted_by--> analysis` edges
//! and nothing else (backlogs 6e68279f, 93184de6).
//!
//! The edge is the graph's record of what an analysis interpreted: every
//! writer of an analysis writes it (`AnalysisRepository::persist_bundle`, and
//! the experiment loop's `analyze`). So:
//!
//! * a read reports each linked input once, by the first link's creation, and
//!   not one whose only link has been retired;
//! * writing and reading an analysis name no other record: both work on a
//!   database without the older `analyses.input_evidence_ids` column;
//! * the edge read takes the caller's viewer: an `interpreted_by` edge the
//!   viewer cannot see is not reported to it, while the bypass viewer sees it.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{AnalysisRepository, NewAnalysis};
use sqlx::PgPool;
use uuid::Uuid;

fn record(agent: Uuid) -> NewAnalysis {
    NewAnalysis {
        id: Uuid::new_v4(),
        analysis_type: "6e68279f inputs".to_string(),
        method_description: "fixture".to_string(),
        inference_path: "novel".to_string(),
        constraints: None,
        coverage_context: serde_json::json!({}),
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

/// Each linked input once, in link order, from every read; none when nothing
/// is linked or the link is retired. The older column is dropped first, so a
/// statement that names it fails here.
#[sqlx::test(migrations = "../../migrations")]
async fn analysis_inputs_are_the_interpreted_by_edges_alone(pool: PgPool) {
    sqlx::query("ALTER TABLE analyses DROP COLUMN IF EXISTS input_evidence_ids")
        .execute(&pool)
        .await
        .expect("drop the older record");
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
    for (i, t) in ["document", "observation", "testimony"]
        .into_iter()
        .enumerate()
    {
        let on = fixture::seed_public_claim(&pool, agent, &format!("6e68279f source {i}")).await;
        ev.push(fixture::seed_evidence(&pool, on, t).await);
    }
    // Link order is not id order, so the assertion below can tell them apart.
    ev.sort();
    ev.reverse();

    let mut filed = Vec::new();
    for inputs in [vec![ev[0], ev[1], ev[0]], vec![], vec![ev[2]]] {
        filed.push(
            AnalysisRepository::persist_bundle(
                &mut pool.acquire().await.expect("connection"),
                None,
                &record(agent),
                &[claim],
                &inputs,
            )
            .await
            .expect("analysis"),
        );
    }
    let retired = sqlx::query(
        "UPDATE edges SET valid_to = now() \
          WHERE target_id = $1 AND relationship = 'interpreted_by'",
    )
    .bind(filed[2])
    .execute(&pool)
    .await
    .expect("retire a link")
    .rows_affected();
    assert_eq!(retired, 1, "CALIBRATION: the third analysis had one link");

    for (analysis, want, what) in [
        (
            filed[0],
            vec![ev[0], ev[1]],
            "each input once, in link order",
        ),
        (filed[1], vec![], "nothing linked"),
        (filed[2], vec![], "a retired link"),
    ] {
        assert_eq!(inputs_by_id(&pool, analysis).await, want, "get: {what}");
        assert_eq!(
            inputs_for_claim(&pool, &bypass, claim, analysis).await,
            want,
            "get_for_claim: {what}"
        );
        assert_eq!(
            AnalysisRepository::visible_input_ids(&pool, &bypass, analysis)
                .await
                .expect("visible_input_ids"),
            want,
            "visible_input_ids: {what}"
        );
    }
}

/// The read is filtered by the viewer: a group-private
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
        &record(agent),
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
    assert_eq!(
        AnalysisRepository::visible_input_ids(&pool, &public, analysis)
            .await
            .expect("visible_input_ids"),
        vec![open],
        "visible_input_ids: the public input only"
    );
}
