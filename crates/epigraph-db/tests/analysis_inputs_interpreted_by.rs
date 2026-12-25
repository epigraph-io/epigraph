//! An analysis's inputs are its `evidence --interpreted_by--> analysis` edges
//! and nothing else (backlogs 6e68279f, 93184de6).
//!
//! The edge is the graph's record of what an analysis interpreted: every
//! writer of an analysis writes it (`AnalysisRepository::persist_bundle`, and
//! the experiment loop's `analyze`). So:
//!
//! * a read reports each linked input once, by when it was first linked and
//!   then by id, while a link is in force: not once it has ended, but still
//!   when it ends later;
//! * only `evidence --interpreted_by--> analysis` is an input link: another
//!   relationship, source type or target type is not;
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

async fn link(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    relationship: &str,
    (target, target_type): (Uuid, &str),
) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("{source_type} {relationship} {target_type}: {e}"));
}

/// Every read of `analysis`'s inputs answers `want`, in that order.
async fn assert_inputs(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
    analysis: Uuid,
    want: &[Uuid],
    what: &str,
) {
    assert_eq!(inputs_by_id(pool, analysis).await, want, "get: {what}");
    assert_eq!(
        inputs_for_claim(pool, viewer, claim, analysis).await,
        want,
        "get_for_claim: {what}"
    );
    assert_eq!(
        AnalysisRepository::visible_input_ids(pool, viewer, analysis)
            .await
            .expect("visible_input_ids"),
        want,
        "visible_input_ids: {what}"
    );
}

/// File an analysis and its links in one transaction, as the writers do.
async fn file(pool: &PgPool, analysis: &NewAnalysis, claim: Uuid, inputs: &[Uuid]) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    let id = AnalysisRepository::persist_bundle(&mut tx, None, analysis, &[claim], inputs)
        .await
        .expect("analysis");
    tx.commit().await.expect("commit");
    id
}

/// An agent, a public claim to conclude on, and three evidence rows, the
/// highest id first.
async fn seed(pool: &PgPool) -> (Uuid, Uuid, Vec<Uuid>) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "6e68279f-inputs").await;
    let claim = fixture::seed_public_claim(pool, agent, "6e68279f concluded claim").await;
    let mut ev = Vec::new();
    for (i, t) in ["document", "observation", "testimony"]
        .into_iter()
        .enumerate()
    {
        let on = fixture::seed_public_claim(pool, agent, &format!("6e68279f source {i}")).await;
        ev.push(fixture::seed_evidence(pool, on, t).await);
    }
    ev.sort();
    ev.reverse();
    (agent, claim, ev)
}

/// Each linked input once, from every read, by when it was first linked and
/// then by id; a link counts until it ends. The older column is dropped first,
/// so a statement that names it fails here.
#[sqlx::test(migrations = "../../migrations")]
async fn analysis_inputs_are_the_interpreted_by_edges_alone(pool: PgPool) {
    sqlx::query("ALTER TABLE analyses DROP COLUMN IF EXISTS input_evidence_ids")
        .execute(&pool)
        .await
        .expect("drop the older record");
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let (agent, claim, ev) = seed(&pool).await;

    // One transaction, listed highest id first: the answer is by id. The input
    // linked later comes last, though its id is the lowest.
    let ordered = file(&pool, &record(agent), claim, &[ev[0], ev[1], ev[0]]).await;
    link(
        &pool,
        (ev[2], "evidence"),
        "interpreted_by",
        (ordered, "analysis"),
    )
    .await;
    assert_inputs(
        &pool,
        &bypass,
        claim,
        ordered,
        &[ev[1], ev[0], ev[2]],
        "each input once, by first link, then by id",
    )
    .await;

    let none = file(&pool, &record(agent), claim, &[]).await;
    assert_inputs(&pool, &bypass, claim, none, &[], "nothing linked").await;

    let ending = file(&pool, &record(agent), claim, &[ev[2]]).await;
    for (end, want, what) in [
        (
            "now() + interval '30 days'",
            &ev[2..],
            "a link ending later",
        ),
        ("now()", &[][..], "a link that has ended"),
    ] {
        let ended = sqlx::query(&format!(
            "UPDATE edges SET valid_to = {end} \
              WHERE target_id = $1 AND relationship = 'interpreted_by'"
        ))
        .bind(ending)
        .execute(&pool)
        .await
        .expect("end the link")
        .rows_affected();
        assert_eq!(ended, 1, "CALIBRATION: the analysis has one link");
        assert_inputs(&pool, &bypass, claim, ending, want, what).await;
    }
}

/// Three edges that share all but one term with an input link are not inputs:
/// another relationship, a claim as the source, and a target of another type
/// that carries the analysis's id.
#[sqlx::test(migrations = "../../migrations")]
async fn only_evidence_interpreted_by_the_analysis_is_its_input(pool: PgPool) {
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let (agent, claim, ev) = seed(&pool).await;
    // The analysis takes the id of an existing claim.
    let twin = fixture::seed_public_claim(&pool, agent, "6e68279f same id").await;
    let analysis = NewAnalysis {
        id: twin,
        ..record(agent)
    };
    let analysis = file(&pool, &analysis, claim, &[ev[0]]).await;
    let source = fixture::seed_public_claim(&pool, agent, "6e68279f claim source").await;

    let to = (analysis, "analysis");
    link(&pool, (ev[1], "evidence"), "relates_to", to).await;
    link(&pool, (source, "claim"), "interpreted_by", to).await;
    link(
        &pool,
        (ev[2], "evidence"),
        "interpreted_by",
        (twin, "claim"),
    )
    .await;

    assert_inputs(
        &pool,
        &bypass,
        claim,
        analysis,
        &ev[..1],
        "only the input link",
    )
    .await;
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

    // The evidence row's own tenancy decides too: its claim moves to the
    // group after the link was written, and the link stays public.
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(open_source)
        .bind(group)
        .execute(&pool)
        .await
        .expect("move the source to the group");
    let tenancy: (String, String) = sqlx::query_as(
        "SELECT ev.visibility::text, e.visibility::text FROM evidence ev \
         JOIN edges e ON e.source_id = ev.id AND e.target_id = $2 WHERE ev.id = $1",
    )
    .bind(open)
    .bind(analysis)
    .fetch_one(&pool)
    .await
    .expect("tenancy");
    assert_eq!(
        tenancy,
        ("group".to_string(), "public".to_string()),
        "CALIBRATION"
    );
    let none: Vec<Uuid> = Vec::new();
    assert_eq!(
        inputs_for_claim(&pool, &public, claim, analysis).await,
        none
    );
    let listed = AnalysisRepository::visible_input_ids(&pool, &public, analysis).await;
    assert_eq!(listed.expect("visible_input_ids"), none);
    let read = AnalysisRepository::get_visible(&pool, &public, analysis).await;
    let read = read.expect("get_visible").expect("a public analysis");
    assert_eq!(read.input_evidence_ids, none);
    let read = AnalysisRepository::get_visible(&pool, &bypass, analysis).await;
    let read = read.expect("get_visible").expect("the analysis");
    assert_eq!(read.input_evidence_ids.len(), 2, "both links are in force");
}
