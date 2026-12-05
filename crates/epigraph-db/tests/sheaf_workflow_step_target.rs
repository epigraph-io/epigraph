//! The sheaf edge readers leave out a POSITIVE edge into a claim labelled
//! `workflow_step` (backlog cfebefb5, ruling on 44f88de7).
//!
//! A workflow step is vacuous (belief 0, plausibility 1) unless evidenced, so a
//! `supports` edge into one reported a BeliefConflict obstruction made of the
//! gap alone. Both readers are pinned: `get_epistemic_edge_pairs` backs MCP
//! `sheaf_cohomology` / `reconcile_sheaf`; `get_claim_neighbor_betp_pairs`
//! backs `check_sheaf_consistency`.
//!
//! `corroborates` is symmetric (the engine floors BOTH ends of one), so a
//! `corroborates` edge FROM a step into a believed claim is the same vacuous
//! gap and is dropped too.
//!
//! What must still be read, each its own control so a dead query cannot pass
//! for a filtered one: a `supports` edge into an unlabelled claim, a negative
//! (`contradicts`) edge into a step, and a `supports` edge FROM a step (a
//! directional kind does not constrain its source).

use epigraph_db::repos::sheaf::SheafRepository;
use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

async fn insert_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, created_at, updated_at)
         VALUES ($1, sha256($1::text::bytea), NOW(), NOW())",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("agent");
    id
}

/// A current claim with a concrete belief interval (both readers require
/// `pignistic_prob IS NOT NULL`) and the given labels.
async fn insert_claim(pool: &PgPool, agent: Uuid, bel: f64, pl: f64, labels: &[&str]) -> Uuid {
    let id = Uuid::new_v4();
    let content = format!("sheaf workflow-step probe {id}");
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id,
                             belief, plausibility, pignistic_prob, labels)
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(&content)
    .bind(agent)
    .bind(bel)
    .bind(pl)
    .bind((bel + pl) / 2.0)
    .bind(&labels)
    .execute(pool)
    .await
    .expect("claim");
    id
}

async fn insert_edge(pool: &PgPool, src: Uuid, tgt: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship)
         VALUES ($1, $2, 'claim', $3, 'claim', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(src)
    .bind(tgt)
    .bind(relationship)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"));
}

async fn pairs(pool: &PgPool) -> Vec<(Uuid, Uuid)> {
    SheafRepository::get_epistemic_edge_pairs(pool, &fixture::public_viewer(pool).await, None)
        .await
        .expect("get_epistemic_edge_pairs")
        .into_iter()
        .map(|r| (r.source_id, r.target_id))
        .collect()
}

/// `(claim_id, neighbor_id)` for every neighbourhood row.
async fn neighbour_rows(pool: &PgPool) -> Vec<(Uuid, Uuid)> {
    SheafRepository::get_claim_neighbor_betp_pairs(pool, &fixture::public_viewer(pool).await, None)
        .await
        .expect("get_claim_neighbor_betp_pairs")
        .into_iter()
        .map(|r| (r.claim_id, r.neighbor_id))
        .collect()
}

/// Every positive relationship of the scan, in both spellings a writer
/// stores, is dropped into a step, and `corroborates` from one; the three
/// controls are read by both readers, from both ends in the neighbourhood
/// reader.
#[sqlx::test(migrations = "../../migrations")]
async fn positive_edges_into_a_workflow_step_are_not_read(pool: PgPool) {
    let agent = insert_agent(&pool).await;
    let step_labels = ["claim", "workflow_step"];

    // The reported shape, once per positive relationship (and the upper-case
    // spelling most stored `supports` edges carry).
    let mut dropped = Vec::new();
    for rel in [
        "supports",
        "SUPPORTS",
        "corroborates",
        "elaborates",
        "specializes",
        "generalizes",
    ] {
        let src = insert_claim(&pool, agent, 0.9, 0.9, &[]).await;
        let step = insert_claim(&pool, agent, 0.0, 1.0, &step_labels).await;
        insert_edge(&pool, src, step, rel).await;
        dropped.push((rel, src, step));
    }

    // The symmetric kind the other way round: a step `corroborates` a
    // believed claim, so the engine floors the step from it.
    let corr_step = insert_claim(&pool, agent, 0.0, 1.0, &step_labels).await;
    let corr_tgt = insert_claim(&pool, agent, 0.9, 0.9, &[]).await;
    insert_edge(&pool, corr_step, corr_tgt, "corroborates").await;
    dropped.push(("corroborates (from the step)", corr_step, corr_tgt));

    // Control 1: the same `supports` edge into an UNLABELLED vacuous claim.
    let ctl_src = insert_claim(&pool, agent, 0.9, 0.9, &[]).await;
    let ctl_tgt = insert_claim(&pool, agent, 0.0, 1.0, &["claim"]).await;
    insert_edge(&pool, ctl_src, ctl_tgt, "supports").await;
    // Control 2: a NEGATIVE edge into a step.
    let neg_src = insert_claim(&pool, agent, 0.9, 0.9, &[]).await;
    let neg_step = insert_claim(&pool, agent, 0.0, 1.0, &step_labels).await;
    insert_edge(&pool, neg_src, neg_step, "contradicts").await;
    // Control 3: a `supports` edge FROM a step into an unlabelled claim.
    let from_step = insert_claim(&pool, agent, 0.0, 1.0, &step_labels).await;
    let from_tgt = insert_claim(&pool, agent, 0.1, 0.2, &[]).await;
    insert_edge(&pool, from_step, from_tgt, "supports").await;

    let p = pairs(&pool).await;
    for (what, src, tgt) in [
        ("supports into an unlabelled claim", ctl_src, ctl_tgt),
        ("contradicts into a step", neg_src, neg_step),
        ("supports from a step", from_step, from_tgt),
    ] {
        assert!(
            p.contains(&(src, tgt)),
            "control: {what} must still reach the cohomology scan; got {p:?}"
        );
    }
    for (rel, src, step) in &dropped {
        assert!(
            !p.contains(&(*src, *step)),
            "a {rel} edge with a workflow step on it must not reach the cohomology scan"
        );
    }

    let n = neighbour_rows(&pool).await;
    for (what, src, tgt) in [
        ("supports into an unlabelled claim", ctl_src, ctl_tgt),
        ("contradicts into a step", neg_src, neg_step),
        ("supports from a step", from_step, from_tgt),
    ] {
        assert!(
            n.contains(&(src, tgt)) && n.contains(&(tgt, src)),
            "control: {what} must still be read from both ends; got {n:?}"
        );
    }
    for (rel, src, step) in &dropped {
        assert!(
            !n.iter().any(|r| *r == (*src, *step) || *r == (*step, *src)),
            "a {rel} edge with a workflow step on it must not be read from either end; got {n:?}"
        );
    }
}
