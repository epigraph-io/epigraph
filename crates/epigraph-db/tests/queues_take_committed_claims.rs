//! The reads that DECIDE something from claims take committed ones only: a
//! claim that waits for review, or was rejected (migration 417), is not split
//! into atoms, is not a conflict's atom, and counts for no score.
//!
//! Each read is driven with three claims that differ in their review state
//! alone, so the committed one is the control.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::decomposition_priority::{
    DecompositionPriorityRepository as Queue, UndecomposedOrder,
};
use epigraph_db::{ClaimRepository, MethodRepository};
use sqlx::PgPool;
use uuid::Uuid;

/// Put `claim` in the review state `state` (migration 417), as a stage or a
/// decision leaves it.
async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = '{state}', \
                candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
          WHERE id = '{claim}'; \
         RESET session_replication_role;"
    ))
    .execute(pool)
    .await
    .expect("set the review state");
}

/// `[committed, waiting, rejected]`, public and with one embedding.
async fn three(pool: &PgPool, agent: Uuid, text: &str) -> [Uuid; 3] {
    let vector = format!("[{}]", vec!["0.5"; 1536].join(","));
    let mut out = [Uuid::nil(); 3];
    for (slot, state) in out.iter_mut().zip(["committed", "candidate", "rejected"]) {
        *slot = fixture::seed_public_claim(pool, agent, &format!("{text}, {state}")).await;
        fixture::set_claim_embedding(pool, *slot, &vector).await;
        set_review_state(pool, *slot, state).await;
    }
    out
}

async fn edge(pool: &PgPool, source: (Uuid, &str), target: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, 'claim', $4)",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("seed edge");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_decomposition_queues_take_committed_claims_only(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "queues").await;
    let viewer = fixture::public_viewer(&pool).await;
    let claims = three(&pool, agent, "a compound claim nobody has split").await;
    let want = vec![claims[0]];

    let undecomposed: Vec<Uuid> = ClaimRepository::list_undecomposed(&pool, &viewer, 100, 0)
        .await
        .expect("list_undecomposed")
        .into_iter()
        .map(|c| c.id.as_uuid())
        .collect();
    assert_eq!(undecomposed, want, "list_undecomposed");
    for order in [UndecomposedOrder::Oldest, UndecomposedOrder::Recent] {
        let got = Queue::list_undecomposed_ordered(&pool, &viewer, order, 100, 0)
            .await
            .expect("list_undecomposed_ordered");
        assert_eq!(
            got.iter().map(|c| c.id).collect::<Vec<_>>(),
            want,
            "ordered"
        );
    }
    let got = Queue::list_undecomposed_by_ids(&pool, &viewer, &claims)
        .await
        .expect("list_undecomposed_by_ids");
    assert_eq!(got.iter().map(|c| c.id).collect::<Vec<_>>(), want, "by ids");
    let got = Queue::list_redecompose_by_ids(&pool, &viewer, &claims)
        .await
        .expect("list_redecompose_by_ids");
    assert_eq!(got.iter().map(|c| c.id).collect::<Vec<_>>(), want, "again");

    let critic = fixture::seed_public_claim(&pool, agent, "a committed critic").await;
    for claim in claims {
        edge(&pool, (critic, "claim"), claim, "contradicts").await;
    }
    let got = Queue::list_undecomposed_conflict_targets(&pool, &viewer, 100, 0)
        .await
        .expect("list_undecomposed_conflict_targets");
    assert_eq!(
        got.iter().map(|c| c.id).collect::<Vec<_>>(),
        want,
        "targets"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_conflict_is_retargeted_to_committed_atoms_only(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "queues").await;
    let viewer = fixture::public_viewer(&pool).await;
    let parent = fixture::seed_public_claim(&pool, agent, "a split parent").await;
    let atoms = three(&pool, agent, "an atom").await;
    for atom in atoms {
        edge(&pool, (parent, "claim"), atom, "decomposes_to").await;
    }
    let got = Queue::list_current_atoms(&pool, &viewer, &[parent])
        .await
        .expect("list_current_atoms");
    assert_eq!(
        got.iter().map(|a| a.atom_id).collect::<Vec<_>>(),
        vec![atoms[0]]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_score_counts_committed_claims_only(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "queues").await;
    let viewer = fixture::public_viewer(&pool).await;
    let claims = three(&pool, agent, "a grounded claim").await;
    for claim in claims {
        let evidence = fixture::seed_evidence(&pool, claim, "observation").await;
        edge(&pool, (evidence, "evidence"), claim, "supports").await;
    }
    let vector = format!("[{}]", vec!["0.5"; 1536].join(","));
    let near = ClaimRepository::grounded_neighborhood(
        &pool,
        &viewer,
        &vector,
        Uuid::new_v4(),
        0.5,
        50,
        None,
    )
    .await
    .expect("grounded_neighborhood");
    assert_eq!(
        near.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![claims[0]],
        "the neighbourhood"
    );

    let method: Uuid = sqlx::query_scalar(
        "INSERT INTO methods (name, canonical_name, technique_type, source_claim_ids) \
         VALUES ('queues method', 'queues-method', 'measurement', $1) RETURNING id",
    )
    .bind(claims.to_vec())
    .fetch_one(&pool)
    .await
    .expect("seed method");
    let strength = MethodRepository::get_evidence_strength(&pool, &viewer, method)
        .await
        .expect("get_evidence_strength");
    assert_eq!(strength.claim_count, 1, "the method's evidence");
}
