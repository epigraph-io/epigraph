//! A `contradicts` link that waits for review or was rejected, and a committed
//! one out of a claim that waits, contest nothing (migration 417, backlog
//! d24e7189): every reader of contesting links answers as if it were not
//! there. The committed link is the control for each reader.

use epigraph_db::repos::decomposition_priority::DecompositionPriorityRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AlternativeSetRepository, ClaimContextRepository, ClaimRepository, ConflictDensityRepository,
    EdgeRepository, SheafRepository,
};
use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

async fn claim(pool: &PgPool, agent: Uuid, state: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, belief, \
                             plausibility, pignistic_prob, visibility, owner_group_id, \
                             candidate_state) \
         SELECT $1, $2, sha256($2::bytea), 0.5, $3, 0.8, 0.9, 0.85, c.visibility, \
                c.owner_group_id, $4::epigraph_candidate_state \
           FROM claims c WHERE c.id = $5",
    )
    .bind(id)
    .bind(format!("a claim that may be contested {id}"))
    .bind(agent)
    .bind(state)
    .bind(fixture::seed_public_claim(pool, agent, &format!("tenancy of {id}")).await)
    .execute(pool)
    .await
    .expect("claim");
    id
}

async fn link(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str, state: &str) {
    let staged = if state == "committed" {
        "committed"
    } else {
        "candidate"
    };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4::epigraph_candidate_state) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .bind(staged)
    .fetch_one(pool)
    .await
    .expect("link");
    if state == "rejected" {
        // Left open (`valid_to` null), so only its state can hide it.
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
            .bind(Uuid::new_v4().to_string())
            .execute(&mut *tx)
            .await
            .expect("principal");
        sqlx::query(
            "UPDATE edges SET candidate_state = 'rejected', candidate_reason = 'no' WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect("reject");
        tx.commit().await.expect("commit");
    }
}

/// What each reader finds of `source -contradicts-> target`.
async fn readers(
    pool: &PgPool,
    viewer: &Viewer,
    frame: Uuid,
    source: Uuid,
    target: Uuid,
    shared: Uuid,
) -> Vec<(&'static str, i64)> {
    let mut conn = pool.acquire().await.expect("connection");
    let ids = [source, target];
    let count = |n: usize| i64::try_from(n).expect("small");
    let dispute = ClaimRepository::dispute_batch(pool, viewer, &[target])
        .await
        .expect("dispute_batch");
    let tallies = ClaimContextRepository::epistemic_tallies(&mut conn, viewer, target)
        .await
        .expect("epistemic_tallies");
    let context = ClaimContextRepository::epistemic_edges(&mut conn, viewer, target, None, 10)
        .await
        .expect("epistemic_edges");
    let density = ConflictDensityRepository::for_frames(pool, &[frame])
        .await
        .expect("for_frames");
    let pairs = SheafRepository::get_epistemic_edge_pairs(pool, viewer, None)
        .await
        .expect("get_epistemic_edge_pairs");
    let neighbours = SheafRepository::get_claim_neighbor_betp_pairs(pool, viewer, None)
        .await
        .expect("get_claim_neighbor_betp_pairs");
    let reasoning = EdgeRepository::claim_edges_for_reasoning(pool, viewer, Some(&ids), None)
        .await
        .expect("claim_edges_for_reasoning");
    let all_reasoning = EdgeRepository::claim_edges_for_reasoning(pool, viewer, None, Some(100))
        .await
        .expect("claim_edges_for_reasoning");
    let listed =
        DecompositionPriorityRepository::list_undecomposed_conflict_targets(pool, viewer, 100, 0)
            .await
            .expect("list_undecomposed_conflict_targets");
    let alternatives =
        AlternativeSetRepository::scan_candidates(pool, viewer, Some(shared), 0.0, false, false)
            .await
            .expect("scan_candidates");
    vec![
        (
            "dispute_batch",
            dispute.get(&target).map_or(0, |d| d.dispute_count),
        ),
        (
            "epistemic_tallies",
            tallies
                .iter()
                .filter(|t| t.relationship == "contradicts")
                .map(|t| t.count)
                .sum(),
        ),
        (
            "epistemic_edges",
            count(context.iter().filter(|e| e.neighbor_id == source).count()),
        ),
        ("conflict density", density[0].contradicts_edges),
        (
            "sheaf pairs",
            count(
                pairs
                    .iter()
                    .filter(|p| (p.source_id, p.target_id) == (source, target))
                    .count(),
            ),
        ),
        (
            "sheaf neighbours",
            count(
                neighbours
                    .iter()
                    .filter(|n| (n.claim_id, n.neighbor_id) == (target, source))
                    .count(),
            ),
        ),
        ("reasoning, by id", count(reasoning.len())),
        (
            "reasoning, all",
            count(
                all_reasoning
                    .iter()
                    .filter(|(s, t, ..)| (*s, *t) == (source, target))
                    .count(),
            ),
        ),
        (
            "conflict targets",
            count(listed.iter().filter(|c| c.id == target).count()),
        ),
        ("alternative sets", count(alternatives.len())),
    ]
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_link_that_is_not_committed_contests_nothing(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "contest").await;
    let viewer = fixture::public_viewer(&pool).await;
    let mut violations = Vec::new();
    for (case, link_state, source_state, expected) in [
        ("committed", "committed", "committed", 1),
        ("waiting link", "candidate", "committed", 0),
        ("rejected link", "rejected", "committed", 0),
        ("waiting source", "committed", "candidate", 0),
    ] {
        let source = claim(&pool, agent, source_state).await;
        let target = claim(&pool, agent, "committed").await;
        let shared = claim(&pool, agent, "committed").await;
        link(&pool, source, shared, "supports", "committed").await;
        link(&pool, target, shared, "supports", "committed").await;
        link(&pool, source, target, "contradicts", link_state).await;
        let frame = fixture::seed_frame(&pool, &format!("contest-{case}")).await;
        fixture::seed_mass_function(&pool, target, frame, agent).await;
        for (reader, got) in readers(&pool, &viewer, frame, source, target, shared).await {
            if got != expected {
                violations.push(format!("{case}: {reader} found {got}, want {expected}"));
            }
        }
    }
    assert!(violations.is_empty(), "{violations:#?}");
}
