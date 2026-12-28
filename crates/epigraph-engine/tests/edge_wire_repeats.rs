//! The wake-up of an existing edge (`was_created: false`) stores no BBA when
//! another edge in force states the same fact and holds it: one fact counts
//! once, however often its link is stored.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::PgPool;
use epigraph_engine::edge_factor::{auto_wire_edge_if_epistemic, EdgeFactorOutcome};
use uuid::Uuid;

#[sqlx::test(migrations = "../../migrations")]
async fn a_wake_up_does_not_count_a_repeated_fact_again(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "repeat-author").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    for (relationship, reversed) in [("supports", false), ("contradicts", true)] {
        let mut ends = Vec::new();
        for n in 0..2 {
            let claim =
                fixture::seed_public_claim(&pool, author, &format!("{relationship} {n}")).await;
            sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
                .bind(claim)
                .execute(&pool)
                .await
                .expect("plant an interval");
            ends.push(claim);
        }
        let (a, b) = (ends[0], ends[1]);
        let (c, d) = if reversed { (b, a) } else { (a, b) };
        let mut edges = Vec::new();
        for (source, target) in [(a, b), (c, d)] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
            )
            .bind(source)
            .bind(target)
            .bind(relationship)
            .fetch_one(&pool)
            .await
            .expect("insert edge");
            edges.push((id, source, target));
        }
        let mut outcomes = Vec::new();
        for (edge, source, target) in edges {
            let mut tx = pool.begin().await.expect("begin");
            outcomes.push(
                auto_wire_edge_if_epistemic(
                    &mut tx,
                    &viewer,
                    false,
                    edge,
                    source,
                    "claim",
                    target,
                    "claim",
                    relationship,
                    author,
                )
                .await,
            );
            tx.commit().await.expect("commit");
        }
        assert_eq!(
            outcomes,
            [Some(EdgeFactorOutcome::Wired), None],
            "{relationship}: the first copy is woken, the second repeats it"
        );
        let stored: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND claim_id = ANY($1)",
        )
        .bind(&ends)
        .fetch_one(&pool)
        .await
        .expect("count BBAs");
        assert_eq!(stored, 1, "{relationship}");
    }
}
