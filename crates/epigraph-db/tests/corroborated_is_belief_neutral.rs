//! Ownership spec P4: a `CORROBORATED` edge (an agent re-asserting a claim it
//! did not write) carries no belief mass of its own. The re-assertion's
//! evidence row and BBA are what count, and they are written beside it; the
//! edge itself mints no factor and enqueues no belief recompute, in any
//! spelling and in either endpoint shape.
//!
//! The belief paths are SQL (migration 386's recompute-queue predicate and
//! trigger, the factor mapping `edge_to_factor_type` and its trigger), so the
//! proof is at the database level. Seeding is on the superuser harness: these
//! are triggers, and they fire for every role. The control is the claim ->
//! claim evidence relationship `corroborates`, which does both.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::CORROBORATED_RELATIONSHIP;
use sqlx::PgPool;
use uuid::Uuid;

const SPELLINGS: [&str; 3] = ["CORROBORATED", "Corroborated", "corroborated"];

async fn edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    target: Uuid,
    relationship: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, 'claim', $4, \
                 '{\"tool\": \"submit_claim\", \"was_created\": false}'::jsonb) \
         RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed a {relationship} edge: {e}"))
}

/// Queue rows `reason = 'edge'` for `claim`.
async fn edge_enqueues(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM belief_recompute_queue WHERE claim_id = $1 AND reason = 'edge'",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the queue")
}

/// Factors the edge trigger minted from `edge`.
async fn factors_of(pool: &PgPool, edge: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = $1")
        .bind(edge.to_string())
        .fetch_one(pool)
        .await
        .expect("read factors")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_sql_belief_predicates_name_corroborated_neutral(pool: PgPool) {
    for r in SPELLINGS {
        let (moves, factor_types): (bool, i64) = sqlx::query_as(
            "SELECT public.epigraph_relationship_moves_belief($1), \
                    (SELECT count(*) FROM public.edge_to_factor_type($1::varchar) \
                      WHERE factor_type IS NOT NULL)",
        )
        .bind(r)
        .fetch_one(&pool)
        .await
        .expect("call the belief predicates");
        assert!(!moves, "{r}: the recompute predicate must not move belief");
        assert_eq!(factor_types, 0, "{r}: no factor type");
    }
    // Control: the evidence relationship moves belief and maps to a factor.
    let (moves, factor_types): (bool, i64) = sqlx::query_as(
        "SELECT public.epigraph_relationship_moves_belief('corroborates'), \
                (SELECT count(*) FROM public.edge_to_factor_type('corroborates'::varchar) \
                  WHERE factor_type IS NOT NULL)",
    )
    .fetch_one(&pool)
    .await
    .expect("control predicates");
    assert!(
        moves && factor_types > 0,
        "CONTROL: corroborates moves belief and has a factor type"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_corroborated_edge_mints_no_factor_and_enqueues_no_recompute(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "p4-corroborated-belief").await;
    let a = fixture::seed_public_claim(&pool, agent, "p4 corroborated target").await;
    let b = fixture::seed_public_claim(&pool, agent, "p4 corroborated claim source").await;

    // The writer's shape: agent -> claim.
    let e = edge(&pool, (agent, "agent"), a, CORROBORATED_RELATIONSHIP).await;
    assert_eq!(factors_of(&pool, e).await, 0, "agent -> claim: no factor");
    assert_eq!(
        edge_enqueues(&pool, a).await,
        0,
        "agent -> claim: no edge-reason recompute"
    );

    // A claim -> claim edge of the reserved name (refused by every writer;
    // seeded here to show the database would not count it either).
    for r in SPELLINGS {
        let e = edge(&pool, (b, "claim"), a, r).await;
        assert_eq!(
            factors_of(&pool, e).await,
            0,
            "{r} claim -> claim: no factor"
        );
    }
    assert_eq!(
        edge_enqueues(&pool, a).await,
        0,
        "claim -> claim CORROBORATED: no edge-reason recompute"
    );

    // CONTROL: the evidence relationship over the same pair does both, so the
    // two checks above can see a belief-moving edge.
    let c = edge(&pool, (b, "claim"), a, "corroborates").await;
    assert_eq!(
        factors_of(&pool, c).await,
        1,
        "CONTROL: corroborates mints its factor"
    );
    assert!(
        edge_enqueues(&pool, a).await >= 1,
        "CONTROL: corroborates queues its target"
    );
}
