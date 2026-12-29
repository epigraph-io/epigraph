#![cfg(feature = "db")]
//! `GET /api/v1/claims/:id/neighborhood` returns and walks the edges in force,
//! as MCP `get_neighborhood` does; `include_retired=true` adds the retired.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::edges::{claim_neighborhood, NeighborhoodParams, NeighborhoodResponse};
use epigraph_api::state::{ApiConfig, AppState};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;
use viewer_fixture::{
    public_viewer, scoped_pool, seed_agent_with_group, seed_edge, seed_public_claim,
};

async fn neighborhood(pool: &PgPool, claim: Uuid, query: &str) -> NeighborhoodResponse {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(pool).await);
    let uri = format!("/x?{query}").parse().expect("uri");
    let params: Query<NeighborhoodParams> = Query::try_from_uri(&uri).expect("query");
    claim_neighborhood(
        ViewerExtractor(public_viewer(pool).await),
        State(state),
        Path(claim),
        params,
    )
    .await
    .expect("neighborhood")
    .0
}

fn edges(r: &NeighborhoodResponse) -> BTreeSet<Uuid> {
    r.edges.iter().map(|e| e.id).collect()
}

/// hub -> live -> beyond live, hub -> scheduled (its end is in the future) and
/// hub -retired-> old -> beyond old. Nothing in force leads past the retired
/// edge, so neither `old` nor what it links to is reported.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_edge_is_neither_returned_nor_walked_unless_asked_for(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "nreh").await;
    let mut c = Vec::new();
    for name in [
        "hub",
        "live",
        "beyond live",
        "scheduled",
        "old",
        "beyond old",
    ] {
        c.push(seed_public_claim(&pool, agent, &format!("nreh {name}")).await);
    }
    let to_live = seed_edge(&pool, c[0], c[1]).await;
    let past_live = seed_edge(&pool, c[1], c[2]).await;
    let to_scheduled = seed_edge(&pool, c[0], c[3]).await;
    let to_old = seed_edge(&pool, c[0], c[4]).await;
    let past_old = seed_edge(&pool, c[4], c[5]).await;
    for (edge, valid_to) in [(to_scheduled, "1 day"), (to_old, "0")] {
        sqlx::query("UPDATE edges SET valid_to = now() + $2::text::interval WHERE id = $1")
            .bind(edge)
            .bind(valid_to)
            .execute(&pool)
            .await
            .expect("close the edge");
    }

    let in_force = BTreeSet::from([to_live, past_live, to_scheduled]);
    for query in ["depth=2", "depth=2&include_retired=false"] {
        let got = neighborhood(&pool, c[0], query).await;
        assert_eq!(edges(&got), in_force, "{query}");
        assert_eq!(
            got.connected_entity_ids
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([c[1], c[2], c[3]]),
            "{query}"
        );
    }
    let got = neighborhood(&pool, c[0], "depth=2&include_retired=true").await;
    let mut all = in_force;
    all.extend([to_old, past_old]);
    assert_eq!(edges(&got), all);
    assert!(got
        .edges
        .iter()
        .any(|e| e.id == to_old && e.valid_to.is_some()));
}
