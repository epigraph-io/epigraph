#![cfg(feature = "db")]
//! An edge is served only to a caller who can read the edge and both of its
//! ends, on the application role, by every route that serves edges as such:
//! `GET /api/v1/edges`, `GET /api/v1/edges/:id`,
//! `GET /api/v1/claims/:id/neighborhood` and `GET /api/v1/graph/edges`.
//! `epigraph-db/tests/edge_ends_readable.rs` has the rule for every entity type.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::edges::{
    claim_neighborhood, get_edge, graph_edges, list_edges, EdgeQueryParams, GraphAccessParams,
    NeighborhoodParams, NeighborhoodResponse,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim, seed_public_claim,
    world_group,
};

/// Both pools on the application role.
async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
}

/// A public `supports` edge between two claims, written with triggers off;
/// `retired` closes its window.
async fn public_edge(pool: &PgPool, source: Uuid, target: Uuid, retired: bool) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    let id = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, valid_to) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', 'public', $3, \
                 CASE WHEN $4 THEN now() - interval '1 hour' END) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(world_group(pool).await)
    .bind(retired)
    .fetch_one(&mut *tx)
    .await
    .expect("seed edge");
    tx.commit().await.expect("commit");
    id
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

async fn neighborhood(
    state: &AppState,
    viewer: ViewerExtractor,
    claim: Uuid,
) -> NeighborhoodResponse {
    claim_neighborhood(
        viewer,
        State(state.clone()),
        Path(claim),
        Query(NeighborhoodParams {
            depth: Some(3),
            include_retired: None,
            agent_id: None,
        }),
    )
    .await
    .expect("neighborhood")
    .0
}

async fn get(state: &AppState, viewer: ViewerExtractor, edge: Uuid) -> Result<Uuid, ApiError> {
    get_edge(viewer, State(state.clone()), Path(edge))
        .await
        .map(|e| e.0.id)
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

/// A stranger is served the edge between two public claims and not the one
/// onto another group's claim, whose id appears nowhere; a member of that
/// group is served both.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_onto_an_unreadable_claim_is_not_served(pool: PgPool) {
    let (owner, group) = seed_agent_with_group(&pool, "eerh-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "eerh-stranger").await;
    let hub = seed_public_claim(&pool, owner, "eerh hub").await;
    let open = seed_public_claim(&pool, owner, "eerh open").await;
    let hidden = seed_group_claim(&pool, owner, group, "eerh hidden").await;
    let shown = public_edge(&pool, hub, open, false).await;
    let withheld = public_edge(&pool, hub, hidden, false).await;
    let state = app_role_state(&pool).await;

    for (who, sees) in [(stranger, vec![shown]), (owner, vec![shown, withheld])] {
        let sees = sorted(sees);
        let listed = list_edges(
            viewer(&pool, who).await,
            State(state.clone()),
            Query(EdgeQueryParams {
                source_id: Some(hub),
                target_id: None,
                relationship: None,
                source_type: None,
                target_type: None,
                agent_id: None,
            }),
        )
        .await
        .expect("list_edges")
        .0;
        assert_eq!(sorted(listed.iter().map(|e| e.id).collect()), sees, "list");

        let graph = graph_edges(
            viewer(&pool, who).await,
            State(state.clone()),
            Query(GraphAccessParams { agent_id: None }),
        )
        .await
        .expect("graph_edges")
        .0;
        assert_eq!(
            sorted(graph.edges.iter().map(|e| e.id).collect()),
            sees,
            "graph edges"
        );

        let near = neighborhood(&state, viewer(&pool, who).await, hub).await;
        assert_eq!(
            sorted(near.edges.iter().map(|e| e.id).collect()),
            sees,
            "neighborhood"
        );
        assert_eq!(
            near.connected_entity_ids.contains(&hidden),
            who == owner,
            "neighborhood ids"
        );

        assert_eq!(
            get(&state, viewer(&pool, who).await, shown)
                .await
                .expect("shown"),
            shown
        );
    }

    // The refused read is the answer to an id that does not exist.
    let absent = Uuid::new_v4();
    for id in [withheld, absent] {
        match get(&state, viewer(&pool, stranger).await, id).await {
            Err(ApiError::NotFound { entity, id: named }) => {
                assert_eq!((entity.as_str(), named), ("edge", id.to_string()));
            }
            other => panic!("expected not found, got {other:?}"),
        }
    }
    assert_eq!(
        get(&state, viewer(&pool, owner).await, withheld)
            .await
            .expect("own"),
        withheld
    );
}
