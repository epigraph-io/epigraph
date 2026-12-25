//! The three graph-expand handlers serve only the claims the caller's `Viewer`
//! may read, and say so by OMISSION rather than by blanking.
//!
//! # Why this file exists, and what it replaces
//!
//! It is the replacement coverage for `crates/epigraph-api/tests/redaction_sweep_test.rs`,
//! deleted in this branch's port. That file had nine arms; six of them
//! duplicated absence tests `origin/main` already ships —
//! `search_voids_methods_scoped_read.rs` (semantic search, flat and diverse),
//! `shard7_routes_scoped_read.rs` (`list_by_labels`, `claim_history`),
//! `shard6_routes_scoped_read.rs` (`agent_claims`) and
//! `belief_computation_scoped_read.rs` (`frame_claims_sorted`) — and porting
//! them would also have re-imported the shared-`$DATABASE_URL` +
//! unfiltered-`DELETE FROM graph_cluster_runs` fixture pattern main's
//! `common/mod.rs` explicitly de-fanged.
//!
//! The other three covered a real gap, and they are the three arms here:
//!
//! | handler | route | status on main before this file |
//! |---|---|---|
//! | `graph::expand` | `GET /api/v1/graph/communities/:id/expand` | no tenancy test |
//! | `graph_neighborhood::expand` | `GET /api/v1/graph/neighborhoods/:id/expand` | `graph_neighborhoods_test.rs` drives it for FUNCTION, and its own doc says explicitly not for tenancy |
//! | `graph_neighborhood::claim_compound_neighborhood` | `GET /api/v1/claims/:id/compound_neighborhood` | named in `dense_routes_scoped_read.rs:61`'s THE UNCOVERED SET — executed by no test in the workspace |
//!
//! The last row is the reason this file is not optional. Our branch's commit
//! `035ceca1` swept that handler with a redaction pass; main's own version of
//! the handler is strictly stronger (a 404 on an invisible centre instead of a
//! blanked 200, plus edges constrained to endpoints that survived the node
//! filter), so the MECHANISM is dropped — but nothing in the workspace executes
//! it. Deleting `redaction_sweep_test.rs` without writing this file would lose
//! the only coverage that route has ever had on either branch.
//!
//! # The instrument
//!
//! [`split_state`], the crate's one definition (`split_state/mod.rs`), gives
//! `AppState.db_pool` a pool whose every connection is
//! `SET SESSION AUTHORIZATION epigraph_app`, while `AppState.scoped` holds an
//! ordinary `ScopedPool`. `#[sqlx::test]` hands out a `epigraph` superuser
//! connection that BYPASSRLS, so without that asymmetry the converted and
//! unconverted arms would be the same pool and reverting a site to
//! `&state.db_pool` would change not one observable row.
//!
//! # Every negative assertion here has a CALIBRATION partner
//!
//! A handler that refuses everyone satisfies "the stranger's claim is absent"
//! perfectly. So each arm asserts, on the SAME response, that the viewer's own
//! group-private claim IS served — the over-suppression direction, which is
//! what a reversion to the raw unstamped pool actually produces.

mod split_state;
mod viewer_fixture;

use axum::extract::{Path, Query, State};
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::graph::{expand as communities_expand, ExpandParams};
use epigraph_api::routes::graph_neighborhood::{
    claim_compound_neighborhood, expand as neighborhood_expand, CompoundNeighborhoodParams,
    ExpandParams as NeighborhoodExpandParams, NeighborhoodExpandResponse,
};
use split_state::split_state;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    seed_agent_with_group, seed_edge_owned_by, seed_group_claim, seed_public_claim, world_group,
};

// ── the instrument ──

/// Resolved on the SUPERUSER pool, which is the simpler of two arms that both
/// work: `Viewer::resolve` reads through `public.epigraph_live_memberships`,
/// a `SECURITY DEFINER` function, so a downgraded session resolves the same
/// viewer. See `dense_routes_scoped_read.rs::viewer_for`, which measured it.
async fn viewer_for(pool: &PgPool, agent: Uuid) -> epigraph_db::visibility::Viewer {
    epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve")
}

// ── fixtures the shared `viewer_fixture` has no seeder for ──

/// One completed clustering run holding one cluster and one neighborhood.
struct Run {
    run_id: Uuid,
    cluster_id: Uuid,
    neighborhood_id: Uuid,
}

/// Seed a clustering run, a cluster and a neighborhood in it.
///
/// `graph_cluster_runs`, `graph_clusters` and `graph_neighborhoods` carry NO
/// tenancy columns (they are not in migration 062's tier_a array), which is why
/// there is nothing to stamp here and why `ClusterRunRepository::latest` takes
/// no `Viewer`. The membership rows are a different matter — see
/// [`join_cluster`] and [`join_neighborhood`].
async fn seed_run(pool: &PgPool, size: i32) -> Run {
    let run_id = Uuid::new_v4();
    let cluster_id = Uuid::new_v4();
    let neighborhood_id = Uuid::new_v4();
    let theme_id = Uuid::new_v4();

    sqlx::query("INSERT INTO claim_themes (id, label) VALUES ($1, 'graph-expand-scoped-theme')")
        .bind(theme_id)
        .execute(pool)
        .await
        .expect("seed theme");
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 1, FALSE)",
    )
    .bind(run_id)
    .execute(pool)
    .await
    .expect("seed run");
    sqlx::query(
        "INSERT INTO graph_clusters (id, run_id, label, size, mean_betp, dominant_type, degraded) \
         VALUES ($1, $2, 'cluster-0', $3, 0.5, 'claim', FALSE)",
    )
    .bind(cluster_id)
    .bind(run_id)
    .bind(size)
    .execute(pool)
    .await
    .expect("seed cluster");
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size, mean_betp) \
         VALUES ($1, $2, $3, 'neighborhood-0', $4, 0.5)",
    )
    .bind(neighborhood_id)
    .bind(run_id)
    .bind(theme_id)
    .bind(size)
    .execute(pool)
    .await
    .expect("seed neighborhood");

    Run {
        run_id,
        cluster_id,
        neighborhood_id,
    }
}

/// Put `claim` in the run's cluster, and assert the membership row INHERITED
/// the claim's tenancy.
///
/// The read-back is the point. `claim_cluster_membership` is in migration 062's
/// tier_a array and `expand_cluster_nodes` marks it `/* {VISIBILITY:m} */`
/// alongside the `claims` marker, so a membership row left `('public', world)`
/// behind a group-private claim would make the arm below pass through the
/// claims predicate alone — and stay green if the membership predicate were
/// deleted. Migration 070's statement-level `_inherit_tenancy` trigger stamps
/// it on INSERT; a fixture that silently did not would leave this file green
/// while testing half of what it says it tests.
async fn join_cluster(pool: &PgPool, run: &Run, claim: Uuid) {
    sqlx::query(
        "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id) VALUES ($1, $2, $3)",
    )
    .bind(claim)
    .bind(run.cluster_id)
    .bind(run.run_id)
    .execute(pool)
    .await
    .expect("seed cluster membership");
    assert_tenancy_inherited(pool, "claim_cluster_membership", claim).await;
}

/// Put `claim` in the run's neighborhood, with the same inheritance assertion.
async fn join_neighborhood(pool: &PgPool, run: &Run, claim: Uuid) {
    sqlx::query(
        "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
         VALUES ($1, $2, $3)",
    )
    .bind(run.run_id)
    .bind(claim)
    .bind(run.neighborhood_id)
    .execute(pool)
    .await
    .expect("seed neighborhood membership");
    assert_tenancy_inherited(pool, "claim_neighborhood_membership", claim).await;
}

async fn assert_tenancy_inherited(pool: &PgPool, table: &str, claim: Uuid) {
    let row: (String, Option<Uuid>, String, Option<Uuid>) = sqlx::query_as(&format!(
        "SELECT m.visibility::text, m.owner_group_id, c.visibility::text, c.owner_group_id \
           FROM {table} m JOIN claims c ON c.id = m.claim_id WHERE m.claim_id = $1"
    ))
    .bind(claim)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("read back {table} tenancy: {e}"));
    assert_eq!(
        (row.0, row.1),
        (row.2, row.3),
        "CALIBRATION: {table} must INHERIT claim {claim}'s tenancy on insert \
         (migration 070). Without it the marker on that table is untested here"
    );
}

/// A `decomposes_to` edge `compound -> atom`, with its own tenancy columns
/// FORCED to `('public', world)`.
///
/// `viewer_fixture::seed_edge` hardcodes `relationship = 'supports'`, so this
/// is file-local rather than a widening of the shared helper. The forcing is
/// the same trap `seed_edge_owned_by` documents: migration 070's trigger derives
/// an edge's tenancy from its ENDPOINTS, so an edge left to the trigger tracks
/// the private claim it points at, and an absence assertion built that way can
/// be satisfied by the edge predicate alone. Here the hierarchy edges are
/// deliberately PUBLIC so that the only thing which can withhold a node is the
/// `claims` predicate the handler is being tested for.
async fn seed_decomposes_to(pool: &PgPool, compound: Uuid, atom: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'decomposes_to')",
    )
    .bind(id)
    .bind(compound)
    .bind(atom)
    .execute(pool)
    .await
    .expect("seed decomposes_to edge");
    // `co_owner_group_id` is cleared to stay inside migration 072's
    // `edges_co_owner_shape` check: the trigger's cross-group arm sets one, and
    // forcing `('public', world)` while leaving it raises 23514.
    let world = world_group(pool).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(world)
    .execute(pool)
    .await
    .expect("force decomposes_to edge public");
    id
}

// ── arm 1: GET /api/v1/graph/communities/:id/expand ──

/// `graph::expand` — its node projection is `GraphViewRepository::expand_cluster_nodes`,
/// which marks BOTH `claim_cluster_membership` and `claims`.
///
/// `total_size` is 2, while the stored `graph_clusters.size` is 3: the route
/// counts the members the caller can read (backlog 82d84fc9). It used to serve
/// the stored number, and `total_size - nodes.len()` was then an exact count of
/// the claims the caller cannot see.
#[sqlx::test(migrations = "../../migrations")]
async fn communities_expand_omits_a_stranger_claim_and_serves_the_viewers_own(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-expand-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-expand-theirs").await;

    let open = seed_public_claim(&pool, viewer_agent, "gx expand: the public member").await;
    let mine = seed_group_claim(
        &pool,
        viewer_agent,
        viewer_group,
        "gx expand: my group-private member",
    )
    .await;
    let theirs = seed_group_claim(
        &pool,
        stranger,
        stranger_group,
        "gx expand: their group-private member",
    )
    .await;

    let run = seed_run(&pool, 3).await;
    join_cluster(&pool, &run, open).await;
    join_cluster(&pool, &run, mine).await;
    join_cluster(&pool, &run, theirs).await;

    let state = split_state(&pool).await;
    let viewer = viewer_for(&pool, viewer_agent).await;

    let out = communities_expand(
        ViewerExtractor(viewer),
        State(state),
        Path(run.cluster_id),
        Query(ExpandParams {
            budget: 200,
            relationships: None,
        }),
    )
    .await
    .expect(
        "the cluster is in the latest run and the viewer can see two of its three \
         members, so this must SERVE. A failure here is the conversion itself: either \
         read_as refused because the AppState carries no ScopedPool, or a statement \
         errored on the stamped connection",
    )
    .0;

    let ids: Vec<Uuid> = out.nodes.iter().map(|n| n.id).collect();

    assert!(
        ids.contains(&open),
        "CALIBRATION: the public member must be served; got {ids:?}"
    );
    assert!(
        ids.contains(&mine),
        "CALIBRATION: a member private to a group the VIEWER BELONGS TO must be served. \
         Absence here is the fail-closed drift a reversion to the raw pool produces — \
         the viewer's group is bound into $V on that same statement, so the in-query \
         predicate would have returned the row, and only a row-level policy on an \
         unstamped session can have removed it. Got {ids:?}"
    );
    assert!(
        !ids.contains(&theirs),
        "a member private to a group the viewer is NOT in must be ABSENT from `nodes`, \
         not present with its label blanked; got {ids:?}"
    );
    assert_eq!(
        ids.len(),
        2,
        "exactly the two visible members, in both directions; got {ids:?}"
    );
    assert!(
        !out.nodes.iter().any(|n| n.label.contains("their")),
        "no node label may carry the stranger's claim text; got {:?}",
        out.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
    );
    assert!(
        !out.truncated,
        "two nodes against a budget of 200 is not budget-truncation"
    );
    assert_eq!(
        out.total_size, 2,
        "`total_size` counts the members the viewer can read, not the stored \
         `graph_clusters.size` of 3, which counts the stranger's claim"
    );
}

/// `truncated` says the budget left out a member the viewer can read: a budget
/// equal to the readable members is a complete answer, whatever else the
/// cluster holds, and one below it is not.
#[sqlx::test(migrations = "../../migrations")]
async fn communities_expand_is_truncated_only_when_the_budget_cuts(pool: PgPool) {
    let (viewer_agent, _) = seed_agent_with_group(&pool, "gx-fit-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-fit-theirs").await;
    let run = seed_run(&pool, 4).await;
    for i in 0..3 {
        let claim = seed_public_claim(&pool, viewer_agent, &format!("gx fit: member {i}")).await;
        join_cluster(&pool, &run, claim).await;
    }
    let theirs = seed_group_claim(&pool, stranger, stranger_group, "gx fit: theirs").await;
    join_cluster(&pool, &run, theirs).await;

    for (budget, returned, truncated) in [(4, 3, false), (3, 3, false), (2, 2, true)] {
        let out = communities_expand(
            ViewerExtractor(viewer_for(&pool, viewer_agent).await),
            State(split_state(&pool).await),
            Path(run.cluster_id),
            Query(ExpandParams {
                budget,
                relationships: None,
            }),
        )
        .await
        .expect("three members are public")
        .0;
        assert_eq!(out.nodes.len(), returned, "budget {budget}");
        assert_eq!(out.total_size, 3, "budget {budget}");
        assert_eq!(out.truncated, truncated, "budget {budget}");
    }
}

/// An edge private to a stranger's group between two members the viewer can
/// read is neither in `edges` nor counted in `filtered_edge_count`, which
/// would tell the viewer that it exists (backlog 82d84fc9). The same edges
/// private to the viewer's own group are.
#[sqlx::test(migrations = "../../migrations")]
async fn communities_expand_neither_serves_nor_counts_a_private_edge(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-edge-mine").await;
    let (_, stranger_group) = seed_agent_with_group(&pool, "gx-edge-theirs").await;
    let x = seed_public_claim(&pool, viewer_agent, "gx edge: x").await;
    let y = seed_public_claim(&pool, viewer_agent, "gx edge: y").await;
    let run = seed_run(&pool, 2).await;
    join_cluster(&pool, &run, x).await;
    join_cluster(&pool, &run, y).await;
    // `supports` is in the default allowlist; `same_source` is only counted.
    for relationship in ["supports", "same_source"] {
        edge_owned(&pool, x, y, relationship, "group", viewer_group).await;
        edge_owned(&pool, y, x, relationship, "group", stranger_group).await;
    }

    let out = communities_expand(
        ViewerExtractor(viewer_for(&pool, viewer_agent).await),
        State(split_state(&pool).await),
        Path(run.cluster_id),
        Query(ExpandParams {
            budget: 200,
            relationships: None,
        }),
    )
    .await
    .expect("both members are public")
    .0;
    assert_eq!(out.nodes.len(), 2);
    let edges: Vec<_> = out.edges.iter().map(|e| (e.source, e.target)).collect();
    assert_eq!(edges, vec![(x, y)]);
    assert_eq!(out.filtered_edge_count, 1);
}

/// `graph::expand`'s edges (`GraphViewRepository::cluster_node_edges`): an edge only
/// another group can read, between two served nodes, is neither returned nor
/// counted in `filtered_edge_count`.
///
/// Both claims are public and the state's scoped pool bypasses row security,
/// so only the edge predicate can withhold the hidden edge. Two edges private
/// to the VIEWER's own group are the calibration: one the allowlist admits is
/// served, one it does not is counted.
#[sqlx::test(migrations = "../../migrations")]
async fn communities_expand_neither_serves_nor_counts_a_hidden_edge(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-ce-mine").await;
    let (_stranger, stranger_group) = seed_agent_with_group(&pool, "gx-ce-theirs").await;
    let x = seed_public_claim(&pool, viewer_agent, "gx ce: member x").await;
    let y = seed_public_claim(&pool, viewer_agent, "gx ce: member y").await;
    edge_owned(&pool, x, y, "supports", "group", viewer_group).await;
    edge_owned(&pool, x, y, "refines", "group", viewer_group).await;
    edge_owned(&pool, y, x, "supports", "group", stranger_group).await;
    edge_owned(&pool, y, x, "refines", "group", stranger_group).await;
    // A readable edge that leaves, or enters, the cluster is not among its
    // members: neither served nor counted.
    let outside = seed_public_claim(&pool, viewer_agent, "gx ce: outside").await;
    for relationship in ["supports", "refines"] {
        edge_owned(&pool, x, outside, relationship, "group", viewer_group).await;
        edge_owned(&pool, outside, x, relationship, "group", viewer_group).await;
    }
    let run = seed_run(&pool, 2).await;
    join_cluster(&pool, &run, x).await;
    join_cluster(&pool, &run, y).await;

    for (allowlist, served, counted) in [
        ("supports", vec!["supports"], 1),
        ("all", vec!["refines", "supports"], 0),
    ] {
        let out = communities_expand(
            ViewerExtractor(viewer_for(&pool, viewer_agent).await),
            State(split_state(&pool).await),
            Path(run.cluster_id),
            Query(ExpandParams {
                budget: 200,
                relationships: Some(allowlist.to_string()),
            }),
        )
        .await
        .expect("both members are public, so this must SERVE")
        .0;
        assert_eq!(out.nodes.len(), 2, "CALIBRATION: both members are served");
        let mut edges: Vec<(Uuid, Uuid, &str)> = out
            .edges
            .iter()
            .map(|e| (e.source, e.target, e.relationship.as_str()))
            .collect();
        edges.sort_by_key(|e| e.2);
        let expected: Vec<(Uuid, Uuid, &str)> = served.into_iter().map(|r| (x, y, r)).collect();
        assert_eq!(edges, expected, "allowlist {allowlist:?}");
        assert_eq!(out.filtered_edge_count, counted, "allowlist {allowlist:?}");
    }
}

// ── arm 2: GET /api/v1/graph/neighborhoods/:id/expand, both modes ──

/// `graph_neighborhood::expand` in BOTH modes off one fixture.
///
/// The fixture is shaped so each mode's filtering is exercised by a different
/// repo method:
///
/// - `open` and `mine` are standalone atoms (no `decomposes_to` either way), so
///   compound mode reaches them through `neighborhood_compound_nodes`'s
///   `standalone_nodes` arm and atomic mode through `neighborhood_atomic_nodes`.
/// - `theirs` is an atom parented by `their_compound`, so compound mode reaches
///   it through the `compound_nodes` arm — a DIFFERENT `UNION ALL` branch, with
///   its own marker, which is exactly why `neighborhood_compound_nodes`'s doc
///   says the marker is written per-`FROM` and not per-statement.
/// - atomic mode additionally must drop `their_compound`'s entry from
///   `compound_groups` rather than return it with an empty `member_atom_ids`:
///   an empty group still discloses that a compound exists and parents
///   something here.
///
/// The single `decomposes_to` edge is forced PUBLIC so the edge predicate
/// cannot be what withholds a node.
///
/// # MEASURED: compound mode's `compound_nodes` branch is defended more than once
///
/// Neutralising ONLY the `claims` marker on that branch leaves this arm green —
/// the `atoms` CTE's `/* {VISIBILITY:m} */` on `claim_neighborhood_membership`
/// already keeps the stranger's atom out, so the compound never acquires a
/// member and never reaches the projection. The arm failed when BOTH went, as
/// measured. Since backlog batch B08 the `atoms` CTE also carries
/// `/* {VISIBILITY:ac} */` on the atom's own `claims` row, a THIRD layer, so
/// removing those two alone is expected to leave this arm green as well (not
/// re-measured here); `crates/epigraph-db/tests/graph_view_edge_scope.rs`
/// isolates the new layer. Atomic mode is not like that: one
/// statement, and neutralising its `claims` marker alone fails the arm. That
/// asymmetry is recorded here because a reader checking whether this file is
/// load-bearing will otherwise mutate one marker, see green, and conclude it is
/// not.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_omits_a_stranger_claim_in_both_modes(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-nbhd-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-nbhd-theirs").await;

    let open = seed_public_claim(&pool, viewer_agent, "gx nbhd: the public atom").await;
    let mine = seed_group_claim(
        &pool,
        viewer_agent,
        viewer_group,
        "gx nbhd: my group-private atom",
    )
    .await;
    let theirs = seed_group_claim(
        &pool,
        stranger,
        stranger_group,
        "gx nbhd: their group-private atom",
    )
    .await;
    let their_compound = seed_group_claim(
        &pool,
        stranger,
        stranger_group,
        "gx nbhd: their group-private compound",
    )
    .await;
    seed_decomposes_to(&pool, their_compound, theirs).await;

    let run = seed_run(&pool, 3).await;
    join_neighborhood(&pool, &run, open).await;
    join_neighborhood(&pool, &run, mine).await;
    join_neighborhood(&pool, &run, theirs).await;

    // ── compound mode ──
    let state = split_state(&pool).await;
    let viewer = viewer_for(&pool, viewer_agent).await;
    let out = neighborhood_expand(
        ViewerExtractor(viewer),
        State(state),
        Path(run.neighborhood_id),
        Query(NeighborhoodExpandParams {
            budget: 200,
            mode: "compound".to_string(),
        }),
    )
    .await
    .expect("the neighborhood is in the latest run, so this must SERVE")
    .0;
    let NeighborhoodExpandResponse::Compound(compound) = out else {
        panic!("mode=compound must select the compound arm of the untagged enum");
    };
    let ids: Vec<Uuid> = compound.nodes.iter().map(|n| n.id).collect();

    assert!(
        ids.contains(&open),
        "CALIBRATION (compound): the public standalone atom must be served; got {ids:?}"
    );
    assert!(
        ids.contains(&mine),
        "CALIBRATION (compound): an atom private to a group the VIEWER BELONGS TO must \
         be served; got {ids:?}"
    );
    assert!(
        !ids.contains(&their_compound),
        "compound mode must omit a compound the viewer cannot read — it is reached \
         through the OTHER UNION ALL arm, which carries its own marker; got {ids:?}"
    );
    assert!(
        !ids.contains(&theirs),
        "compound mode must not surface the stranger's atom either; got {ids:?}"
    );
    assert_eq!(
        ids.len(),
        2,
        "exactly the two visible standalone atoms; got {ids:?}"
    );
    assert!(
        !compound
            .nodes
            .iter()
            .any(|n| n.label.contains("their") || n.label.contains("compound")),
        "no compound-mode label may carry the stranger's claim text; got {:?}",
        compound.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
    );

    // ── atomic mode, same fixture ──
    let state = split_state(&pool).await;
    let viewer = viewer_for(&pool, viewer_agent).await;
    let out = neighborhood_expand(
        ViewerExtractor(viewer),
        State(state),
        Path(run.neighborhood_id),
        Query(NeighborhoodExpandParams {
            budget: 200,
            mode: "atomic".to_string(),
        }),
    )
    .await
    .expect("atomic mode must SERVE the same neighborhood")
    .0;
    let NeighborhoodExpandResponse::Atomic(atomic) = out else {
        panic!("mode=atomic must select the atomic arm of the untagged enum");
    };
    let ids: Vec<Uuid> = atomic.nodes.iter().map(|n| n.id).collect();

    assert!(
        ids.contains(&open),
        "CALIBRATION (atomic): the public atom must be served; got {ids:?}"
    );
    assert!(
        ids.contains(&mine),
        "CALIBRATION (atomic): the viewer's own group-private atom must be served; got {ids:?}"
    );
    assert!(
        !ids.contains(&theirs),
        "atomic mode must omit an atom the viewer cannot read; got {ids:?}"
    );
    assert_eq!(ids.len(), 2, "exactly the two visible atoms; got {ids:?}");
    assert!(
        atomic.compound_groups.is_empty(),
        "the stranger's compound group must be DROPPED, not returned with an empty \
         `member_atom_ids` — an empty group still discloses that a compound exists \
         and parents something in this neighborhood; got {:?}",
        atomic
            .compound_groups
            .iter()
            .map(|g| (g.compound_id, &g.label))
            .collect::<Vec<_>>()
    );
    for e in &atomic.edges {
        assert!(
            ids.contains(&e.source) && ids.contains(&e.target),
            "every returned edge's endpoints must appear in `nodes`; {e:?} does not"
        );
    }
}

// ── arm 3: GET /api/v1/claims/:id/compound_neighborhood ──

/// `graph_neighborhood::claim_compound_neighborhood` — the handler
/// `dense_routes_scoped_read.rs:61` names as executed by NO test in the
/// workspace, and the one our branch's `035ceca1` swept with redaction.
///
/// The `supports` edges are forced PUBLIC so that only the claims predicate
/// (`/* {VISIBILITY:c} */` on the final `JOIN claims c`) can withhold a
/// neighbour here. `compound_neighbors` now also filters its `edges` reads
/// (backlog batch B08); a trigger-stamped edge would let this arm pass through
/// the edge predicate alone, so it would no longer test the claims predicate.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighborhood_omits_a_neighbour_the_viewer_cannot_read(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-cn-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-cn-theirs").await;

    let center = seed_public_claim(&pool, viewer_agent, "gx cn: the centre").await;
    let open = seed_public_claim(&pool, viewer_agent, "gx cn: the public neighbour").await;
    let mine = seed_group_claim(
        &pool,
        viewer_agent,
        viewer_group,
        "gx cn: my group-private neighbour",
    )
    .await;
    let theirs = seed_group_claim(
        &pool,
        stranger,
        stranger_group,
        "gx cn: their group-private neighbour",
    )
    .await;

    let world = world_group(&pool).await;
    for neighbour in [open, mine, theirs] {
        seed_edge_owned_by(&pool, neighbour, center, "public", world).await;
    }

    let state = split_state(&pool).await;
    let viewer = viewer_for(&pool, viewer_agent).await;

    let out = claim_compound_neighborhood(
        ViewerExtractor(viewer),
        State(state),
        Path(center),
        Query(CompoundNeighborhoodParams { budget: 50 }),
    )
    .await
    .expect("the centre is public, so this must SERVE")
    .0;

    let ids: Vec<Uuid> = out.nodes.iter().map(|n| n.id).collect();
    // The handler inserts the CENTRE at index 0 of `nodes`, after the neighbour
    // rows; it is not one of them, so the count below is taken over the rest.
    assert_eq!(
        out.nodes.first().map(|n| n.id),
        Some(center),
        "the centre is `nodes[0]` by construction; got {ids:?}"
    );
    let neighbours: Vec<Uuid> = ids.iter().copied().filter(|id| *id != center).collect();

    assert!(
        neighbours.contains(&open),
        "CALIBRATION: the public neighbour must be served; got {neighbours:?}"
    );
    assert!(
        neighbours.contains(&mine),
        "CALIBRATION: a neighbour private to a group the VIEWER BELONGS TO must be \
         served — the edges here are public, so only the claims predicate can act, and \
         its absence would be over-suppression rather than a leak; got {neighbours:?}"
    );
    assert!(
        !neighbours.contains(&theirs),
        "a neighbour private to a group the viewer is NOT in must be ABSENT, not \
         present with its label blanked; got {neighbours:?}"
    );
    assert_eq!(
        neighbours.len(),
        2,
        "exactly the two visible neighbours beside the centre; got {:?}",
        out.nodes
            .iter()
            .map(|n| (n.id, &n.label))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        out.edges.len(),
        2,
        "one edge per VISIBLE neighbour — an edge to a claim the viewer cannot read is \
         as much a disclosure as the claim's text; got {:?}",
        out.edges
            .iter()
            .map(|e| (e.source, e.target))
            .collect::<Vec<_>>()
    );
    assert!(
        !out.nodes.iter().any(|n| n.label.contains("their")),
        "no node label may carry the stranger's claim text; got {:?}",
        out.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
    );
    for e in &out.edges {
        assert!(
            ids.contains(&e.target),
            "every returned edge must land on a node that survived the filter; \
             {} -> {} does not",
            e.source,
            e.target
        );
    }
}

/// The centre itself, when the viewer cannot read it: `404`, identically to a
/// claim that does not exist.
///
/// This is the arm that makes the handler not an existence oracle, and it is
/// asserted by comparing the WHOLE error payload against a fresh random uuid's,
/// not by comparing status codes. A status-only assertion passes while the
/// oracle stands — that is the finding `read_path_authz_test.rs::
/// get_claim_private_and_nonexistent_are_indistinguishable_to_a_stranger`
/// records, and this handler returns a bare `(StatusCode, String)` pair whose
/// String is the entire body, so the comparison is exact rather than modulo an
/// echoed id.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighborhood_of_an_invisible_centre_is_the_same_404_as_a_missing_one(
    pool: PgPool,
) {
    let (viewer_agent, _viewer_group) = seed_agent_with_group(&pool, "gx-cn404-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-cn404-theirs").await;

    let secret = seed_group_claim(
        &pool,
        stranger,
        stranger_group,
        "gx cn: a centre that is none of the viewer's business",
    )
    .await;

    async fn refusal(pool: &PgPool, agent: Uuid, id: Uuid) -> (axum::http::StatusCode, String) {
        let state = split_state(pool).await;
        let viewer = viewer_for(pool, agent).await;
        claim_compound_neighborhood(
            ViewerExtractor(viewer),
            State(state),
            Path(id),
            Query(CompoundNeighborhoodParams { budget: 50 }),
        )
        .await
        .expect_err("a centre the viewer cannot read must not produce a 200")
    }

    let invisible = refusal(&pool, viewer_agent, secret).await;
    let nonexistent = refusal(&pool, viewer_agent, Uuid::new_v4()).await;

    assert_eq!(
        invisible.0,
        axum::http::StatusCode::NOT_FOUND,
        "an invisible centre is an absence, not a 403 and not a blanked 200"
    );
    assert_eq!(
        invisible, nonexistent,
        "the response for a claim the viewer cannot read must be BYTE-IDENTICAL to the \
         response for a uuid that names no row. Any difference — status, message, \
         punctuation — is an existence oracle over private claim ids"
    );

    // CALIBRATION: the owner of that same claim gets a 200, so the assertion
    // above cannot be satisfied by a handler that 404s everybody.
    let state = split_state(&pool).await;
    let owner_viewer = viewer_for(&pool, stranger).await;
    let out = claim_compound_neighborhood(
        ViewerExtractor(owner_viewer),
        State(state),
        Path(secret),
        Query(CompoundNeighborhoodParams { budget: 50 }),
    )
    .await
    .expect("the claim's own owner must be served, or the 404 above proves nothing")
    .0;
    assert_eq!(out.center_id, secret);
}

/// `center_kind` describes the decomposition the VIEWER can see
/// (`F-aggregate-existence-oracles`).
///
/// A `decomposes_to` edge the viewer cannot read, between two PUBLIC claims, must
/// not turn a centre into a `compound` or an `atom`: that would tell the caller a
/// hidden edge exists. Only the edge predicate can withhold these edges (both
/// endpoints are public), so this arm observes it directly. The calibration
/// centre has its child edge private to the viewer's own group and must still be
/// a `compound`.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighborhood_center_kind_ignores_a_decomposition_the_viewer_cannot_read(
    pool: PgPool,
) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-ck-mine").await;
    let (_stranger, stranger_group) = seed_agent_with_group(&pool, "gx-ck-theirs").await;

    let hidden_children = seed_public_claim(&pool, viewer_agent, "gx ck: hidden child").await;
    let hidden_parent = seed_public_claim(&pool, viewer_agent, "gx ck: hidden parent").await;
    let my_compound = seed_public_claim(&pool, viewer_agent, "gx ck: my compound").await;
    let a = seed_public_claim(&pool, viewer_agent, "gx ck: a").await;
    let b = seed_public_claim(&pool, viewer_agent, "gx ck: b").await;
    let m = seed_public_claim(&pool, viewer_agent, "gx ck: m").await;

    for (source, target, owner) in [
        (hidden_children, a, stranger_group),
        (b, hidden_parent, stranger_group),
        (my_compound, m, viewer_group),
    ] {
        let id = seed_decomposes_to(&pool, source, target).await;
        sqlx::query(
            "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
             WHERE id = $1",
        )
        .bind(id)
        .bind(owner)
        .execute(&pool)
        .await
        .expect("force decomposes_to edge private");
    }

    async fn kind(pool: &PgPool, agent: Uuid, center: Uuid) -> String {
        let out = claim_compound_neighborhood(
            ViewerExtractor(viewer_for(pool, agent).await),
            State(split_state(pool).await),
            Path(center),
            Query(CompoundNeighborhoodParams { budget: 50 }),
        )
        .await
        .expect("the centre is public, so this must SERVE")
        .0;
        assert_eq!(out.nodes.first().map(|n| n.id), Some(center));
        out.nodes[0].kind.clone()
    }

    assert_eq!(
        kind(&pool, viewer_agent, my_compound).await,
        "compound",
        "CALIBRATION: a child edge private to the viewer's own group makes a compound"
    );
    assert_eq!(
        kind(&pool, viewer_agent, hidden_children).await,
        "standalone",
        "a centre whose only child edge is hidden must be standalone to this viewer"
    );
    assert_eq!(
        kind(&pool, viewer_agent, hidden_parent).await,
        "standalone",
        "a centre whose only parent edge is hidden must be standalone to this viewer"
    );
}

// ── arm 4: the neighborhood expand's EDGE arrays describe the viewer's graph ──
//
// `F-edges-unfiltered`, continued. `nodes` comes from
// `GraphViewRepository::neighborhood_compound_nodes`, which walks only the
// `edges` rows the viewer can read. The three edge arrays beside it must walk
// the SAME edges, or the response describes two graphs: a readable node with
// readable edges served with no edges, which tells the viewer a hidden edge
// exists, or a hidden edge between two readable nodes served outright.
//
// Every claim below is PUBLIC, so the `claims` and membership predicates
// cannot act. Each hidden edge has its own tenancy forced to a stranger's
// group, so only the edge predicate can withhold it, and each arm has a
// calibration edge private to the VIEWER's own group that must be walked.

/// An edge with its own tenancy FORCED to `(visibility, owner)` after the
/// insert (migration 070's trigger stamps it from the endpoints otherwise).
async fn edge_owned(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    visibility: &str,
    owner: Uuid,
) {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', $4)",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("seed edge");
    sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("force edge tenancy");
}

async fn compound_expand(
    pool: &PgPool,
    agent: Uuid,
    neighborhood_id: Uuid,
) -> epigraph_api::routes::graph_neighborhood::CompoundResponse {
    let out = neighborhood_expand(
        ViewerExtractor(viewer_for(pool, agent).await),
        State(split_state(pool).await),
        Path(neighborhood_id),
        Query(NeighborhoodExpandParams {
            budget: 200,
            mode: "compound".to_string(),
        }),
    )
    .await
    .expect("the neighborhood is in the latest run, so this must SERVE")
    .0;
    let NeighborhoodExpandResponse::Compound(compound) = out else {
        panic!("mode=compound must select the compound arm of the untagged enum");
    };
    compound
}

/// `direct_edges` classifies compounds and standalones over the same edges as
/// `nodes`, and does not serve a hidden edge between two served nodes.
///
/// - `a` has a hidden `decomposes_to` parent, `barren` a hidden child outside
///   the neighborhood. `nodes` serves both as standalone, so their public
///   `supports` edges to `x` must be served too. Classified over unfiltered
///   `edges`, neither was in the compound universe and both edges vanished.
/// - `y -> x` is hidden and must be absent; `x -> y` is private to the
///   viewer's group and must be present.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_direct_edges_describe_the_graph_its_nodes_do(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-de-mine").await;
    let (_stranger, stranger_group) = seed_agent_with_group(&pool, "gx-de-theirs").await;
    let world = world_group(&pool).await;

    let a = seed_public_claim(&pool, viewer_agent, "gx de: atom with a hidden parent").await;
    let p = seed_public_claim(&pool, viewer_agent, "gx de: the hidden parent").await;
    let barren = seed_public_claim(&pool, viewer_agent, "gx de: member with a hidden child").await;
    let z = seed_public_claim(&pool, viewer_agent, "gx de: the hidden child").await;
    let x = seed_public_claim(&pool, viewer_agent, "gx de: standalone x").await;
    let y = seed_public_claim(&pool, viewer_agent, "gx de: standalone y").await;

    edge_owned(&pool, p, a, "decomposes_to", "group", stranger_group).await;
    edge_owned(&pool, barren, z, "decomposes_to", "group", stranger_group).await;
    edge_owned(&pool, a, x, "supports", "public", world).await;
    edge_owned(&pool, barren, x, "supports", "public", world).await;
    edge_owned(&pool, y, x, "contradicts", "group", stranger_group).await;
    edge_owned(&pool, x, y, "supports", "group", viewer_group).await;

    let run = seed_run(&pool, 4).await;
    for member in [a, barren, x, y] {
        join_neighborhood(&pool, &run, member).await;
    }

    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    let kinds: Vec<(Uuid, &str)> = out.nodes.iter().map(|n| (n.id, n.kind.as_str())).collect();
    for member in [a, barren, x, y] {
        assert!(
            kinds.contains(&(member, "standalone")),
            "CALIBRATION: every member is served as standalone to this viewer \
             ({member} missing); got {kinds:?}"
        );
    }
    let direct: Vec<(Uuid, Uuid, &str)> = out
        .direct_edges
        .iter()
        .map(|e| (e.source, e.target, e.relationship.as_str()))
        .collect();

    assert!(
        direct.contains(&(x, y, "supports")),
        "CALIBRATION: an edge private to the viewer's own group between two served \
         nodes must be served; got {direct:?}"
    );
    assert!(
        direct.contains(&(a, x, "supports")),
        "a public edge from an atom whose only parent edge is hidden must be served: \
         `nodes` serves the atom as standalone, and dropping its edges tells the \
         viewer a hidden parent exists; got {direct:?}"
    );
    assert!(
        direct.contains(&(barren, x, "supports")),
        "a public edge from a member whose only child edge is hidden must be served; \
         got {direct:?}"
    );
    assert!(
        !direct.contains(&(y, x, "contradicts")),
        "an edge only another group can read must not be served, even between two \
         served nodes; got {direct:?}"
    );
    assert_eq!(
        direct.len(),
        3,
        "exactly the three readable edges; got {direct:?}"
    );
}

/// A readable member is served as standalone when the claim at the other end of
/// its readable `decomposes_to` edge is not readable, and `direct_edges` keeps
/// that member's edges. `child` has an unreadable parent, `parent` an unreadable
/// child; every edge is public, so only the claim predicate can act.
///
/// `mine` (its parent private to the viewer's own group) is the calibration
/// partner: it is served through its compound, not as standalone.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_serves_a_member_whose_parent_claim_is_unreadable(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-up-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-up-theirs").await;
    let world = world_group(&pool).await;

    let child = seed_public_claim(&pool, viewer_agent, "gx up: member, unreadable parent").await;
    let p = seed_group_claim(&pool, stranger, stranger_group, "gx up: the parent").await;
    let parent = seed_public_claim(&pool, viewer_agent, "gx up: member, unreadable child").await;
    let z = seed_group_claim(&pool, stranger, stranger_group, "gx up: the child").await;
    let mine = seed_public_claim(&pool, viewer_agent, "gx up: member, readable parent").await;
    let q = seed_group_claim(&pool, viewer_agent, viewer_group, "gx up: own parent").await;
    for (source, target, relationship) in [
        (p, child, "decomposes_to"),
        (parent, z, "decomposes_to"),
        (q, mine, "decomposes_to"),
        (child, parent, "supports"),
    ] {
        edge_owned(&pool, source, target, relationship, "public", world).await;
    }

    // Alone in its neighbourhood: the whole answer is that one node.
    let run = seed_run(&pool, 1).await;
    join_neighborhood(&pool, &run, child).await;
    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    let nodes: Vec<(Uuid, &str)> = out.nodes.iter().map(|n| (n.id, n.kind.as_str())).collect();
    assert_eq!(nodes, vec![(child, "standalone")]);

    for member in [parent, mine] {
        join_neighborhood(&pool, &run, member).await;
    }
    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    let nodes: std::collections::BTreeSet<(Uuid, &str)> =
        out.nodes.iter().map(|n| (n.id, n.kind.as_str())).collect();
    assert_eq!(
        nodes,
        [
            (child, "standalone"),
            (parent, "standalone"),
            (q, "compound")
        ]
        .into_iter()
        .collect()
    );
    let direct: Vec<(Uuid, Uuid, &str)> = out
        .direct_edges
        .iter()
        .map(|e| (e.source, e.target, e.relationship.as_str()))
        .collect();
    assert_eq!(direct, vec![(child, parent, "supports")]);
}

/// A member with a readable child is served as a compound when that child is
/// outside the neighbourhood too, with an `atom_count` of 0, and the edge
/// arrays know it as one: a direct edge to it, and a `shared_ancestor` link
/// with another such member.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_serves_a_member_whose_children_are_outside(pool: PgPool) {
    let (viewer_agent, _) = seed_agent_with_group(&pool, "gx-out-mine").await;
    let world = world_group(&pool).await;
    let mut ids = Vec::new();
    for label in ["m1", "c1", "m2", "c2", "y", "g"] {
        ids.push(seed_public_claim(&pool, viewer_agent, &format!("gx out: {label}")).await);
    }
    let [m1, c1, m2, c2, y, g] = ids[..] else {
        unreachable!("six claims")
    };
    for (source, target, relationship) in [
        (m1, c1, "decomposes_to"),
        (m2, c2, "decomposes_to"),
        (m1, y, "supports"),
    ] {
        edge_owned(&pool, source, target, relationship, "public", world).await;
    }
    let run = seed_run(&pool, 1).await;
    let nodes = |out: &epigraph_api::routes::graph_neighborhood::CompoundResponse| {
        out.nodes
            .iter()
            .map(|n| (n.id, n.kind.clone(), n.atom_count))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let compound = |id: Uuid, atoms: i32| (id, "compound".to_string(), atoms);

    // Alone in its neighbourhood: the whole answer is that one node.
    join_neighborhood(&pool, &run, m1).await;
    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    assert_eq!(nodes(&out), [compound(m1, 0)].into());

    for member in [m2, y] {
        join_neighborhood(&pool, &run, member).await;
    }
    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    let standalone = (y, "standalone".to_string(), 0);
    assert_eq!(
        nodes(&out),
        [compound(m1, 0), compound(m2, 0), standalone.clone()].into()
    );
    let direct: Vec<(Uuid, Uuid)> = out
        .direct_edges
        .iter()
        .map(|e| (e.source, e.target))
        .collect();
    assert_eq!(direct, vec![(m1, y)]);
    assert!(out.structural_edges.is_empty());

    // A common parent is served over its two members, which stay compounds.
    for member in [m1, m2] {
        edge_owned(&pool, g, member, "decomposes_to", "public", world).await;
    }
    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    assert_eq!(
        nodes(&out),
        [compound(m1, 0), compound(m2, 0), compound(g, 2), standalone].into()
    );
    let structural: Vec<(Uuid, Uuid, &str, i32)> = out
        .structural_edges
        .iter()
        .map(|e| (e.source, e.target, e.kind.as_str(), e.atom_count))
        .collect();
    assert_eq!(
        structural,
        vec![(m1.min(m2), m1.max(m2), "shared_ancestor", 1)]
    );
}

/// A member whose only `decomposes_to` edge is retired is served: as itself when
/// the edge is to a child, as itself or through the parent when it is to one.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_serves_a_member_whose_only_decomposition_is_retired(pool: PgPool) {
    let (viewer_agent, _) = seed_agent_with_group(&pool, "gx-ret-mine").await;
    let world = world_group(&pool).await;
    for member_is_parent in [true, false] {
        let member = seed_public_claim(
            &pool,
            viewer_agent,
            &format!("gx ret: member {member_is_parent}"),
        )
        .await;
        let other = seed_public_claim(
            &pool,
            viewer_agent,
            &format!("gx ret: other {member_is_parent}"),
        )
        .await;
        let (source, target) = if member_is_parent {
            (member, other)
        } else {
            (other, member)
        };
        edge_owned(&pool, source, target, "decomposes_to", "public", world).await;
        let retired = sqlx::query(
            "UPDATE edges SET valid_to = now() - interval '1 day' \
             WHERE source_id = $1 AND target_id = $2",
        )
        .bind(source)
        .bind(target)
        .execute(&pool)
        .await
        .expect("retire edge");
        assert_eq!(retired.rows_affected(), 1);

        let run = seed_run(&pool, 1).await;
        join_neighborhood(&pool, &run, member).await;
        let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
        assert!(
            out.nodes
                .iter()
                .any(|n| n.id == member || (!member_is_parent && n.id == other)),
            "member_is_parent: {member_is_parent}"
        );
    }
}

/// `induced_edges` and `structural_edges` aggregate only edges the viewer can
/// read.
///
/// `c1` and `c2` are compounds through public `decomposes_to` edges onto the
/// members `a1` and `a2`.
///
/// - induced: `a1 -> a2` is hidden and `a2 -> a1` is the viewer's own, so
///   `c2 -> c1` is induced and `c1 -> c2` is not. `a2 -> a1` also projects
///   onto `c4` (the viewer's edge) but not onto `c3` (a hidden parent edge).
/// - shared_atom: `c3` (a compound through its public edge onto `a3`) parents
///   `a1` through a HIDDEN edge, and `c4` (through `a4`) through the VIEWER's
///   own, so `(c1, c4)` share an atom and `(c1, c3)` do not.
/// - shared_ancestor: `c1` and `c2` have four common parents. `g` reaches `c1`
///   through a hidden edge and `c2` through a public one, `g2` the other way
///   round, so each side's edge predicate is needed whichever compound sorts
///   first; `k` reaches both through public edges, but `k`'s own claim is
///   private to the stranger; `h` reaches both through the viewer's own edges.
///   The ancestor count is 1.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_induced_and_structural_edges_walk_only_readable_edges(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-ie-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "gx-ie-theirs").await;
    let world = world_group(&pool).await;

    let mut public = Vec::new();
    for label in [
        "c1", "c2", "c3", "c4", "a1", "a2", "a3", "a4", "g", "g2", "h",
    ] {
        public.push(seed_public_claim(&pool, viewer_agent, &format!("gx ie: {label}")).await);
    }
    let [c1, c2, c3, c4, a1, a2, a3, a4, g, g2, h]: [Uuid; 11] =
        public.try_into().expect("eleven public claims");
    let k = seed_group_claim(&pool, stranger, stranger_group, "gx ie: their ancestor").await;

    for (compound, atom) in [(c1, a1), (c2, a2), (c3, a3), (c4, a4)] {
        edge_owned(&pool, compound, atom, "decomposes_to", "public", world).await;
    }
    edge_owned(&pool, a1, a2, "supports", "group", stranger_group).await;
    edge_owned(&pool, a2, a1, "supports", "group", viewer_group).await;
    edge_owned(&pool, c3, a1, "decomposes_to", "group", stranger_group).await;
    edge_owned(&pool, c4, a1, "decomposes_to", "group", viewer_group).await;
    edge_owned(&pool, g, c1, "decomposes_to", "group", stranger_group).await;
    edge_owned(&pool, g, c2, "decomposes_to", "public", world).await;
    edge_owned(&pool, g2, c1, "decomposes_to", "public", world).await;
    edge_owned(&pool, g2, c2, "decomposes_to", "group", stranger_group).await;
    for compound in [c1, c2] {
        edge_owned(&pool, k, compound, "decomposes_to", "public", world).await;
        edge_owned(&pool, h, compound, "decomposes_to", "group", viewer_group).await;
    }

    let run = seed_run(&pool, 4).await;
    for member in [a1, a2, a3, a4] {
        join_neighborhood(&pool, &run, member).await;
    }

    let out = compound_expand(&pool, viewer_agent, run.neighborhood_id).await;
    let compounds: Vec<Uuid> = out
        .nodes
        .iter()
        .filter(|n| n.kind == "compound")
        .map(|n| n.id)
        .collect();
    for c in [c1, c2, c3, c4] {
        assert!(
            compounds.contains(&c),
            "CALIBRATION: {c} is a compound through a readable edge; got {compounds:?}"
        );
    }

    let induced: Vec<(Uuid, Uuid, i32)> = out
        .induced_edges
        .iter()
        .map(|e| (e.source, e.target, e.atom_edge_count))
        .collect();
    assert!(
        induced.contains(&(c2, c1, 1)),
        "CALIBRATION: an atom edge private to the viewer's own group induces a \
         compound edge; got {induced:?}"
    );
    assert!(
        !induced.iter().any(|(s, t, _)| (*s, *t) == (c1, c2)),
        "an atom edge only another group can read must not induce a compound edge; \
         got {induced:?}"
    );
    assert!(
        induced.contains(&(c2, c4, 1)),
        "CALIBRATION: an atom projects onto a parent reached through the viewer's own \
         edge; got {induced:?}"
    );
    assert!(
        !induced.iter().any(|(s, t, _)| (*s, *t) == (c2, c3)),
        "an atom must not project onto a parent reached only through a hidden edge; \
         got {induced:?}"
    );

    let pair = |s: Uuid, t: Uuid| (s.min(t), s.max(t));
    let structural: Vec<((Uuid, Uuid), &str, i32)> = out
        .structural_edges
        .iter()
        .map(|e| ((e.source, e.target), e.kind.as_str(), e.atom_count))
        .collect();
    assert!(
        structural.contains(&(pair(c1, c4), "shared_atom", 1)),
        "CALIBRATION: compounds sharing an atom through the viewer's own edge are \
         structurally linked; got {structural:?}"
    );
    assert!(
        !structural
            .iter()
            .any(|(p, kind, _)| *p == pair(c1, c3) && *kind == "shared_atom"),
        "compounds sharing an atom only through a hidden edge must not be linked; \
         got {structural:?}"
    );
    assert!(
        structural.contains(&(pair(c1, c2), "shared_ancestor", 1)),
        "the shared-ancestor count must count only the ancestor the viewer can read \
         through edges it can read (4 before: two hidden-edge ancestors and an \
         unreadable ancestor were counted); got {structural:?}"
    );
}

/// Atomic mode's `edges` walk only the edges the viewer can read.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_atomic_edges_walk_only_readable_edges(pool: PgPool) {
    let (viewer_agent, viewer_group) = seed_agent_with_group(&pool, "gx-ae-mine").await;
    let (_stranger, stranger_group) = seed_agent_with_group(&pool, "gx-ae-theirs").await;

    let x = seed_public_claim(&pool, viewer_agent, "gx ae: x").await;
    let y = seed_public_claim(&pool, viewer_agent, "gx ae: y").await;
    edge_owned(&pool, x, y, "supports", "group", stranger_group).await;
    edge_owned(&pool, y, x, "supports", "group", viewer_group).await;

    let run = seed_run(&pool, 2).await;
    join_neighborhood(&pool, &run, x).await;
    join_neighborhood(&pool, &run, y).await;

    let out = neighborhood_expand(
        ViewerExtractor(viewer_for(&pool, viewer_agent).await),
        State(split_state(&pool).await),
        Path(run.neighborhood_id),
        Query(NeighborhoodExpandParams {
            budget: 200,
            mode: "atomic".to_string(),
        }),
    )
    .await
    .expect("atomic mode must SERVE the neighborhood")
    .0;
    let NeighborhoodExpandResponse::Atomic(atomic) = out else {
        panic!("mode=atomic must select the atomic arm of the untagged enum");
    };
    let edges: Vec<(Uuid, Uuid)> = atomic.edges.iter().map(|e| (e.source, e.target)).collect();
    assert_eq!(
        edges,
        vec![(y, x)],
        "exactly the edge private to the viewer's own group; the edge only another \
         group can read must be absent"
    );
}
