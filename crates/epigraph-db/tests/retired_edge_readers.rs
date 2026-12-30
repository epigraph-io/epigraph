//! Readers of claim-to-claim edges that report an edge as live must skip one
//! retired through `valid_to` (`epigraph_db::repos::edge::EDGE_IN_FORCE`).
//!
//! Each test seeds a live edge, an edge whose `valid_to` has passed, and an
//! edge whose `valid_to` is still ahead. The live and the scheduled edge must
//! be read and the retired one must not, so neither "no check", "drops every
//! edge" nor a bare `valid_to IS NULL` passes.

mod viewer_fixture;

use epigraph_db::repos::decomposition_priority::{
    DecompositionPriorityRepository, UndecomposedOrder,
};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AgentProfileRepository, AlternativeSetRepository, AnalysisRepository,
    BehavioralExecutionRepository, BehavioralExecutionRow, CandidateKind, CandidateStateRepository,
    ClaimRepository, EdgeRepository, EmbeddingSeedScope, EvidenceRepository, ExperimentRepository,
    FactorRepository, GqlColumn, GqlCondition, GqlDirection, GqlNodeTable, GqlOp, GqlValue,
    GqlWalk, GraphViewRepository, HypothesisRepository, LineageRepository, MatchCandidateRepo,
    MethodRepository, PaperRepository, ProvenanceChainRepository, WorkflowRepository,
};
use sqlx::PgPool;
use std::collections::{BTreeSet, HashSet};
use uuid::Uuid;
use viewer_fixture::{public_viewer, seed_agent_with_group, seed_public_claim};

const LIVE: Option<&str> = None;
const RETIRED: Option<&str> = Some("-1 second");
const SCHEDULED: Option<&str> = Some("1 hour");

async fn agent(pool: &PgPool) -> Uuid {
    seed_agent_with_group(pool, "retired-edge").await.0
}

/// `source --relationship--> target`, with `valid_to = now() + offset`.
async fn edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    offset: Option<&str>,
) -> Uuid {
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
    set_valid_to(pool, id, offset).await;
    id
}

async fn set_valid_to(pool: &PgPool, edge: Uuid, offset: Option<&str>) {
    let done = sqlx::query("UPDATE edges SET valid_to = now() + $2::interval WHERE id = $1")
        .bind(edge)
        .bind(offset)
        .execute(pool)
        .await
        .expect("set valid_to");
    assert_eq!(done.rows_affected(), 1, "fixture: the edge exists");
}

/// A centre claim, and one neighbour per edge state, joined to it by
/// `relationship`; `outgoing` says which end the centre is.
struct Star {
    centre: Uuid,
    live: Uuid,
    retired: Uuid,
    scheduled: Uuid,
}

impl Star {
    async fn seed(pool: &PgPool, relationship: &str, outgoing: bool) -> Self {
        let agent = agent(pool).await;
        let centre = seed_public_claim(pool, agent, "centre").await;
        let mut far = Vec::new();
        for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
            let claim = seed_public_claim(pool, agent, name).await;
            let (s, t) = if outgoing {
                (centre, claim)
            } else {
                (claim, centre)
            };
            edge(pool, s, t, relationship, offset).await;
            far.push(claim);
        }
        Self {
            centre,
            live: far[0],
            retired: far[1],
            scheduled: far[2],
        }
    }

    fn in_force(&self) -> BTreeSet<Uuid> {
        BTreeSet::from([self.live, self.scheduled])
    }

    fn all(&self) -> [Uuid; 4] {
        [self.centre, self.live, self.retired, self.scheduled]
    }
}

/// `in_epistemic_degree_batch` feeds the graph-expansion rerank: a retired
/// edge must not raise its target's rank.
#[sqlx::test(migrations = "../../migrations")]
async fn epistemic_degree_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", false).await;
    let viewer = public_viewer(&pool).await;
    let degrees = ClaimRepository::in_epistemic_degree_batch(&pool, &viewer, &[star.centre])
        .await
        .expect("in_epistemic_degree_batch");
    assert_eq!(degrees.get(&star.centre), Some(&2));
}

#[sqlx::test(migrations = "../../migrations")]
async fn semantic_neighbors_skip_a_retired_edge(pool: PgPool) {
    let probe = format!("[{}]", vec!["0.2"; 1536].join(","));
    let viewer = public_viewer(&pool).await;
    for outgoing in [true, false] {
        let star = Star::seed(&pool, "supports", outgoing).await;
        for id in star.all() {
            viewer_fixture::set_claim_embedding(&pool, id, &probe).await;
        }
        let rows = ClaimRepository::semantic_graph_neighbors(
            &pool,
            &viewer,
            "embedding",
            &probe,
            &[star.centre],
        )
        .await
        .expect("semantic_graph_neighbors");
        let got: BTreeSet<Uuid> = rows.iter().map(|r| r.neighbor_id).collect();
        assert_eq!(got, star.in_force(), "outgoing={outgoing}");
    }
}

/// The walk behind `POST /api/v1/graph/compose` does not cross a retired edge,
/// so a claim reachable only through one is outside the neighbourhood.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhood_walk_does_not_cross_a_retired_edge(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for outgoing in [true, false] {
        let star = Star::seed(&pool, "contradicts", outgoing).await;
        let ids = GraphViewRepository::claim_neighborhood_ids(&pool, &viewer, star.centre, 2)
            .await
            .expect("claim_neighborhood_ids");
        let mut want = star.in_force();
        want.insert(star.centre);
        assert_eq!(
            ids.into_iter().collect::<BTreeSet<_>>(),
            want,
            "outgoing={outgoing}"
        );
    }
}

/// Both statements of `claim_edges_for_reasoning`: the id-scoped one and the
/// unscoped one.
#[sqlx::test(migrations = "../../migrations")]
async fn reasoning_edges_skip_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", false).await;
    let viewer = public_viewer(&pool).await;
    let ids = star.all();
    for among in [Some(&ids[..]), None] {
        let rows = EdgeRepository::claim_edges_for_reasoning(&pool, &viewer, among, None)
            .await
            .expect("claim_edges_for_reasoning");
        let got: BTreeSet<Uuid> = rows.iter().map(|r| r.0).collect();
        assert_eq!(got, star.in_force(), "scoped={}", among.is_some());
    }
}

/// Retiring a cross-source match closes its edge; the match must then leave
/// the list `find_cross_source_matches` serves.
#[sqlx::test(migrations = "../../migrations")]
async fn cross_source_matches_skip_a_retired_edge(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for (relationship, outgoing) in [("CORROBORATES", true), ("corroborates", false)] {
        let star = Star::seed(&pool, relationship, outgoing).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let rows =
            MatchCandidateRepo::corroborates_edges_for_claim_conn(&mut conn, &viewer, star.centre)
                .await
                .expect("corroborates_edges_for_claim_conn");
        let got: BTreeSet<Uuid> = rows
            .iter()
            .map(|(_, s, t, _)| if outgoing { *t } else { *s })
            .collect();
        assert_eq!(got, star.in_force(), "{relationship}");
    }
}

/// An edge in force can still lead to a claim that is no longer current; the
/// match list leaves that claim out, in either direction.
#[sqlx::test(migrations = "../../migrations")]
async fn cross_source_matches_skip_a_claim_that_is_not_current(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for (relationship, outgoing) in [("CORROBORATES", true), ("corroborates", false)] {
        let star = Star::seed(&pool, relationship, outgoing).await;
        retire_claim(&pool, star.live).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let rows =
            MatchCandidateRepo::corroborates_edges_for_claim_conn(&mut conn, &viewer, star.centre)
                .await
                .expect("corroborates_edges_for_claim_conn");
        let got: BTreeSet<Uuid> = rows
            .iter()
            .map(|(_, s, t, _)| if outgoing { *t } else { *s })
            .collect();
        assert_eq!(got, BTreeSet::from([star.scheduled]), "{relationship}");
    }
}

async fn retire_claim(pool: &PgPool, claim: Uuid) {
    let done = sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("retire the claim");
    assert_eq!(done.rows_affected(), 1);
}

/// A run whose centre sits in one group and whose three neighbours sit in
/// another, in both the cluster and the neighbourhood membership tables.
struct Views {
    run: Uuid,
    near: Uuid,
    far: Uuid,
}

async fn two_groups(pool: &PgPool, star: &Star) -> Views {
    let (run, theme) = (Uuid::new_v4(), Uuid::new_v4());
    let (near, far) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO claim_themes (id, label) VALUES ($1, 'retired-edge')")
        .bind(theme)
        .execute(pool)
        .await
        .expect("seed theme");
    sqlx::query("INSERT INTO graph_cluster_runs (run_id, cluster_count) VALUES ($1, 2)")
        .bind(run)
        .execute(pool)
        .await
        .expect("seed run");
    for group in [near, far] {
        sqlx::query("INSERT INTO graph_clusters (id, run_id, label, size) VALUES ($1, $2, 'c', 1)")
            .bind(group)
            .bind(run)
            .execute(pool)
            .await
            .expect("seed cluster");
        sqlx::query(
            "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size) \
             VALUES ($1, $2, $3, 'n', 1)",
        )
        .bind(group)
        .bind(run)
        .bind(theme)
        .execute(pool)
        .await
        .expect("seed neighborhood");
    }
    for claim in star.all() {
        let group = if claim == star.centre { near } else { far };
        join(pool, run, claim, group).await;
    }
    Views { run, near, far }
}

async fn join(pool: &PgPool, run: Uuid, claim: Uuid, group: Uuid) {
    for sql in [
        "INSERT INTO claim_cluster_membership (run_id, claim_id, cluster_id) VALUES ($1, $2, $3)",
        "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
         VALUES ($1, $2, $3)",
    ] {
        sqlx::query(sql)
            .bind(run)
            .bind(claim)
            .bind(group)
            .execute(pool)
            .await
            .expect("seed membership");
    }
}

/// Put every member of `views` into its `near` neighbourhood.
async fn one_neighborhood(pool: &PgPool, views: &Views) {
    sqlx::query("UPDATE claim_neighborhood_membership SET neighborhood_id = $1 WHERE run_id = $2")
        .bind(views.near)
        .bind(views.run)
        .execute(pool)
        .await
        .expect("move every claim into one neighbourhood");
}

/// The clustering job counts only edges in force, and the overview promises
/// the weights the job stored.
#[sqlx::test(migrations = "../../migrations")]
async fn cluster_overview_weight_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    let viewer = public_viewer(&pool).await;
    let edges = GraphViewRepository::cluster_overview_edges(
        &pool,
        &viewer,
        views.run,
        &["supports"],
        None,
        None,
    )
    .await
    .expect("cluster_overview_edges");
    let weights: Vec<i32> = edges.iter().map(|e| e.weight).collect();
    assert_eq!(weights, vec![2]);
}

/// The weight equals the sum over the two edges in force: the same reader over
/// the same graph with the retired edge removed.
#[sqlx::test(migrations = "../../migrations")]
async fn theme_neighborhood_weight_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    let viewer = public_viewer(&pool).await;
    let strength: f64 =
        sqlx::query_scalar("SELECT forward_strength::float8 FROM edge_to_factor_type('supports')")
            .fetch_one(&pool)
            .await
            .expect("forward strength");
    assert!(strength > 0.0, "fixture: supports has a weight");
    let edges = GraphViewRepository::theme_neighborhood_edges(
        &pool,
        &viewer,
        views.run,
        &[views.near, views.far],
    )
    .await
    .expect("theme_neighborhood_edges");
    assert_eq!(edges.len(), 1);
    assert!(
        (edges[0].weight - 2.0 * strength).abs() < 1e-9,
        "two edges in force weigh {}, got {}",
        2.0 * strength,
        edges[0].weight
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn cluster_node_edges_skip_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let viewer = public_viewer(&pool).await;
    let rows = GraphViewRepository::cluster_node_edges(&pool, &viewer, &star.all(), None)
        .await
        .expect("cluster_node_edges");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.target_id).collect();
    assert_eq!(got, star.in_force());
}

/// Cluster nodes are ranked by degree under a budget: the centre's one edge in
/// force beats a claim whose two edges are both retired.
#[sqlx::test(migrations = "../../migrations")]
async fn cluster_node_rank_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    // `far` holds the three neighbours. Give the retired one a second retired
    // edge: 2 edges ever, 0 in force, against 1 in force for the others.
    edge(&pool, star.retired, star.centre, "supports", RETIRED).await;
    // Belief breaks a degree tie, so an equal degree would seat it too.
    sqlx::query("UPDATE claims SET pignistic_prob = 0.9 WHERE id = $1")
        .bind(star.retired)
        .execute(&pool)
        .await
        .expect("prefer the retired claim on a tie");
    let viewer = public_viewer(&pool).await;
    let relationships = ["supports".to_string()];
    let nodes = GraphViewRepository::expand_cluster_nodes(
        &pool,
        &viewer,
        views.far,
        views.run,
        &relationships,
        2,
    )
    .await
    .expect("expand_cluster_nodes");
    let got: BTreeSet<Uuid> = nodes.iter().map(|n| n.id).collect();
    assert_eq!(
        got,
        star.in_force(),
        "the budget of 2 goes to the linked claims"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn atomic_expansion_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    one_neighborhood(&pool, &views).await;
    let viewer = public_viewer(&pool).await;
    let rows = GraphViewRepository::neighborhood_atomic_edges(&pool, &viewer, views.near)
        .await
        .expect("neighborhood_atomic_edges");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.target_id).collect();
    assert_eq!(got, star.in_force());
}

/// Compound mode, over members with no decomposition: each stands for itself.
#[sqlx::test(migrations = "../../migrations")]
async fn direct_compound_edge_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    one_neighborhood(&pool, &views).await;
    let viewer = public_viewer(&pool).await;
    let rows = GraphViewRepository::neighborhood_direct_edges(&pool, &viewer, views.near)
        .await
        .expect("neighborhood_direct_edges");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.target_id).collect();
    assert_eq!(got, star.in_force());
}

/// Compound mode, over atoms that have parents: the edge between the two
/// parents aggregates the atom edges in force.
#[sqlx::test(migrations = "../../migrations")]
async fn induced_compound_edge_skips_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    one_neighborhood(&pool, &views).await;
    let agent = agent(&pool).await;
    let parent = seed_public_claim(&pool, agent, "parent of the centre").await;
    let other = seed_public_claim(&pool, agent, "parent of the neighbours").await;
    for claim in star.all() {
        let compound = if claim == star.centre { parent } else { other };
        edge(&pool, compound, claim, "decomposes_to", LIVE).await;
    }
    let viewer = public_viewer(&pool).await;
    let rows = GraphViewRepository::neighborhood_induced_edges(&pool, &viewer, views.near)
        .await
        .expect("neighborhood_induced_edges");
    let got: Vec<_> = rows
        .iter()
        .map(|r| (r.source, r.target, r.atom_edge_count))
        .collect();
    assert_eq!(got, vec![(parent, other, 2)]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighbors_skip_a_retired_edge(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for outgoing in [true, false] {
        let star = Star::seed(&pool, "supports", outgoing).await;
        let rows = GraphViewRepository::compound_neighbors(&pool, &viewer, star.centre, 10)
            .await
            .expect("compound_neighbors");
        let got: BTreeSet<Uuid> = rows.iter().map(|r| r.id).collect();
        assert_eq!(got, star.in_force(), "outgoing={outgoing}");
    }
}

/// A pair is suggested only while BOTH supports and the contradiction between
/// them are in force. Each of the three edges is retired on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn alternative_pair_needs_all_three_edges_in_force(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let target = seed_public_claim(&pool, agent, "target").await;
    let one = seed_public_claim(&pool, agent, "one").await;
    let two = seed_public_claim(&pool, agent, "two").await;
    let edges = [
        edge(&pool, one, target, "supports", LIVE).await,
        edge(&pool, two, target, "supports", LIVE).await,
        edge(&pool, one, two, "contradicts", LIVE).await,
    ];
    for (which, id) in edges.into_iter().enumerate() {
        for (offset, want) in [(LIVE, 1), (SCHEDULED, 1), (RETIRED, 0)] {
            set_valid_to(&pool, id, offset).await;
            assert_eq!(
                suggested(&pool, &viewer, target).await,
                want,
                "edge {which} with valid_to {offset:?}"
            );
        }
        set_valid_to(&pool, id, LIVE).await;
    }
}

/// Each of the three claims of a suggested pair must be current: either rival,
/// and the claim they both support.
#[sqlx::test(migrations = "../../migrations")]
async fn alternative_pairs_skip_a_claim_that_is_not_current(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let agent = agent(&pool).await;
    for which in 0..3 {
        let mut claims = Vec::new();
        for what in ["rival one", "rival two", "supported"] {
            claims.push(seed_public_claim(&pool, agent, &format!("{what} {which}")).await);
        }
        let (one, two, target) = (claims[0], claims[1], claims[2]);
        edge(&pool, one, target, "supports", LIVE).await;
        edge(&pool, two, target, "supports", LIVE).await;
        edge(&pool, one, two, "contradicts", LIVE).await;
        assert_eq!(
            suggested(&pool, &viewer, target).await,
            1,
            "CONTROL {which}"
        );
        retire_claim(&pool, claims[which]).await;
        assert_eq!(suggested(&pool, &viewer, target).await, 0, "claim {which}");
    }
}

async fn suggested(pool: &PgPool, viewer: &Viewer, target: Uuid) -> usize {
    AlternativeSetRepository::scan_candidates(pool, viewer, Some(target), 0.0, false, false)
        .await
        .expect("scan_candidates")
        .len()
}

/// The graph expansion behind `recall_with_context` crosses only edges in
/// force: neither the claim behind a retired edge nor one reached through it
/// joins the page.
#[sqlx::test(migrations = "../../migrations")]
async fn graph_expansion_does_not_cross_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let agent = agent(&pool).await;
    let behind = seed_public_claim(&pool, agent, "behind the retired edge").await;
    edge(&pool, star.retired, behind, "supports", LIVE).await;
    let viewer = public_viewer(&pool).await;
    for depth in [1, 2] {
        let hits =
            ClaimRepository::graph_expand_seeds_since(&pool, &viewer, &[star.centre], depth, None)
                .await
                .expect("graph_expand_seeds_since");
        let got: BTreeSet<Uuid> = hits.iter().map(|h| h.claim_id).collect();
        assert_eq!(got, star.in_force(), "depth {depth}");
    }
}

/// The row carries no `valid_to`, so a fact whose only row is retired is left
/// out of a subgraph rather than drawn as live.
#[sqlx::test(migrations = "../../migrations")]
async fn subgraph_edges_skip_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let viewer = public_viewer(&pool).await;
    let rows = GraphViewRepository::subgraph_edges(&pool, &viewer, &star.all())
        .await
        .expect("subgraph_edges");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.target_id).collect();
    assert_eq!(got, star.in_force());
}

/// The walk of `POST /api/v1/graph/query`, in each direction it can take.
#[sqlx::test(migrations = "../../migrations")]
async fn graph_query_walk_does_not_cross_a_retired_edge(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for (outgoing, direction) in [
        (true, GqlDirection::Outgoing),
        (false, GqlDirection::Incoming),
        (true, GqlDirection::Any),
        (false, GqlDirection::Any),
    ] {
        let star = Star::seed(&pool, "supports", outgoing).await;
        let tag = star.centre.simple().to_string();
        sqlx::query(
            "UPDATE claims SET properties = jsonb_build_object('tag', $2::text) WHERE id = $1",
        )
        .bind(star.centre)
        .bind(&tag)
        .execute(&pool)
        .await
        .expect("tag the centre");
        let ids = GraphViewRepository::graph_query_node_ids(
            &pool,
            &viewer,
            GqlNodeTable::Claims,
            &[GqlCondition {
                column: GqlColumn::Property("tag".to_string()),
                op: GqlOp::Eq,
                value: GqlValue::Text(tag),
            }],
            10,
            Some(GqlWalk {
                relationship: Some("supports"),
                direction,
                min_hops: 1,
                max_hops: 1,
            }),
        )
        .await
        .expect("graph_query_node_ids");
        assert_eq!(
            ids.into_iter().collect::<BTreeSet<_>>(),
            star.in_force(),
            "outgoing={outgoing} {direction:?}"
        );
    }
}

/// `GET /api/v1/graph/edges` and `/graph/full` draw what `list_all` returns.
#[sqlx::test(migrations = "../../migrations")]
async fn whole_graph_edges_skip_a_retired_edge(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let viewer = public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let rows = EdgeRepository::list_all(&mut conn, &viewer, 1000)
        .await
        .expect("list_all");
    let got: BTreeSet<Uuid> = rows
        .iter()
        .filter(|r| r.source_id == star.centre)
        .map(|r| r.target_id)
        .collect();
    assert_eq!(got, star.in_force());
}

/// `edge_count` is served by `GET /api/v1/query/rag` and raises the hit's
/// `hybrid_score`.
#[sqlx::test(migrations = "../../migrations")]
async fn rag_edge_count_skips_a_retired_edge(pool: PgPool) {
    let probe = format!("[{}]", vec!["0.2"; 1536].join(","));
    let viewer = public_viewer(&pool).await;
    for outgoing in [true, false] {
        let star = Star::seed(&pool, "supports", outgoing).await;
        viewer_fixture::set_claim_embedding(&pool, star.centre, &probe).await;
        let hits = ClaimRepository::rag_hybrid_context(&pool, &viewer, &probe, 0.0, None, 10)
            .await
            .expect("rag_hybrid_context");
        let hit = hits
            .iter()
            .find(|h| h.claim_id == star.centre)
            .expect("the centre is a hit");
        assert_eq!(hit.edge_count, 2, "outgoing={outgoing}");
    }
}

/// The same count ranks workflows, on the semantic path and on the text one.
#[sqlx::test(migrations = "../../migrations")]
async fn workflow_edge_count_skips_a_retired_edge(pool: PgPool) {
    let probe = vec![0.2_f32; 1536];
    let literal = format!("[{}]", vec!["0.2"; 1536].join(","));
    let viewer = public_viewer(&pool).await;
    for outgoing in [true, false] {
        let star = Star::seed(&pool, "supports", outgoing).await;
        viewer_fixture::set_claim_embedding(&pool, star.centre, &literal).await;
        sqlx::query("UPDATE claims SET labels = ARRAY['workflow'] WHERE id = $1")
            .bind(star.centre)
            .execute(&pool)
            .await
            .expect("label the workflow");
        let semantic = WorkflowRepository::find_by_embedding(&pool, &viewer, &probe, 0.0, 10)
            .await
            .expect("find_by_embedding");
        let text = WorkflowRepository::find_by_text(&pool, &viewer, "centre", 0.0, 10)
            .await
            .expect("find_by_text");
        for (path, hits) in [("embedding", semantic), ("text", text)] {
            let hit = hits
                .iter()
                .find(|h| h.claim_id == star.centre)
                .expect("the centre is a hit");
            assert_eq!(hit.edge_count, 2, "{path}, outgoing={outgoing}");
        }
    }
}

/// `source --relationship--> target` between any two entity types.
async fn typed_edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
    offset: Option<&str>,
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("seed typed edge");
    set_valid_to(pool, id, offset).await;
    id
}

/// A claim whose only grounding link is retired is not grounded, for the
/// experiment loop's guard and for the hypothesis neighbourhood alike.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_link_does_not_ground_a_claim(pool: PgPool) {
    let probe = format!("[{}]", vec!["0.2"; 1536].join(","));
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let exclude = seed_public_claim(&pool, agent, "the hypothesis").await;
    let mut want = BTreeSet::new();
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(&pool, agent, name).await;
        viewer_fixture::set_claim_embedding(&pool, claim, &probe).await;
        let evidence = viewer_fixture::seed_evidence(&pool, claim, "observation").await;
        typed_edge(
            &pool,
            (evidence, "evidence"),
            (claim, "claim"),
            "supports",
            offset,
        )
        .await;
        let in_force = offset != RETIRED;
        if in_force {
            want.insert(claim);
        }
        assert_eq!(
            ClaimRepository::has_grounded_evidence(&pool, &viewer, claim)
                .await
                .expect("has_grounded_evidence"),
            in_force,
            "{name}"
        );
    }
    let near: BTreeSet<Uuid> =
        ClaimRepository::grounded_neighborhood(&pool, &viewer, &probe, exclude, 0.5, 10, None)
            .await
            .expect("grounded_neighborhood")
            .iter()
            .map(|n| n.id)
            .collect();
    assert_eq!(near, want);
}

/// The two promotion inputs an analysis gives a hypothesis: a stated scope
/// needs both its `concludes` and its `analyzes` edge in force, a completed
/// experiment its `analyzes` edge. Each edge is retired on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_analysis_link_does_not_count_towards_promotion(pool: PgPool) {
    let agent = agent(&pool).await;
    // An analysis is its author's group's, and so are its edges.
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let hypothesis = seed_public_claim(&pool, agent, "the hypothesis").await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, 'complete') RETURNING id",
    )
    .bind(hypothesis)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results \
             (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', '[]'::jsonb, 0) RETURNING id",
    )
    .bind(experiment)
    .fetch_one(&pool)
    .await
    .expect("seed result");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses \
             (analysis_type, method_description, inference_path, agent_id, properties) \
         VALUES ('automated', 'fixture', 'fixture', $1, \
                 '{\"scope_limitations\": [{\"type\": \"small_sample_size\"}]}') RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed analysis");
    let from = (analysis, "analysis");
    let concludes = typed_edge(&pool, from, (hypothesis, "claim"), "concludes", LIVE).await;
    let to_result = (result, "experiment_result");
    let analyzes = typed_edge(&pool, from, to_result, "analyzes", LIVE).await;

    for (name, id, counts_experiments) in [
        ("concludes", concludes, false),
        ("analyzes", analyzes, true),
    ] {
        for offset in [LIVE, SCHEDULED, RETIRED] {
            set_valid_to(&pool, id, offset).await;
            let in_force = offset != RETIRED;
            assert_eq!(
                HypothesisRepository::has_explicit_scope(&pool, hypothesis)
                    .await
                    .expect("has_explicit_scope"),
                in_force,
                "scope, {name} with valid_to {offset:?}"
            );
            assert_eq!(
                ExperimentRepository::count_completed_with_analysis(&pool, &viewer, hypothesis)
                    .await
                    .expect("count_completed_with_analysis"),
                i64::from(in_force || !counts_experiments),
                "completed, {name} with valid_to {offset:?}"
            );
        }
        set_valid_to(&pool, id, LIVE).await;
    }
}

/// The alternative-set classes CDST belief propagation combines by.
#[sqlx::test(migrations = "../../migrations")]
async fn alternative_set_class_skips_a_retired_edge(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for outgoing in [true, false] {
        let star = Star::seed(&pool, "alternative_of", outgoing).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let rows = FactorRepository::bp_alternative_sets(&mut conn, &viewer, &[star.centre])
            .await
            .expect("bp_alternative_sets");
        let got: BTreeSet<Uuid> = rows.into_iter().flat_map(|(_, members)| members).collect();
        assert_eq!(got, star.in_force(), "outgoing={outgoing}");
    }
}

/// `GET /api/v1/claims/:id/supporting-evidence` and `/contradicting-evidence`.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_lists_skip_a_retired_link(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let claim = seed_public_claim(&pool, agent, "the claim").await;
    for relationship in ["supports", "refutes"] {
        let mut want = BTreeSet::new();
        for (kind, offset) in [
            ("observation", LIVE),
            ("testimony", RETIRED),
            ("computation", SCHEDULED),
        ] {
            let about = seed_public_claim(&pool, agent, &format!("{relationship} {kind}")).await;
            let evidence = viewer_fixture::seed_evidence(&pool, about, kind).await;
            typed_edge(
                &pool,
                (evidence, "evidence"),
                (claim, "claim"),
                relationship,
                offset,
            )
            .await;
            if offset != RETIRED {
                want.insert(evidence);
            }
        }
        let rows =
            EvidenceRepository::by_relationship_for_claim(&pool, &viewer, claim, &[relationship])
                .await
                .expect("by_relationship_for_claim");
        let got: BTreeSet<Uuid> = rows.iter().map(|r| r.evidence_id).collect();
        assert_eq!(got, want, "{relationship}");
    }
}

/// `center_kind` of a claim's compound neighbourhood: a retired
/// `decomposes_to` makes it neither a compound nor an atom.
#[sqlx::test(migrations = "../../migrations")]
async fn center_decomposition_skips_a_retired_edge(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let parent = seed_public_claim(&pool, agent, "the parent").await;
    let child = seed_public_claim(&pool, agent, "the child").await;
    let id = edge(&pool, parent, child, "decomposes_to", LIVE).await;
    for offset in [LIVE, SCHEDULED, RETIRED] {
        set_valid_to(&pool, id, offset).await;
        let in_force = offset != RETIRED;
        for (claim, want) in [(parent, (in_force, false)), (child, (false, in_force))] {
            let got = GraphViewRepository::center_decomposition(&pool, &viewer, claim)
                .await
                .expect("center_decomposition");
            assert_eq!(got, want, "valid_to {offset:?}");
        }
    }
}

/// One neighbourhood whose members are linked by `decomposes_to` edges in each
/// state: `atom[i]` has a parent outside the membership, `source[i]` a child
/// outside it, and `hub` has neither. Index 0 is live, 1 retired, 2 scheduled.
struct Decomposed {
    views: Views,
    hub: Uuid,
    atoms: Vec<Uuid>,
    parents: Vec<Uuid>,
    sources: Vec<Uuid>,
}

impl Decomposed {
    async fn seed(pool: &PgPool) -> Self {
        let star = Star::seed(pool, "supports", true).await;
        let views = two_groups(pool, &star).await;
        let agent = agent(pool).await;
        // A neighbourhood of its own: `near` holds only the star's centre.
        let hub = star.centre;
        let (mut atoms, mut parents, mut sources) = (Vec::new(), Vec::new(), Vec::new());
        for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
            let atom = seed_public_claim(pool, agent, &format!("atom {name}")).await;
            let parent = seed_public_claim(pool, agent, &format!("parent {name}")).await;
            let source = seed_public_claim(pool, agent, &format!("source {name}")).await;
            let child = seed_public_claim(pool, agent, &format!("child {name}")).await;
            join(pool, views.run, atom, views.near).await;
            join(pool, views.run, source, views.near).await;
            edge(pool, parent, atom, "decomposes_to", offset).await;
            edge(pool, source, child, "decomposes_to", offset).await;
            for claim in [atom, parent, source] {
                edge(pool, hub, claim, "supports", LIVE).await;
            }
            atoms.push(atom);
            parents.push(parent);
            sources.push(source);
        }
        Self {
            views,
            hub,
            atoms,
            parents,
            sources,
        }
    }
}

/// Compound mode: a retired decomposition makes no compound, and the members at
/// either end of one stand for themselves. A parent outside the membership
/// (`parents[1]`) is then not drawn at all: only a clustering run can place it.
/// The nodes and the edges drawn between them must agree, so both readers are
/// checked over the same graph.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_nodes_and_their_edges_skip_a_retired_decomposition(pool: PgPool) {
    let d = Decomposed::seed(&pool).await;
    let viewer = public_viewer(&pool).await;
    let nodes = GraphViewRepository::neighborhood_compound_nodes(&pool, &viewer, d.views.near)
        .await
        .expect("neighborhood_compound_nodes");
    let of_kind = |kind: &str| -> BTreeSet<Uuid> {
        nodes
            .iter()
            .filter(|n| n.kind == kind)
            .map(|n| n.id)
            .collect()
    };
    assert_eq!(
        of_kind("compound"),
        BTreeSet::from([d.parents[0], d.parents[2], d.sources[0], d.sources[2]])
    );
    assert_eq!(
        of_kind("standalone"),
        BTreeSet::from([d.hub, d.atoms[1], d.sources[1]])
    );

    let edges = GraphViewRepository::neighborhood_direct_edges(&pool, &viewer, d.views.near)
        .await
        .expect("neighborhood_direct_edges");
    let linked: BTreeSet<Uuid> = edges.iter().map(|e| e.target_id).collect();
    let served: BTreeSet<Uuid> = nodes.iter().map(|n| n.id).filter(|n| *n != d.hub).collect();
    assert_eq!(
        linked, served,
        "the hub is drawn linked to every other node"
    );
}

/// `member` and its two peers have a parent in force and a child each; only the
/// link from `member` to its child changes state. Whether a view draws a member
/// that has children is that view's rule, and the peers show it: `member` is
/// drawn as they are while its link is in force, and never once it is retired.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_whose_own_decomposition_was_retired_is_not_a_compound(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let parent = seed_public_claim(&pool, agent, "parent").await;
    let mut members = Vec::new();
    let mut own_links = Vec::new();
    for name in ["member", "peer", "other peer"] {
        let claim = seed_public_claim(&pool, agent, name).await;
        let child = seed_public_claim(&pool, agent, &format!("child of {name}")).await;
        join(&pool, views.run, claim, views.near).await;
        edge(&pool, parent, claim, "decomposes_to", LIVE).await;
        edge(&pool, star.centre, claim, "supports", LIVE).await;
        own_links.push(edge(&pool, claim, child, "decomposes_to", LIVE).await);
        members.push(claim);
    }
    let [member, peer, other_peer] = members[..] else {
        unreachable!("three members");
    };
    let mut wrong = Vec::new();
    for offset in [LIVE, SCHEDULED, RETIRED] {
        set_valid_to(&pool, own_links[0], offset).await;
        let nodes = GraphViewRepository::neighborhood_compound_nodes(&pool, &viewer, views.near)
            .await
            .expect("neighborhood_compound_nodes");
        let direct = GraphViewRepository::neighborhood_direct_edges(&pool, &viewer, views.near)
            .await
            .expect("neighborhood_direct_edges");
        let links =
            GraphViewRepository::neighborhood_structural_edges(&pool, &viewer, views.near, 100)
                .await
                .expect("neighborhood_structural_edges");
        let node = |id: Uuid| nodes.iter().any(|n| n.id == id);
        let linked = |id: Uuid| direct.iter().any(|e| e.target_id == id);
        let ancestor = |a: Uuid, b: Uuid| {
            links.iter().any(|l| {
                l.kind == "shared_ancestor"
                    && BTreeSet::from([l.source, l.target]) == BTreeSet::from([a, b])
            })
        };
        let in_force = offset != RETIRED;
        for (view, got, peers) in [
            ("nodes", node(member), node(peer)),
            ("direct edges", linked(member), linked(peer)),
            (
                "structural edges",
                ancestor(member, peer),
                ancestor(peer, other_peer),
            ),
        ] {
            if got != (in_force && peers) {
                wrong.push(format!("{view}, valid_to {offset:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Atomic mode: an atom names its parent, and the parent groups it, only
/// through a decomposition in force.
#[sqlx::test(migrations = "../../migrations")]
async fn atomic_nodes_and_their_groups_skip_a_retired_decomposition(pool: PgPool) {
    let d = Decomposed::seed(&pool).await;
    let viewer = public_viewer(&pool).await;
    let nodes = GraphViewRepository::neighborhood_atomic_nodes(&pool, &viewer, d.views.near)
        .await
        .expect("neighborhood_atomic_nodes");
    let named: Vec<Option<Uuid>> = d
        .atoms
        .iter()
        .map(|a| nodes.iter().find(|n| n.id == *a).expect("atom").compound_id)
        .collect();
    assert_eq!(named, [Some(d.parents[0]), None, Some(d.parents[2])]);

    let groups = GraphViewRepository::neighborhood_compound_groups(&pool, &viewer, d.views.near)
        .await
        .expect("neighborhood_compound_groups");
    let got: BTreeSet<(Uuid, Vec<Uuid>)> = groups
        .into_iter()
        .map(|g| (g.compound_id, g.member_atom_ids))
        .collect();
    assert_eq!(
        got,
        BTreeSet::from([
            (d.parents[0], vec![d.atoms[0]]),
            (d.parents[2], vec![d.atoms[2]]),
        ])
    );
}

/// Two compounds share an atom and an ancestor, and an epistemic edge joins
/// their own atoms. Each decomposition edge is retired on its own: the
/// structural links and the induced edge that rest on it go, the others stay.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_links_skip_a_retired_decomposition(pool: PgPool) {
    let star = Star::seed(&pool, "supports", true).await;
    let views = two_groups(&pool, &star).await;
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let mut claims = Vec::new();
    for name in ["one", "two", "ancestor", "shared", "of one", "of two"] {
        claims.push(seed_public_claim(&pool, agent, name).await);
    }
    let [one, two, ancestor, shared, of_one, of_two] = claims[..] else {
        unreachable!("six claims");
    };
    for atom in [shared, of_one, of_two] {
        join(&pool, views.run, atom, views.near).await;
    }
    edge(&pool, of_one, of_two, "supports", LIVE).await;
    // (parent, child, [shared_atom, shared_ancestor, induced] left when retired)
    let cases = [
        (one, shared, [false, true, true]),
        (two, shared, [false, true, true]),
        (ancestor, one, [true, false, true]),
        (ancestor, two, [true, false, true]),
        (one, of_one, [true, true, false]),
        (two, of_two, [true, true, false]),
    ];
    let mut ids = Vec::new();
    for (parent, child, _) in cases {
        ids.push(edge(&pool, parent, child, "decomposes_to", LIVE).await);
    }
    for (id, (_, _, left)) in ids.into_iter().zip(cases) {
        for offset in [LIVE, SCHEDULED, RETIRED] {
            set_valid_to(&pool, id, offset).await;
            let links =
                GraphViewRepository::neighborhood_structural_edges(&pool, &viewer, views.near, 100)
                    .await
                    .expect("neighborhood_structural_edges");
            let induced =
                GraphViewRepository::neighborhood_induced_edges(&pool, &viewer, views.near)
                    .await
                    .expect("neighborhood_induced_edges");
            let got = [
                links.iter().any(|l| l.kind == "shared_atom"),
                links.iter().any(|l| l.kind == "shared_ancestor"),
                induced.iter().any(|e| (e.source, e.target) == (one, two)),
            ];
            let want = if offset == RETIRED { left } else { [true; 3] };
            assert_eq!(got, want, "valid_to {offset:?}, left when retired {left:?}");
        }
        set_valid_to(&pool, id, LIVE).await;
    }
}

/// The centre stands for its children, and a neighbour for its parent, only
/// through a decomposition in force.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighbors_skip_a_retired_decomposition(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let mut claims = Vec::new();
    for name in ["centre", "child", "near child", "its parent", "near centre"] {
        claims.push(seed_public_claim(&pool, agent, name).await);
    }
    let [centre, child, near_child, its_parent, near_centre] = claims[..] else {
        unreachable!("five claims");
    };
    edge(&pool, child, near_child, "supports", LIVE).await;
    edge(&pool, centre, near_centre, "supports", LIVE).await;
    let own = edge(&pool, centre, child, "decomposes_to", LIVE).await;
    let theirs = edge(&pool, its_parent, near_child, "decomposes_to", LIVE).await;
    for (id, when_retired) in [(own, near_centre), (theirs, near_child)] {
        for offset in [LIVE, SCHEDULED, RETIRED] {
            set_valid_to(&pool, id, offset).await;
            let rows = GraphViewRepository::compound_neighbors(&pool, &viewer, centre, 10)
                .await
                .expect("compound_neighbors");
            let got: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
            let want = if offset == RETIRED {
                when_retired
            } else {
                its_parent
            };
            assert_eq!(got, [want], "valid_to {offset:?}");
        }
        set_valid_to(&pool, id, LIVE).await;
    }
}

/// The claims an agent's epistemic profile is computed over: a retired
/// attribution counts for nothing, and does not hide the agent's own claim.
#[sqlx::test(migrations = "../../migrations")]
async fn agent_profile_skips_a_retired_attribution(pool: PgPool) {
    let writer = agent(&pool).await;
    let credited = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let own = seed_public_claim(&pool, credited, "its own").await;
    let mut want = BTreeSet::from([own]);
    let mut links = vec![(own, RETIRED)];
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(&pool, writer, name).await;
        links.push((claim, offset));
        if offset != RETIRED {
            want.insert(claim);
        }
    }
    for (claim, offset) in links {
        typed_edge(
            &pool,
            (claim, "claim"),
            (credited, "agent"),
            "attributed_to",
            offset,
        )
        .await;
    }
    let rows = AgentProfileRepository::get_agent_profile_claims(&pool, &viewer, credited)
        .await
        .expect("get_agent_profile_claims");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.claim_id).collect();
    assert_eq!(got, want);
}

/// The evidence mix on an agent's epistemic profile.
#[sqlx::test(migrations = "../../migrations")]
async fn agent_evidence_mix_skips_a_retired_link(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(&pool, agent, name).await;
        let evidence = viewer_fixture::seed_evidence(&pool, claim, "observation").await;
        typed_edge(
            &pool,
            (evidence, "evidence"),
            (claim, "claim"),
            "supports",
            offset,
        )
        .await;
    }
    let rows = AgentProfileRepository::get_agent_evidence_distribution(&pool, &viewer, agent)
        .await
        .expect("get_agent_evidence_distribution");
    let got: Vec<_> = rows
        .iter()
        .map(|r| (r.evidence_type.as_deref(), r.count))
        .collect();
    assert_eq!(got, [(Some("observation"), 2)]);
}

/// The minimum strength is met only by an edge in force; without one asked
/// for, no edge is read and every claim with the evidence type matches.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_strength_filter_skips_a_retired_link(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let (mut every, mut strong) = (BTreeSet::new(), BTreeSet::new());
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(&pool, agent, name).await;
        let evidence = viewer_fixture::seed_evidence(&pool, claim, "observation").await;
        let link = typed_edge(
            &pool,
            (evidence, "evidence"),
            (claim, "claim"),
            "supports",
            offset,
        )
        .await;
        sqlx::query("UPDATE edges SET properties = '{\"strength\": 0.9}' WHERE id = $1")
            .bind(link)
            .execute(&pool)
            .await
            .expect("set strength");
        every.insert(claim);
        if offset != RETIRED {
            strong.insert(claim);
        }
    }
    for (min_strength, want) in [(Some(0.5), strong), (None, every)] {
        let claims = ClaimRepository::list_by_evidence_type(
            &pool,
            &viewer,
            "observation",
            min_strength,
            0.0,
            10,
        )
        .await
        .expect("list_by_evidence_type");
        let got: BTreeSet<Uuid> = claims.iter().map(|c| Uuid::from(c.id)).collect();
        assert_eq!(got, want, "min_strength {min_strength:?}");
    }
}

/// `belief_at_time` replays the evidence linked at the asked moment: a link
/// retired since then still counts, one retired before it does not.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_as_of_a_date_compares_valid_to_with_that_date(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let claim = seed_public_claim(&pool, agent, "the claim").await;
    let mut evidence = Vec::new();
    for (kind, offset) in [
        ("observation", LIVE),
        ("testimony", Some("-2 days")),
        ("computation", SCHEDULED),
    ] {
        let id = viewer_fixture::seed_evidence(&pool, claim, kind).await;
        typed_edge(
            &pool,
            (id, "evidence"),
            (claim, "claim"),
            "supports",
            offset,
        )
        .await;
        evidence.push(id);
    }
    sqlx::query("UPDATE evidence SET created_at = now() - interval '10 days' WHERE id = ANY($1)")
        .bind(&evidence)
        .execute(&pool)
        .await
        .expect("age the evidence");
    let now = EdgeRepository::db_now(&pool).await.expect("db_now");
    let [live, past, ahead] = evidence[..] else {
        unreachable!("three rows");
    };
    for (days_ago, want) in [
        (3, BTreeSet::from([live, past, ahead])),
        (1, BTreeSet::from([live, ahead])),
    ] {
        let as_of = now - chrono::Duration::days(days_ago);
        let rows = EvidenceRepository::provided_for_claim_as_of(&pool, &viewer, claim, as_of)
            .await
            .expect("provided_for_claim_as_of");
        let got: BTreeSet<Uuid> = rows.iter().map(|r| r.id).collect();
        assert_eq!(got, want, "as of {days_ago} days ago");
    }

    // `valid_to` is the first moment the link no longer holds, as in `> now()`.
    let ends: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT valid_to FROM edges WHERE source_id = $1")
            .bind(past)
            .fetch_one(&pool)
            .await
            .expect("valid_to");
    for (before, held) in [(1, true), (0, false)] {
        let as_of = ends - chrono::Duration::microseconds(before);
        let rows = EvidenceRepository::provided_for_claim_as_of(&pool, &viewer, claim, as_of)
            .await
            .expect("provided_for_claim_as_of");
        let got = rows.iter().any(|r| r.id == past);
        assert_eq!(got, held, "{before} microseconds before valid_to");
    }
}

/// The attribution list and its count describe one set.
#[sqlx::test(migrations = "../../migrations")]
async fn attributed_claims_skip_a_retired_link(pool: PgPool) {
    let writer = agent(&pool).await;
    let credited = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let mut want = BTreeSet::new();
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(&pool, writer, name).await;
        typed_edge(
            &pool,
            (claim, "claim"),
            (credited, "agent"),
            "attributed_to",
            offset,
        )
        .await;
        if offset != RETIRED {
            want.insert(claim);
        }
    }
    let rows = EdgeRepository::get_claims_attributed_to(&pool, &viewer, credited, 0.0, 10, 0)
        .await
        .expect("get_claims_attributed_to");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.id).collect();
    assert_eq!(got, want);
    let count = EdgeRepository::count_claims_attributed_to(&pool, &viewer, credited, 0.0)
        .await
        .expect("count_claims_attributed_to");
    assert_eq!(count, 2);
}

/// The claims an analysis reports as its conclusions.
#[sqlx::test(migrations = "../../migrations")]
async fn analysis_conclusions_skip_a_retired_link(pool: PgPool) {
    let agent = agent(&pool).await;
    // An analysis is its author's group's, and so are its edges.
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id) \
         VALUES ('automated', 'fixture', 'fixture', $1) RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed analysis");
    let mut want = BTreeSet::new();
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(&pool, agent, name).await;
        typed_edge(
            &pool,
            (analysis, "analysis"),
            (claim, "claim"),
            "concludes",
            offset,
        )
        .await;
        if offset != RETIRED {
            want.insert(claim);
        }
    }
    let rows = AnalysisRepository::get_claims_for_analysis(&pool, &viewer, analysis)
        .await
        .expect("get_claims_for_analysis");
    let got: BTreeSet<Uuid> = rows.iter().map(|r| r.id).collect();
    assert_eq!(got, want);
}

/// `a <- b <- c` over `supports` for each edge state of the second link, so a
/// walk that stops at the retired link also leaves out what lies past it.
struct Chain {
    root: Uuid,
    near: Uuid,
    past_it: Uuid,
    far: Uuid,
}

impl Chain {
    async fn seed(pool: &PgPool, offset: Option<&str>) -> Self {
        let agent = agent(pool).await;
        let mut ids = Vec::new();
        for name in ["root", "near", "past it", "far"] {
            ids.push(seed_public_claim(pool, agent, name).await);
        }
        let [root, near, past_it, far] = ids[..] else {
            unreachable!("four claims");
        };
        edge(pool, near, root, "supports", LIVE).await;
        edge(pool, past_it, near, "supports", offset).await;
        edge(pool, far, past_it, "supports", LIVE).await;
        Self {
            root,
            near,
            past_it,
            far,
        }
    }

    /// The claims a walk from `root` up, or from `far` down, reaches.
    fn reached(&self, up: bool, offset: Option<&str>) -> BTreeSet<Uuid> {
        match (offset == RETIRED, up) {
            (false, _) => BTreeSet::from([self.root, self.near, self.past_it, self.far]),
            (true, true) => BTreeSet::from([self.root, self.near]),
            (true, false) => BTreeSet::from([self.far, self.past_it]),
        }
    }
}

const STATES: [Option<&str>; 3] = [LIVE, RETIRED, SCHEDULED];

#[sqlx::test(migrations = "../../migrations")]
async fn a_lineage_does_not_cross_a_retired_link(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for offset in STATES {
        let c = Chain::seed(&pool, offset).await;
        let up = LineageRepository::get_lineage_conn(&mut conn, &viewer, c.root, None, None)
            .await
            .expect("get_lineage_conn");
        let got: BTreeSet<Uuid> = up.claims.keys().copied().collect();
        assert_eq!(got, c.reached(true, offset), "up, {offset:?}");
        let down = LineageRepository::get_descendants_conn(&mut conn, &viewer, c.far, None, None)
            .await
            .expect("get_descendants_conn");
        let got: BTreeSet<Uuid> = down.claims.keys().copied().collect();
        assert_eq!(got, c.reached(false, offset), "down, {offset:?}");
        let got: BTreeSet<Uuid> =
            LineageRepository::get_descendant_ids(&pool, &viewer, c.far, None)
                .await
                .expect("get_descendant_ids")
                .into_iter()
                .collect();
        assert_eq!(got, c.reached(false, offset), "ids down, {offset:?}");
        let depth = LineageRepository::get_depth(&pool, &viewer, c.root)
            .await
            .expect("get_depth");
        assert_eq!(depth, if offset == RETIRED { 1 } else { 3 }, "{offset:?}");
    }
}

/// Both ends stay in the walk through other links: the retired link itself is
/// then no parent, and closes no cycle.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_link_between_two_reached_claims_is_no_parent(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for offset in STATES {
        let agent = agent(&pool).await;
        let root = seed_public_claim(&pool, agent, "root").await;
        let a = seed_public_claim(&pool, agent, "a").await;
        let b = seed_public_claim(&pool, agent, "b").await;
        edge(&pool, a, root, "supports", LIVE).await;
        edge(&pool, b, a, "supports", LIVE).await;
        edge(&pool, root, b, "supports", offset).await;
        let cycle = offset != RETIRED;
        let up = LineageRepository::get_lineage_conn(&mut conn, &viewer, root, None, None)
            .await
            .expect("get_lineage_conn");
        assert_eq!(up.claims.len(), 3, "{offset:?}");
        assert_eq!(up.claims[&b].parent_ids.len(), usize::from(cycle));
        assert_eq!(up.cycle_detected, cycle, "up, {offset:?}");
        let down = LineageRepository::get_descendants_conn(&mut conn, &viewer, b, None, None)
            .await
            .expect("get_descendants_conn");
        assert_eq!(down.claims.len(), 3, "{offset:?}");
        assert_eq!(down.claims[&b].parent_ids.len(), usize::from(cycle));
        assert_eq!(down.cycle_detected, cycle, "down, {offset:?}");
        let found = LineageRepository::detect_cycles(&pool, &viewer, root)
            .await
            .expect("detect_cycles");
        assert_eq!(found, cycle, "detect_cycles, {offset:?}");
    }
}

/// The nearest common ancestor is one both claims still derive from: with
/// either side's link retired there is none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_common_ancestor_needs_both_links_in_force(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for (left, right) in [
        (LIVE, LIVE),
        (RETIRED, LIVE),
        (LIVE, RETIRED),
        (SCHEDULED, SCHEDULED),
    ] {
        let agent = agent(&pool).await;
        let top = seed_public_claim(&pool, agent, "top").await;
        let a = seed_public_claim(&pool, agent, "a").await;
        let b = seed_public_claim(&pool, agent, "b").await;
        edge(&pool, top, a, "supports", left).await;
        edge(&pool, top, b, "supports", right).await;
        let got = LineageRepository::get_lca(&pool, &viewer, a, b, None)
            .await
            .expect("get_lca")
            .map(|l| l.ancestor_id);
        let want = (left != RETIRED && right != RETIRED).then_some(top);
        assert_eq!(got, want, "{left:?} {right:?}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_provenance_chain_does_not_cross_a_retired_link(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for offset in STATES {
        let c = Chain::seed(&pool, offset).await;
        let chain = ProvenanceChainRepository::chain_conn(&mut conn, &viewer, c.root, 8, None)
            .await
            .expect("chain_conn");
        let got: BTreeSet<Uuid> = chain.nodes.iter().map(|n| n.id).collect();
        let want = c.reached(true, offset);
        assert_eq!(got, want, "{offset:?}");
        assert_eq!(chain.edges.len(), want.len() - 1, "{offset:?}");
        assert!(!chain.truncated, "{offset:?}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn cited_evidence_skips_a_retired_link(pool: PgPool) {
    let agent = agent(&pool).await;
    let viewer = public_viewer(&pool).await;
    let claim = seed_public_claim(&pool, agent, "the claim").await;
    let mut want = Vec::new();
    for offset in STATES {
        let id = viewer_fixture::seed_evidence(&pool, claim, "observation").await;
        typed_edge(
            &pool,
            (claim, "claim"),
            (id, "evidence"),
            "derived_from",
            offset,
        )
        .await;
        if offset != RETIRED {
            want.push(id);
        }
    }
    let got = EvidenceRepository::cited_evidence_ids(&pool, &viewer, claim)
        .await
        .expect("cited_evidence_ids");
    assert_eq!(got, want);
}

/// A claim whose decomposition was retired waits for a new one, as compound and
/// as atom alike; one whose decomposition is in force does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_whose_decomposition_was_retired_returns_to_the_queue(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let agent = agent(&pool).await;
    let (mut every, mut want) = (Vec::new(), BTreeSet::new());
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let whole = seed_public_claim(&pool, agent, &format!("the compound, {name}")).await;
        let part = seed_public_claim(&pool, agent, &format!("the atom of it, {name}")).await;
        edge(&pool, whole, part, "decomposes_to", offset).await;
        edge(&pool, part, whole, "contradicts", LIVE).await;
        edge(&pool, whole, part, "contradicts", LIVE).await;
        every.extend([whole, part]);
        if offset == RETIRED {
            want.extend([whole, part]);
        }
    }
    let listed: BTreeSet<Uuid> = ClaimRepository::list_undecomposed(&pool, &viewer, 100, 0)
        .await
        .expect("list_undecomposed")
        .iter()
        .map(|c| Uuid::from(c.id))
        .collect();
    assert_eq!(listed, want, "list_undecomposed");
    for order in [UndecomposedOrder::Oldest, UndecomposedOrder::Recent] {
        let got: BTreeSet<Uuid> = DecompositionPriorityRepository::list_undecomposed_ordered(
            &pool, &viewer, order, 100, 0,
        )
        .await
        .expect("list_undecomposed_ordered")
        .iter()
        .map(|c| c.id)
        .collect();
        assert_eq!(got, want, "ordered");
    }
    let got: BTreeSet<Uuid> =
        DecompositionPriorityRepository::list_undecomposed_conflict_targets(&pool, &viewer, 100, 0)
            .await
            .expect("list_undecomposed_conflict_targets")
            .iter()
            .map(|c| c.id)
            .collect();
    assert_eq!(got, want, "conflict targets");
    let got: BTreeSet<Uuid> =
        DecompositionPriorityRepository::list_undecomposed_by_ids(&pool, &viewer, &every)
            .await
            .expect("list_undecomposed_by_ids")
            .iter()
            .map(|c| c.id)
            .collect();
    assert_eq!(got, want, "by ids");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_review_queue_leaves_out_a_retired_link(pool: PgPool) {
    let (author, _) = seed_agent_with_group(&pool, "queue-author").await;
    let viewer = Viewer::resolve(&pool, author).await.expect("resolve");
    let mut want = BTreeSet::new();
    for offset in STATES {
        let a = seed_public_claim(&pool, author, "a").await;
        let b = seed_public_claim(&pool, author, "b").await;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state, valid_to) \
             VALUES ($1, 'claim', $2, 'claim', 'supports', 'candidate', now() + $3::interval) \
             RETURNING id",
        )
        .bind(a)
        .bind(b)
        .bind(offset)
        .fetch_one(&pool)
        .await
        .expect("seed a candidate link");
        if offset != RETIRED {
            want.insert(id);
        }
    }
    let mut conn = pool.acquire().await.expect("acquire");
    for kind in [None, Some(CandidateKind::Edge)] {
        let got: BTreeSet<Uuid> =
            CandidateStateRepository::list_queue(&mut conn, &viewer, kind, None, 100)
                .await
                .expect("list_queue")
                .iter()
                .map(|r| r.id)
                .collect();
        assert_eq!(got, want);
    }
}

/// A paper of which three claims were ingested; the assertion of one of them
/// was retired.
async fn asserted(pool: &PgPool, doi: &str) -> (Uuid, Vec<Uuid>) {
    let (filer, _) = seed_agent_with_group(pool, "ingester").await;
    let mut conn = pool.acquire().await.expect("acquire");
    let paper = PaperRepository::get_or_create(
        &mut conn,
        doi,
        Some("The paper"),
        None,
        epigraph_core::TenancyDecl::instance_wide(),
    )
    .await
    .expect("paper");
    let mut claims = Vec::new();
    for (name, offset) in [("live", LIVE), ("past", RETIRED), ("ahead", SCHEDULED)] {
        let claim = seed_public_claim(pool, filer, name).await;
        epigraph_db::create_ingest_written_edge_if_absent_conn(
            &mut conn,
            None,
            "ingest_document",
            filer,
            paper,
            "paper",
            claim,
            "claim",
            "asserts",
            None,
        )
        .await
        .expect("asserts");
        let link: Uuid = sqlx::query_scalar(
            "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
              AND relationship = 'asserts'",
        )
        .bind(paper)
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the assertion");
        set_valid_to(pool, link, offset).await;
        claims.push(claim);
    }
    (paper, claims)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_papers_claims_and_their_count_skip_a_retired_assertion(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let (paper, claims) = asserted(&pool, "10.5555/asserts").await;
    let want = BTreeSet::from([claims[0], claims[2]]);
    let count = PaperRepository::count_asserted_claims(&pool, &viewer, paper)
        .await
        .expect("count_asserted_claims");
    let listed: BTreeSet<Uuid> =
        PaperRepository::list_asserted_claims(&pool, &viewer, paper, 10, 0)
            .await
            .expect("list_asserted_claims")
            .iter()
            .map(|c| c.id)
            .collect();
    assert_eq!((count, listed), (2, want));
}

/// Recall restricted to one paper.
#[sqlx::test(migrations = "../../migrations")]
async fn a_search_within_a_paper_skips_a_retired_assertion(pool: PgPool) {
    let probe = format!("[{}]", vec!["0.2"; 1536].join(","));
    let viewer = public_viewer(&pool).await;
    let (_, claims) = asserted(&pool, "10.5555/within").await;
    for claim in &claims {
        viewer_fixture::set_claim_embedding(&pool, *claim, &probe).await;
    }
    let mut conn = pool.acquire().await.expect("acquire");
    for (doi, want) in [
        (
            Some("10.5555/within"),
            BTreeSet::from([claims[0], claims[2]]),
        ),
        (None, claims.iter().copied().collect()),
    ] {
        let page = ClaimRepository::search_by_embedding_page_conn(
            &mut conn,
            &viewer,
            None,
            &probe,
            1536,
            10,
            doi,
            None,
            EmbeddingSeedScope::AllClaims,
        )
        .await
        .expect("search_by_embedding_page_conn");
        let got: BTreeSet<Uuid> = page.hits.iter().map(|h| h.claim_id).collect();
        assert_eq!(got, want, "{doi:?}");
    }
}

/// The papers behind a method, and the paper of an analysis that used it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_methods_papers_skip_a_retired_link(pool: PgPool) {
    let writer = agent(&pool).await;
    let viewer = Viewer::resolve(&pool, writer).await.expect("resolve");
    for offset in STATES {
        let claim = seed_public_claim(&pool, writer, "source claim").await;
        let paper: Uuid = sqlx::query_scalar(
            "INSERT INTO papers (doi, title) \
             VALUES ('10.5555/' || gen_random_uuid(), 'Methods') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .expect("paper");
        typed_edge(&pool, (paper, "paper"), (claim, "claim"), "asserts", offset).await;
        let method: Uuid = sqlx::query_scalar(
            "INSERT INTO methods (name, canonical_name, technique_type, source_claim_ids) \
             VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'other', $1) RETURNING id",
        )
        .bind(vec![claim])
        .fetch_one(&pool)
        .await
        .expect("method");
        let analysis: Uuid = sqlx::query_scalar(
            "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id) \
             VALUES ('automated', 'fixture', 'fixture', $1) RETURNING id",
        )
        .bind(writer)
        .fetch_one(&pool)
        .await
        .expect("analysis");
        sqlx::query("INSERT INTO analysis_methods (analysis_id, method_id) VALUES ($1, $2)")
            .bind(analysis)
            .bind(method)
            .execute(&pool)
            .await
            .expect("use");
        typed_edge(
            &pool,
            (paper, "paper"),
            (analysis, "analysis"),
            "reports",
            offset,
        )
        .await;
        let held = usize::from(offset != RETIRED);
        let strength = MethodRepository::get_evidence_strength(&pool, &viewer, method)
            .await
            .expect("get_evidence_strength");
        assert_eq!(strength.claim_count, 1, "{offset:?}");
        assert_eq!(strength.source_count, held as i64, "{offset:?}");
        let papers = MethodRepository::get_source_papers(&pool, &viewer, method)
            .await
            .expect("get_source_papers");
        assert_eq!(papers.len(), held, "{offset:?}");
        let uses = MethodRepository::get_usage_examples(&pool, &viewer, method, 10)
            .await
            .expect("get_usage_examples");
        let named: Vec<bool> = uses.iter().map(|u| u.paper_doi.is_some()).collect();
        assert_eq!(named, [held == 1], "{offset:?}: the use stays listed");
    }
}

/// A workflow whose `variant_of` link was retired is a family of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflows_family_skips_a_retired_link(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let goal = format!("[{}]", vec!["0.2"; 1536].join(","));
    let mut want_roots = Vec::new();
    for relationship in ["variant_of", "supersedes"] {
        for offset in STATES {
            let agent = agent(&pool).await;
            let parent = seed_public_claim(&pool, agent, "parent").await;
            let variant = seed_public_claim(&pool, agent, "variant").await;
            edge(&pool, variant, parent, relationship, offset).await;
            let family = if offset == RETIRED { variant } else { parent };
            let root = WorkflowRepository::find_lineage_root(&pool, &viewer, variant)
                .await
                .expect("find_lineage_root");
            assert_eq!(root, family, "{relationship} {offset:?}");
            let up = WorkflowRepository::immediate_variant_parent(&pool, &viewer, variant)
                .await
                .expect("immediate_variant_parent");
            assert_eq!(
                up,
                (offset != RETIRED).then_some(parent),
                "{relationship} {offset:?}"
            );
            BehavioralExecutionRepository::create(
                &pool,
                BehavioralExecutionRow {
                    id: Uuid::new_v4(),
                    workflow_id: variant,
                    goal_text: "goal".into(),
                    success: true,
                    step_beliefs: serde_json::json!({}),
                    tool_pattern: Vec::new(),
                    quality: Some(1.0),
                    deviation_count: 0,
                    total_steps: 1,
                    created_at: chrono::Utc::now(),
                    step_claim_id: None,
                    run_label: None,
                },
                Some(&goal),
            )
            .await
            .expect("a run");
            want_roots.push(family);
        }
    }
    let got: BTreeSet<Uuid> = BehavioralExecutionRepository::behavioral_affinity_lineage(
        &pool, &viewer, &goal, 0.5, 1, 100,
    )
    .await
    .expect("behavioral_affinity_lineage")
    .iter()
    .map(|(root, _, _)| *root)
    .collect();
    assert_eq!(got, want_roots.into_iter().collect());
}

/// The root is the last claim reached over links in force: a retired link
/// further up neither is followed nor keeps the claim below it from being one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflows_root_is_below_a_retired_link(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for offset in STATES {
        let agent = agent(&pool).await;
        let top = seed_public_claim(&pool, agent, "top").await;
        let parent = seed_public_claim(&pool, agent, "parent").await;
        let variant = seed_public_claim(&pool, agent, "variant").await;
        let between = seed_public_claim(&pool, agent, "between").await;
        edge(&pool, variant, between, "variant_of", LIVE).await;
        edge(&pool, between, parent, "variant_of", LIVE).await;
        edge(&pool, parent, top, "variant_of", offset).await;
        // Nearer than the root, over a link that is no longer in force.
        let left = seed_public_claim(&pool, agent, "left").await;
        edge(&pool, variant, left, "variant_of", RETIRED).await;
        let root = WorkflowRepository::find_lineage_root(&pool, &viewer, variant)
            .await
            .expect("find_lineage_root");
        let want = if offset == RETIRED { parent } else { top };
        assert_eq!(root, want, "{offset:?}");
    }
}

/// Both workflow searches show a parent only over a link in force.
#[sqlx::test(migrations = "../../migrations")]
async fn the_workflow_searches_show_no_parent_over_a_retired_link(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    for (n, offset) in STATES.into_iter().enumerate() {
        let agent = agent(&pool).await;
        let content = format!("parented workflow {n}");
        let found = seed_public_claim(&pool, agent, &content).await;
        let parent = seed_public_claim(&pool, agent, "a parent").await;
        let mut vector = vec![0.0_f32; 1536];
        vector[n] = 1.0;
        let literal = format!(
            "[{}]",
            vector
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        sqlx::query(
            "UPDATE claims SET labels = ARRAY['workflow'], embedding = $2::vector WHERE id = $1",
        )
        .bind(found)
        .bind(literal)
        .execute(&pool)
        .await
        .expect("make it a workflow");
        edge(&pool, parent, found, "variant_of", offset).await;
        let want = (offset != RETIRED).then(|| parent.to_string());
        let by_text = WorkflowRepository::find_by_text(&pool, &viewer, &content, 0.0, 10)
            .await
            .expect("find_by_text");
        let by_embedding = WorkflowRepository::find_by_embedding(&pool, &viewer, &vector, 0.0, 10)
            .await
            .expect("find_by_embedding");
        for (search, rows) in [("text", by_text), ("embedding", by_embedding)] {
            let row = rows
                .iter()
                .find(|r| r.claim_id == found)
                .unwrap_or_else(|| panic!("{search} finds it"));
            assert_eq!(row.parent_id, want, "{search} {offset:?}");
        }
    }
}

/// The option that includes retired links follows them and marks each: a link
/// that a live edge gives as well stays unmarked, and without the option no
/// mark is returned.
#[sqlx::test(migrations = "../../migrations")]
async fn a_walk_that_includes_retired_links_marks_them(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for (offset, live_twin) in [
        (LIVE, false),
        (RETIRED, false),
        (RETIRED, true),
        (SCHEDULED, false),
    ] {
        let c = Chain::seed(&pool, offset).await;
        if live_twin {
            edge(&pool, c.past_it, c.near, "elaborates", LIVE).await;
        }
        let every = BTreeSet::from([c.root, c.near, c.past_it, c.far]);
        let marked = offset == RETIRED && !live_twin;
        let links: HashSet<(Uuid, Uuid)> =
            marked.then_some((c.near, c.past_it)).into_iter().collect();
        for (up, include) in [(true, true), (true, false), (false, true), (false, false)] {
            let got = if up {
                LineageRepository::get_lineage_marked_conn(
                    &mut conn, &viewer, c.root, None, None, include,
                )
                .await
            } else {
                LineageRepository::get_descendants_marked_conn(
                    &mut conn, &viewer, c.far, None, None, include,
                )
                .await
            }
            .expect("walk");
            let case = format!("{offset:?} twin {live_twin} up {up} include {include}");
            let ids: BTreeSet<Uuid> = got.claims.keys().copied().collect();
            if include {
                assert_eq!(ids, every, "{case}");
                assert_eq!(got.retired_links, links, "{case}");
            } else {
                let state = if live_twin { LIVE } else { offset };
                assert_eq!(ids, c.reached(up, state), "{case}");
                assert!(got.retired_links.is_empty(), "{case}");
            }
        }
        let chain =
            ProvenanceChainRepository::chain_marked_conn(&mut conn, &viewer, c.root, 8, None, true)
                .await
                .expect("chain_marked_conn");
        let ids: BTreeSet<Uuid> = chain.nodes.iter().map(|n| n.id).collect();
        assert_eq!(ids, every, "chain {offset:?} twin {live_twin}");
        // The chain reports stored edges, so the live twin is an edge beside
        // the retired one and each carries its own state.
        for e in &chain.edges {
            let retired =
                offset == RETIRED && e.source == c.past_it && e.relationship == "supports";
            assert_eq!(e.retired, retired, "{e:?}");
        }
        assert_eq!(chain.edges.len(), 3 + usize::from(live_twin));
    }
}

/// Two parallel edges of one relationship are one chain edge, and one in force
/// makes it live.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_edge_with_a_live_copy_is_not_marked(pool: PgPool) {
    let viewer = public_viewer(&pool).await;
    let agent = agent(&pool).await;
    let root = seed_public_claim(&pool, agent, "root").await;
    let near = seed_public_claim(&pool, agent, "near").await;
    edge(&pool, near, root, "supports", RETIRED).await;
    edge(&pool, near, root, "supports", LIVE).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let chain =
        ProvenanceChainRepository::chain_marked_conn(&mut conn, &viewer, root, 8, None, true)
            .await
            .expect("chain_marked_conn");
    let got: Vec<bool> = chain.edges.iter().map(|e| e.retired).collect();
    assert_eq!(got, [false]);
}
