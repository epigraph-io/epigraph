//! Cluster aggregates are computed over the members the VIEWER can read, never
//! over the whole cluster (backlog 82d84fc9).
//!
//! `graph_clusters` and `cluster_edges` have no tenancy columns, and the
//! clustering job fills their `size`, `mean_betp`, `dominant_frame_id`, `label`
//! and `weight` from every member, private ones included. Serving one tells an
//! outsider how many private claims a cluster holds and what they are believed
//! to be.
//!
//! # The instrument
//!
//! `#[sqlx::test]` hands out a SUPERUSER pool, which bypasses row security, so
//! the predicate `Viewer::splice` renders is the only control here and deleting
//! any one marker is observable. The handlers, on the application role's
//! stamped connection, are covered by
//! `epigraph-api/tests/graph_overview_scoped_read.rs`.
//!
//! # One hidden row at a time
//!
//! A membership or `claim_frames` row inherits its claim's tenancy, so on
//! ordinary data the claim, membership and frame markers mask each other. The
//! `*_marker_*` arms force ONE row's tenancy apart from the others', so exactly
//! one marker can drop it, and seed the same shape private to the viewer's own
//! group beside it, so a predicate that drops everything fails too.

mod viewer_fixture;

use epigraph_db::repos::graph_view::{ClusterOverviewPage, ClusterSummaryRow};
use epigraph_db::visibility::Viewer;
use epigraph_db::GraphViewRepository;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    public_viewer, seed_agent_with_group, seed_group_claim, seed_human_operator, seed_public_claim,
    verb_team_group, verb_team_group_add, world_group,
};

struct Cast {
    outsider: Viewer,
    owner: Viewer,
    /// The outsider's own group.
    mine: (Uuid, Uuid),
    /// The owner's group: what the outsider cannot read.
    theirs: (Uuid, Uuid),
    world: Uuid,
}

async fn cast(pool: &PgPool) -> Cast {
    let mine = seed_agent_with_group(pool, "gco-mine").await;
    let theirs = seed_agent_with_group(pool, "gco-theirs").await;
    Cast {
        outsider: Viewer::resolve(pool, mine.0).await.expect("resolve"),
        owner: Viewer::resolve(pool, theirs.0).await.expect("resolve"),
        mine,
        theirs,
        world: world_group(pool).await,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Who {
    Public,
    Mine,
    Theirs,
}

impl Cast {
    fn tenancy(&self, who: Who) -> (&'static str, Uuid) {
        match who {
            Who::Public => ("public", self.world),
            Who::Mine => ("group", self.mine.1),
            Who::Theirs => ("group", self.theirs.1),
        }
    }

    async fn claim(&self, pool: &PgPool, who: Who, betp: Option<f64>) -> Uuid {
        let content = format!("gco {}", Uuid::new_v4());
        let id = match who {
            Who::Public => seed_public_claim(pool, self.mine.0, &content).await,
            Who::Mine => seed_group_claim(pool, self.mine.0, self.mine.1, &content).await,
            Who::Theirs => seed_group_claim(pool, self.theirs.0, self.theirs.1, &content).await,
        };
        sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
            .bind(id)
            .bind(betp)
            .execute(pool)
            .await
            .expect("set betp");
        id
    }

    /// Force the tenancy of `table`'s rows where `column = key`, and read it
    /// back: a trigger that undid it would make the arm vacuous.
    async fn force(&self, pool: &PgPool, table: &str, column: &str, key: Uuid, who: Who) {
        let (visibility, group) = self.tenancy(who);
        sqlx::query(&format!(
            "UPDATE {table} SET visibility = $2, owner_group_id = $3 WHERE {column} = $1"
        ))
        .bind(key)
        .bind(visibility)
        .bind(group)
        .execute(pool)
        .await
        .expect("force tenancy");
        let got: Vec<(String, Uuid)> = sqlx::query_as(&format!(
            "SELECT visibility::text, owner_group_id FROM {table} WHERE {column} = $1"
        ))
        .bind(key)
        .fetch_all(pool)
        .await
        .expect("read back tenancy");
        assert!(
            !got.is_empty() && got.iter().all(|(v, g)| v == visibility && *g == group),
            "CALIBRATION: the forced tenancy of {table} must stick; got {got:?}"
        );
    }
}

async fn run(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO graph_cluster_runs (run_id, cluster_count) VALUES ($1, 1)")
        .bind(id)
        .execute(pool)
        .await
        .expect("seed run");
    id
}

/// A cluster whose STORED aggregates match nothing a test expects.
async fn cluster(pool: &PgPool, run: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_clusters (id, run_id, label, size, mean_betp, dominant_type) \
         VALUES ($1, $2, 'STORED', 999, 0.999, 'claim')",
    )
    .bind(id)
    .bind(run)
    .execute(pool)
    .await
    .expect("seed cluster");
    id
}

async fn join(pool: &PgPool, run: Uuid, cluster: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id) VALUES ($1, $2, $3)",
    )
    .bind(claim)
    .bind(cluster)
    .bind(run)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// Two frames, lower id first.
async fn frames(pool: &PgPool) -> (Uuid, Uuid) {
    let mut ids = Vec::new();
    for i in 0..2 {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) \
             RETURNING id",
        )
        .bind(format!("gco frame {i} {}", Uuid::new_v4()))
        .fetch_one(pool)
        .await
        .expect("seed frame");
        ids.push(id);
    }
    ids.sort();
    (ids[0], ids[1])
}

async fn in_frame(pool: &PgPool, claim: Uuid, frame: Uuid) {
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("seed claim_frames");
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

async fn overview(
    pool: &PgPool,
    viewer: &Viewer,
    run: Uuid,
    min_size: Option<i32>,
    limit: Option<i64>,
) -> ClusterOverviewPage {
    let page = GraphViewRepository::cluster_overview(pool, viewer, run, false, min_size, limit)
        .await
        .expect("cluster_overview");
    if limit.is_none() {
        // A limit selects another statement. One that cuts nothing must give
        // the same answer, so every arm below holds for both statements.
        let paged =
            GraphViewRepository::cluster_overview(pool, viewer, run, false, min_size, Some(10_000))
                .await
                .expect("cluster_overview with a limit");
        assert_eq!(paged.clusters, page.clusters, "with and without a limit");
        assert_eq!(paged.total, page.total, "with and without a limit");
    }
    page
}

fn row(
    cluster_id: Uuid,
    label: impl Into<String>,
    size: i32,
    mean_betp: Option<f64>,
    dominant_frame_id: Option<Uuid>,
) -> ClusterSummaryRow {
    ClusterSummaryRow {
        cluster_id,
        label: label.into(),
        size,
        mean_betp,
        dominant_frame_id,
    }
}

/// Every aggregate, the order, and the total differ between an outsider and an
/// owner exactly by the owner's private members.
///
/// `mixed` holds one public member (betp 0.25, frame F1) and three private ones
/// (betp 0.75, frame F2); `open` two public members, one without a betp;
/// `sealed` one private member. The private members flip `mixed`'s mean, its
/// dominant frame, its label and its rank, and `sealed` exists only for the
/// owner.
#[sqlx::test(migrations = "../../migrations")]
async fn every_aggregate_is_over_the_members_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool).await;
    let (f1, f2) = frames(&pool).await;
    let r = run(&pool).await;
    let (mixed, open, sealed) = (
        cluster(&pool, r).await,
        cluster(&pool, r).await,
        cluster(&pool, r).await,
    );
    let public = c.claim(&pool, Who::Public, Some(0.25)).await;
    in_frame(&pool, public, f1).await;
    join(&pool, r, mixed, public).await;
    for _ in 0..3 {
        let private = c.claim(&pool, Who::Theirs, Some(0.75)).await;
        in_frame(&pool, private, f2).await;
        join(&pool, r, mixed, private).await;
    }
    for betp in [Some(0.5), None] {
        let id = c.claim(&pool, Who::Public, betp).await;
        join(&pool, r, open, id).await;
    }
    let id = c.claim(&pool, Who::Theirs, Some(0.125)).await;
    join(&pool, r, sealed, id).await;

    let seen_by_outsider = vec![
        row(open, "cluster-1", 2, Some(0.5), None),
        row(mixed, f1.to_string(), 1, Some(0.25), Some(f1)),
    ];
    for viewer in [&c.outsider, &public_viewer(&pool).await] {
        let page = overview(&pool, viewer, r, None, None).await;
        assert_eq!(page.clusters, seen_by_outsider);
        assert_eq!(
            page.total, 2,
            "a cluster with no readable member is not counted"
        );
    }

    let page = overview(&pool, &c.owner, r, None, None).await;
    assert_eq!(
        page.clusters,
        vec![
            row(mixed, f2.to_string(), 4, Some(0.625), Some(f2)),
            row(open, "cluster-2", 2, Some(0.5), None),
            row(sealed, "cluster-3", 1, Some(0.125), None),
        ],
        "CALIBRATION: the owner's private members count for the owner"
    );
    assert_eq!(page.total, 3);

    // The bounds compare the viewer's sizes, not the stored 999 or the owner's
    // 4, and `total` is taken before them, even when nothing is selected.
    let page = overview(&pool, &c.outsider, r, Some(2), None).await;
    assert_eq!(page.clusters, seen_by_outsider[..1]);
    assert_eq!(page.total, 2);
    let page = overview(&pool, &c.outsider, r, None, Some(1)).await;
    assert_eq!(page.clusters, seen_by_outsider[..1]);
    assert_eq!(page.total, 2);
    let page = overview(&pool, &c.outsider, r, Some(3), None).await;
    assert_eq!(page.clusters, []);
    assert_eq!(page.total, 2);

    // `cluster_visible_size` is the same count, and 0 for a cluster the viewer
    // can read nothing of, for one that does not exist, and for another run.
    let size = |viewer, cluster, run| {
        let pool = pool.clone();
        async move {
            GraphViewRepository::cluster_visible_size(&pool, viewer, cluster, run)
                .await
                .expect("cluster_visible_size")
        }
    };
    assert_eq!(size(&c.outsider, mixed, r).await, 1);
    assert_eq!(size(&c.owner, mixed, r).await, 4);
    assert_eq!(size(&c.outsider, sealed, r).await, 0);
    assert_eq!(size(&c.owner, sealed, r).await, 1);
    assert_eq!(size(&c.owner, Uuid::new_v4(), r).await, 0);
    assert_eq!(size(&c.owner, mixed, Uuid::new_v4()).await, 0);
}

/// A member counts once, under its lowest frame, and a run is counted alone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_of_two_frames_and_two_runs_counts_once(pool: PgPool) {
    let c = cast(&pool).await;
    let (f1, f2) = frames(&pool).await;
    let (r, earlier) = (run(&pool).await, run(&pool).await);
    let (here, there) = (cluster(&pool, r).await, cluster(&pool, earlier).await);
    let both = c.claim(&pool, Who::Public, Some(0.5)).await;
    in_frame(&pool, both, f1).await;
    in_frame(&pool, both, f2).await;
    join(&pool, r, here, both).await;
    join(&pool, earlier, there, both).await;

    assert_eq!(
        overview(&pool, &c.outsider, r, None, None).await.clusters,
        vec![row(here, f1.to_string(), 1, Some(0.5), Some(f1))]
    );
}

/// Two frames holding equally many readable members: the lower id is dominant.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dominant_frame_tie_goes_to_the_lower_frame_id(pool: PgPool) {
    let c = cast(&pool).await;
    let (f1, f2) = frames(&pool).await;
    let r = run(&pool).await;
    let only = cluster(&pool, r).await;
    for frame in [f2, f1, f1, f2] {
        let id = c.claim(&pool, Who::Public, None).await;
        in_frame(&pool, id, frame).await;
        join(&pool, r, only, id).await;
    }
    assert_eq!(
        overview(&pool, &c.outsider, r, None, None).await.clusters,
        vec![row(only, f1.to_string(), 4, None, Some(f1))]
    );
}

/// The frameless label of a degraded run is the job's `unframed`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_degraded_run_labels_a_frameless_cluster_unframed(pool: PgPool) {
    let c = cast(&pool).await;
    let r = run(&pool).await;
    let only = cluster(&pool, r).await;
    let id = c.claim(&pool, Who::Public, None).await;
    join(&pool, r, only, id).await;

    let page = GraphViewRepository::cluster_overview(&pool, &c.outsider, r, true, None, None)
        .await
        .expect("cluster_overview");
    assert_eq!(page.clusters, vec![row(only, "unframed", 1, None, None)]);
}

/// The membership marker alone: a PUBLIC claim whose membership row is private.
#[sqlx::test(migrations = "../../migrations")]
async fn the_membership_marker_drops_a_private_membership_of_a_public_claim(pool: PgPool) {
    let c = cast(&pool).await;
    let r = run(&pool).await;
    let only = cluster(&pool, r).await;
    for (who, betp) in [(Who::Public, 0.25), (Who::Mine, 0.75), (Who::Theirs, 1.0)] {
        let id = c.claim(&pool, Who::Public, Some(betp)).await;
        join(&pool, r, only, id).await;
        c.force(&pool, "claim_cluster_membership", "claim_id", id, who)
            .await;
    }
    assert_eq!(
        overview(&pool, &c.outsider, r, None, None).await.clusters,
        vec![row(only, "cluster-1", 2, Some(0.5), None)]
    );
    let size = GraphViewRepository::cluster_visible_size(&pool, &c.outsider, only, r).await;
    assert_eq!(size.expect("size"), 2);
}

/// The claims marker alone: a PRIVATE claim whose membership row is public.
#[sqlx::test(migrations = "../../migrations")]
async fn the_claim_marker_drops_a_private_claim_with_a_public_membership(pool: PgPool) {
    let c = cast(&pool).await;
    let r = run(&pool).await;
    let only = cluster(&pool, r).await;
    for (who, betp) in [(Who::Public, 0.25), (Who::Mine, 0.75), (Who::Theirs, 1.0)] {
        let id = c.claim(&pool, who, Some(betp)).await;
        join(&pool, r, only, id).await;
        c.force(
            &pool,
            "claim_cluster_membership",
            "claim_id",
            id,
            Who::Public,
        )
        .await;
    }
    assert_eq!(
        overview(&pool, &c.outsider, r, None, None).await.clusters,
        vec![row(only, "cluster-1", 2, Some(0.5), None)]
    );
    let size = GraphViewRepository::cluster_visible_size(&pool, &c.outsider, only, r).await;
    assert_eq!(size.expect("size"), 2);
}

/// The `claim_frames` marker alone: a public member whose frame row is private.
#[sqlx::test(migrations = "../../migrations")]
async fn the_frame_marker_drops_a_private_frame_row_of_a_public_claim(pool: PgPool) {
    let c = cast(&pool).await;
    let (f1, _) = frames(&pool).await;
    let r = run(&pool).await;
    for (who, want) in [(Who::Mine, Some(f1)), (Who::Theirs, None)] {
        let only = cluster(&pool, r).await;
        let id = c.claim(&pool, Who::Public, None).await;
        in_frame(&pool, id, f1).await;
        c.force(&pool, "claim_frames", "claim_id", id, who).await;
        join(&pool, r, only, id).await;
        let page = overview(&pool, &c.outsider, r, None, None).await;
        let got = page.clusters.iter().find(|x| x.cluster_id == only);
        assert_eq!(got.expect("a public member").dominant_frame_id, want);
    }
}

/// A page that holds a small share of the members finds their frames another
/// way, under the same two rules: the `claim_frames` row and the frame itself
/// must be readable. The first cluster has two members, the 17 others one each,
/// so a page of one cluster holds 2 of 19 members.
#[sqlx::test(migrations = "../../migrations")]
async fn a_small_page_names_only_a_frame_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool).await;
    for (table, column) in [("claim_frames", "frame_id"), ("frames", "id")] {
        let (f1, _) = frames(&pool).await;
        let r = run(&pool).await;
        let first = cluster(&pool, r).await;
        for _ in 0..2 {
            let id = c.claim(&pool, Who::Public, None).await;
            in_frame(&pool, id, f1).await;
            join(&pool, r, first, id).await;
        }
        for _ in 0..17 {
            let other = cluster(&pool, r).await;
            let id = c.claim(&pool, Who::Public, None).await;
            join(&pool, r, other, id).await;
        }
        for (who, want) in [(Who::Mine, Some(f1)), (Who::Theirs, None)] {
            c.force(&pool, table, column, f1, who).await;
            let page = overview(&pool, &c.outsider, r, None, Some(1)).await;
            let got: Vec<_> = page
                .clusters
                .iter()
                .map(|x| (x.cluster_id, x.size, x.dominant_frame_id))
                .collect();
            assert_eq!(got, vec![(first, 2, want)], "{table}");
        }
    }
}

/// An inter-cluster weight counts an edge only when the edge, both endpoint
/// claims and both membership rows are readable. Each of the five hidden edges
/// has exactly ONE unreadable part, so each marker is pinned on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_weight_counts_only_edges_readable_in_every_part(pool: PgPool) {
    const PARTS: [&str; 5] = [
        "edge",
        "source claim",
        "target claim",
        "source membership",
        "target membership",
    ];
    let c = cast(&pool).await;
    let r = run(&pool).await;
    let (x, y) = (cluster(&pool, r).await, cluster(&pool, r).await);
    let (a, b) = (x.min(y), x.max(y));

    let mut readable = 0;
    for (part, who) in PARTS
        .into_iter()
        .flat_map(|p| [(p, Who::Mine), (p, Who::Theirs)])
    {
        let end = |name: &str| if part == name { who } else { Who::Public };
        let source = c.claim(&pool, end("source claim"), None).await;
        let target = c.claim(&pool, end("target claim"), None).await;
        join(&pool, r, x, source).await;
        join(&pool, r, y, target).await;
        for (claim, name) in [(source, "source membership"), (target, "target membership")] {
            c.force(
                &pool,
                "claim_cluster_membership",
                "claim_id",
                claim,
                end(name),
            )
            .await;
        }
        let id = edge(&pool, source, target, "supports").await;
        sqlx::query("UPDATE edges SET co_owner_group_id = NULL, visibility = 'public', owner_group_id = $2 WHERE id = $1")
            .bind(id)
            .bind(c.world)
            .execute(&pool)
            .await
            .expect("clear the co-owner");
        c.force(&pool, "edges", "id", id, end("edge")).await;

        readable += i32::from(who == Who::Mine);
        let edges = GraphViewRepository::cluster_overview_edges(
            &pool,
            &c.outsider,
            r,
            &["supports"],
            None,
            None,
        )
        .await
        .expect("cluster_overview_edges");
        let got: Vec<_> = edges.iter().map(|e| (e.a, e.b, e.weight)).collect();
        assert_eq!(
            got,
            vec![(a, b, readable)],
            "after an edge whose {part} belongs to {}",
            if who == Who::Mine {
                "the viewer"
            } else {
                "a stranger"
            }
        );
    }
}

/// The relationship list, the direction, the induced restriction and the limit.
#[sqlx::test(migrations = "../../migrations")]
async fn edges_are_counted_per_pair_heaviest_first_and_restricted_to_among(pool: PgPool) {
    let c = cast(&pool).await;
    let r = run(&pool).await;
    let mut clusters = [
        cluster(&pool, r).await,
        cluster(&pool, r).await,
        cluster(&pool, r).await,
    ];
    clusters.sort();
    let [x, y, z] = clusters;
    let mut member = Vec::new();
    for k in clusters {
        let id = c.claim(&pool, Who::Public, None).await;
        join(&pool, r, k, id).await;
        member.push(id);
    }
    let inside = c.claim(&pool, Who::Public, None).await;
    join(&pool, r, x, inside).await;
    edge(&pool, member[0], member[1], "supports").await;
    // Both directions of a pair, and two relationships, add up.
    edge(&pool, member[1], member[2], "supports").await;
    edge(&pool, member[2], member[1], "contradicts").await;
    // Neither of these is an inter-cluster edge of the asked relationships.
    edge(&pool, member[0], member[2], "elaborates").await;
    edge(&pool, member[0], inside, "supports").await;

    let get = |among: Option<Vec<Uuid>>, limit| {
        let (pool, viewer) = (pool.clone(), &c.outsider);
        async move {
            GraphViewRepository::cluster_overview_edges(
                &pool,
                viewer,
                r,
                &["supports", "contradicts"],
                among.as_deref(),
                limit,
            )
            .await
            .expect("cluster_overview_edges")
            .into_iter()
            .map(|e| (e.a, e.b, e.weight))
            .collect::<Vec<_>>()
        }
    };
    assert_eq!(get(None, None).await, vec![(y, z, 2), (x, y, 1)]);
    assert_eq!(get(None, Some(1)).await, vec![(y, z, 2)]);
    assert_eq!(get(Some(vec![x, y]), None).await, vec![(x, y, 1)]);
    assert_eq!(get(Some(vec![]), None).await, vec![]);
}

/// Of the edges between two PUBLIC members, only the readable ones come back,
/// whether or not the allowlist shows them.
#[sqlx::test(migrations = "../../migrations")]
async fn node_edges_drop_a_private_edge_between_public_members(pool: PgPool) {
    let c = cast(&pool).await;
    let source = c.claim(&pool, Who::Public, None).await;
    let target = c.claim(&pool, Who::Public, None).await;
    for relationship in ["supports", "same_source"] {
        for who in [Who::Public, Who::Mine, Who::Theirs] {
            let id = edge(&pool, source, target, relationship).await;
            c.force(&pool, "edges", "id", id, who).await;
        }
    }
    // An edge that leaves the node set.
    let outside = c.claim(&pool, Who::Public, None).await;
    edge(&pool, source, outside, "supports").await;

    let allowlist = ["supports".to_string()];
    for (allowlist, allowed) in [(Some(&allowlist[..]), 2), (None, 4)] {
        let rows = GraphViewRepository::cluster_node_edges(
            &pool,
            &c.outsider,
            &[source, target],
            allowlist,
        )
        .await
        .expect("cluster_node_edges");
        assert_eq!(rows.len(), 4, "the public and own edges only: {rows:?}");
        assert!(rows
            .iter()
            .all(|e| (e.source_id, e.target_id) == (source, target)));
        assert_eq!(rows.iter().filter(|e| e.is_allowed).count(), allowed);
    }
}

/// An edge owned by one group and co-owned by another is readable only by a
/// member of BOTH, in the overview weights and in the expansion. Both endpoints
/// are public, so the edge's own two owners are all that can hide it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_co_owned_edge_needs_membership_in_both_groups(pool: PgPool) {
    let c = cast(&pool).await;
    let (in_a, _) = seed_human_operator(&pool, "gco-a").await;
    let (in_b, _) = seed_human_operator(&pool, "gco-b").await;
    let (in_both, _) = seed_human_operator(&pool, "gco-both").await;
    let a = verb_team_group(&pool, "gco team a", in_a).await;
    let b = verb_team_group(&pool, "gco team b", in_b).await;
    for team in [a, b] {
        verb_team_group_add(&pool, team, in_both, "reader").await;
    }

    let r = run(&pool).await;
    let (x, y) = (cluster(&pool, r).await, cluster(&pool, r).await);
    let source = c.claim(&pool, Who::Public, None).await;
    let target = c.claim(&pool, Who::Public, None).await;
    join(&pool, r, x, source).await;
    join(&pool, r, y, target).await;
    let id = edge(&pool, source, target, "supports").await;

    // Either group in either column: the predicate may not check one of them.
    for (owner, co_owner) in [(a, b), (b, a)] {
        let stored: (String, Uuid, Option<Uuid>) = sqlx::query_as(
            "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = $3 \
             WHERE id = $1 RETURNING visibility::text, owner_group_id, co_owner_group_id",
        )
        .bind(id)
        .bind(owner)
        .bind(co_owner)
        .fetch_one(&pool)
        .await
        .expect("co-own the edge");
        assert_eq!(
            stored,
            ("group".to_string(), owner, Some(co_owner)),
            "CALIBRATION: the forced ownership must stick"
        );

        for (who, agent, seen) in [("a", in_a, 0), ("b", in_b, 0), ("both", in_both, 1)] {
            let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
            let weights = GraphViewRepository::cluster_overview_edges(
                &pool,
                &viewer,
                r,
                &["supports"],
                None,
                None,
            )
            .await
            .expect("cluster_overview_edges");
            assert_eq!(weights.len(), seen, "overview, a member of {who}");
            let edges =
                GraphViewRepository::cluster_node_edges(&pool, &viewer, &[source, target], None)
                    .await
                    .expect("cluster_node_edges");
            assert_eq!(edges.len(), seen, "expand, a member of {who}");
        }
    }
}

/// A node's `frame_id` is the lowest frame the VIEWER can read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_does_not_carry_a_frame_from_a_private_frame_row(pool: PgPool) {
    let c = cast(&pool).await;
    let (f1, f2) = frames(&pool).await;
    let r = run(&pool).await;
    for (who, want) in [(Who::Mine, f1), (Who::Theirs, f2)] {
        let only = cluster(&pool, r).await;
        let id = c.claim(&pool, Who::Public, None).await;
        in_frame(&pool, id, f1).await;
        in_frame(&pool, id, f2).await;
        // After both inserts: an insert re-stamps the claim's other rows.
        c.force(&pool, "claim_frames", "frame_id", f1, who).await;
        join(&pool, r, only, id).await;
        let nodes = GraphViewRepository::expand_cluster_nodes(&pool, &c.outsider, only, r, &[], 10)
            .await
            .expect("expand_cluster_nodes");
        let got: Vec<_> = nodes.iter().map(|n| (n.id, n.frame_id)).collect();
        assert_eq!(got, vec![(id, Some(want))]);
    }
}

/// The overview as one statement that aggregates EVERY readable member, frames
/// included, and only then ranks and cuts. `cluster_overview` chooses its page
/// from the sizes first; this is the reference it must agree with.
const AGGREGATE_THEN_CUT: &str = "WITH by_frame AS (
    SELECT m.cluster_id, f.frame_id,
           COUNT(*) AS members,
           SUM(c.pignistic_prob) AS betp_sum,
           COUNT(c.pignistic_prob) AS betp_count
    FROM claim_cluster_membership m
    JOIN claims c ON c.id = m.claim_id
    LEFT JOIN (
        SELECT DISTINCT ON (cf.claim_id) cf.claim_id, cf.frame_id
        FROM claim_frames cf
        WHERE true /* {VISIBILITY:cf} */
        ORDER BY cf.claim_id, cf.frame_id
    ) f ON f.claim_id = c.id
    WHERE m.run_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:c} */
    GROUP BY m.cluster_id, f.frame_id
),
agg AS (
    SELECT cluster_id,
           SUM(members)::int4 AS size,
           (SUM(betp_sum) / NULLIF(SUM(betp_count), 0)::float8)::float8 AS mean_betp,
           (array_agg(frame_id ORDER BY members DESC, frame_id)
    FILTER (WHERE frame_id IS NOT NULL))[1] AS dominant_frame_id
    FROM by_frame
    GROUP BY cluster_id
),
ranked AS (
    SELECT cluster_id, size, mean_betp, dominant_frame_id,
           row_number() OVER (ORDER BY size DESC, cluster_id) AS pos
    FROM agg
),
page AS (
    SELECT * FROM ranked
    WHERE $3::int4 IS NULL OR size >= $3::int4
    ORDER BY pos
    LIMIT $4::int8
)
SELECT (SELECT COUNT(*) FROM ranked)::int8 AS total,
       p.cluster_id,
       CASE WHEN p.cluster_id IS NULL THEN NULL
WHEN p.dominant_frame_id IS NOT NULL THEN p.dominant_frame_id::text
WHEN $2::bool THEN 'unframed'
ELSE 'cluster-' || p.pos
       END AS label,
       p.size, p.mean_betp, p.dominant_frame_id
FROM (SELECT 1) AS one
LEFT JOIN page p ON true
ORDER BY p.pos";

/// Choosing the page before computing its means and frames changes no answer:
/// same rows, order, labels, sizes, means, frames and total as
/// [`AGGREGATE_THEN_CUT`], for viewers who read much and little, at every cut
/// (ties at the cut included), and whatever `graph_clusters.size` says.
#[sqlx::test(migrations = "../../migrations")]
async fn the_page_equals_aggregating_everything_first(pool: PgPool) {
    type Row = (
        i64,
        Option<Uuid>,
        Option<String>,
        Option<i32>,
        Option<f64>,
        Option<Uuid>,
    );
    let c = cast(&pool).await;
    let (low, high) = frames(&pool).await;
    let r = run(&pool).await;
    let elsewhere = run(&pool).await;
    // A fixed pseudo-random corpus: small clusters, so sizes tie often. Most
    // claims are the owner's; few are public.
    let mut state = 7_u64;
    let mut next = |n: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) % n
    };
    let mut previous = cluster(&pool, elsewhere).await;
    for _ in 0..30 {
        let k = cluster(&pool, r).await;
        for _ in 0..=next(6) {
            let who = match next(10) {
                0 => Who::Public,
                1..=3 => Who::Mine,
                _ => Who::Theirs,
            };
            // Sixty-fourths add up exactly, so a mean does not depend on the
            // order the rows are summed in.
            #[allow(clippy::cast_precision_loss)]
            let betp = (next(5) > 0).then(|| next(65) as f64 / 64.0);
            let id = c.claim(&pool, who, betp).await;
            join(&pool, r, k, id).await;
            // Another run's rows on this run's clusters must not count.
            join(&pool, elsewhere, previous, id).await;
            for frame in [low, high] {
                if next(3) == 0 {
                    in_frame(&pool, id, frame).await;
                }
            }
            if who == Who::Public && next(2) == 0 {
                sqlx::query(
                    "UPDATE claim_frames SET visibility = 'group', owner_group_id = $2 \
                     WHERE claim_id = $1",
                )
                .bind(id)
                .bind(c.theirs.1)
                .execute(&pool)
                .await
                .expect("hide the frame rows");
            }
        }
        previous = k;
    }

    let public = public_viewer(&pool).await;
    let viewers = [
        ("outsider", &c.outsider),
        ("owner", &c.owner),
        ("public", &public),
    ];
    let mut ties = 0;
    let mut stale = 0;
    // Pages at and above the share of the members where the statement changes
    // how it finds their frames.
    let (mut narrow, mut wide) = (0, 0);
    // What the job stored; a size too small; a size that reverses the order.
    for stored in [
        "(SELECT COUNT(*) FROM claim_cluster_membership m WHERE m.cluster_id = k.id AND m.run_id = k.run_id)",
        "1",
        "1000 - (SELECT COUNT(*) FROM claim_cluster_membership m WHERE m.cluster_id = k.id AND m.run_id = k.run_id)",
    ] {
        sqlx::query(&format!("UPDATE graph_clusters k SET size = {stored}"))
            .execute(&pool)
            .await
            .expect("set the stored sizes");
        let stored: std::collections::HashMap<Uuid, i32> =
            sqlx::query_as("SELECT id, size FROM graph_clusters WHERE run_id = $1")
                .bind(r)
                .fetch_all(&pool)
                .await
                .expect("stored sizes")
                .into_iter()
                .collect();
        for (name, viewer) in viewers {
            let every = overview(&pool, viewer, r, None, None).await.clusters;
            assert!(every.len() > 5, "CALIBRATION: {name} reads {}", every.len());
            for limit in [
                None,
                Some(1),
                Some(2),
                Some(3),
                Some(5),
                Some(8),
                Some(13),
                Some(500),
            ] {
                if let Some(n) = limit.and_then(|n: i64| usize::try_from(n).ok()) {
                    if n < every.len() {
                        let (page, rest) = every.split_at(n);
                        ties += usize::from(page[n - 1].size == rest[0].size);
                        let members = |k: &[ClusterSummaryRow]| k.iter().map(|k| k.size).sum::<i32>();
                        if members(page) * 8 > members(&every) {
                            wide += 1;
                        } else {
                            narrow += 1;
                        }
                        stale += usize::from(page.iter().any(|k| {
                            stored[&k.cluster_id] < k.size
                                || rest
                                    .iter()
                                    .any(|x| stored[&x.cluster_id] > stored[&k.cluster_id])
                        }));
                    }
                }
                for min_size in [None, Some(1), Some(2), Some(3), Some(99)] {
                    for degraded in [false, true] {
                        let sql = viewer.splice(AGGREGATE_THEN_CUT, 5);
                        let mut q = sqlx::query_as::<_, Row>(&sql)
                            .bind(r)
                            .bind(degraded)
                            .bind(min_size)
                            .bind(limit);
                        if let Some(g) = viewer.group_bind() {
                            q = q.bind(g);
                        }
                        let expected = q.fetch_all(&pool).await.expect("reference");
                        let page = GraphViewRepository::cluster_overview(
                            &pool, viewer, r, degraded, min_size, limit,
                        )
                        .await
                        .expect("cluster_overview");
                        let what = format!("{name}, limit {limit:?}, min_size {min_size:?}");
                        assert_eq!(page.total, expected[0].0, "{what}");
                        let expected: Vec<ClusterSummaryRow> = expected
                            .into_iter()
                            .filter_map(|(_, id, label, size, mean, frame)| {
                                Some(row(id?, label?, size?, mean, frame))
                            })
                            .collect();
                        assert_eq!(page.clusters, expected, "{what}");
                    }
                }
            }
        }
    }
    assert!(
        narrow > 2 && wide > 10,
        "CALIBRATION: pages of both kinds; {narrow} narrow, {wide} wide"
    );
    assert!(ties > 10, "CALIBRATION: sizes tie at the cut; {ties}");
    assert!(
        stale > 10,
        "CALIBRATION: the stored sizes would pick another page; {stale}"
    );
}
