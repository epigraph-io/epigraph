//! The `edges` rows a graph projection walks are filtered by the viewer, and
//! not only the `claims` rows it returns (`F-edges-unfiltered`,
//! `F-atom-count-cardinality`).
//!
//! # The instrument
//!
//! `#[sqlx::test]` hands out a SUPERUSER pool, which bypasses row security. So
//! the in-query predicate `Viewer::splice` renders is the ONLY control on every
//! statement here, and deleting a marker is directly observable. That is the
//! property these tests need: on a stamped application-role session the edge
//! policies would hide the same rows, and a test run there could not tell a
//! filtered statement from an unfiltered one.
//!
//! # Hidden edges join two PUBLIC claims
//!
//! Every hidden edge below is built with [`hidden`], which forces the edge's
//! own tenancy to a stranger's group AFTER the insert. Migration 070's trigger
//! would otherwise stamp the edge with the meet of its endpoints, so an edge to
//! a private claim would be private, and the `claims` predicate (which these
//! statements already carried) would hide the row for a reason unrelated to the
//! one under test. Between two public claims only the edge predicate can act.
//!
//! # Every negative arm has a calibration partner
//!
//! A statement that drops every edge satisfies "the hidden edge is absent" too.
//! So each arm also seeds an edge private to the VIEWER's own group between
//! public claims, and asserts it IS walked. Only a predicate that admits the
//! viewer's groups passes both.

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, GraphViewRepository};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    seed_agent_with_group, seed_frame, seed_group_claim, seed_public_claim, set_claim_embedding,
    world_group,
};

// ── fixtures ──

struct Cast {
    viewer: Viewer,
    viewer_agent: Uuid,
    viewer_group: Uuid,
    stranger: Uuid,
    stranger_group: Uuid,
}

async fn cast(pool: &PgPool, label: &str) -> Cast {
    let (viewer_agent, viewer_group) = seed_agent_with_group(pool, &format!("{label}-mine")).await;
    let (stranger, stranger_group) = seed_agent_with_group(pool, &format!("{label}-theirs")).await;
    let viewer = Viewer::resolve(pool, viewer_agent).await.expect("resolve");
    assert!(
        viewer
            .group_bind()
            .is_some_and(|g| g.contains(&viewer_group)),
        "CALIBRATION: the viewer must be scoped to its own group, or every \
         calibration arm below is vacuous"
    );
    Cast {
        viewer,
        viewer_agent,
        viewer_group,
        stranger,
        stranger_group,
    }
}

/// An edge `source -> target` of `relationship`, with its tenancy FORCED to
/// `(visibility, owner)` after the insert (the trigger only fires on an update
/// of the endpoints, so the forced columns stick).
async fn edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    visibility: &str,
    owner: Uuid,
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
    let (v, o): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read back edge tenancy");
    assert_eq!(
        (v.as_str(), o),
        (visibility, owner),
        "CALIBRATION: the forced edge tenancy must stick"
    );
    id
}

/// An edge only the STRANGER's group may read, between whatever endpoints.
async fn hidden(pool: &PgPool, c: &Cast, source: Uuid, target: Uuid, rel: &str) -> Uuid {
    edge(pool, source, target, rel, "group", c.stranger_group).await
}

/// An edge private to the VIEWER's own group: the calibration partner.
async fn mine(pool: &PgPool, c: &Cast, source: Uuid, target: Uuid, rel: &str) -> Uuid {
    edge(pool, source, target, rel, "group", c.viewer_group).await
}

async fn public_edge(pool: &PgPool, source: Uuid, target: Uuid, rel: &str) -> Uuid {
    let world = world_group(pool).await;
    edge(pool, source, target, rel, "public", world).await
}

async fn claim(pool: &PgPool, c: &Cast, content: &str) -> Uuid {
    seed_public_claim(pool, c.viewer_agent, content).await
}

struct Run {
    run_id: Uuid,
    cluster_id: Uuid,
    neighborhood_id: Uuid,
}

/// A clustering run with one cluster and one neighborhood. None of the three
/// metadata tables carries tenancy columns.
async fn seed_run(pool: &PgPool) -> Run {
    let run_id = Uuid::new_v4();
    let cluster_id = Uuid::new_v4();
    let neighborhood_id = Uuid::new_v4();
    let theme_id = Uuid::new_v4();
    sqlx::query("INSERT INTO claim_themes (id, label) VALUES ($1, 'edge-scope-theme')")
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
         VALUES ($1, $2, 'cluster-0', 2, 0.5, 'claim', FALSE)",
    )
    .bind(cluster_id)
    .bind(run_id)
    .execute(pool)
    .await
    .expect("seed cluster");
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size, mean_betp) \
         VALUES ($1, $2, $3, 'neighborhood-0', 2, 0.5)",
    )
    .bind(neighborhood_id)
    .bind(run_id)
    .bind(theme_id)
    .execute(pool)
    .await
    .expect("seed neighborhood");
    Run {
        run_id,
        cluster_id,
        neighborhood_id,
    }
}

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
}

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
}

async fn set_pignistic(pool: &PgPool, claim: Uuid, p: f64) {
    sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
        .bind(claim)
        .bind(p)
        .execute(pool)
        .await
        .expect("set pignistic_prob");
}

fn probe_vector(x: f32) -> String {
    let v: Vec<String> = (0..1536).map(|_| format!("{x}")).collect();
    format!("[{}]", v.join(","))
}

// ── expand_cluster_nodes ──

/// The degree ordering counts only the edges the viewer may read.
///
/// `busy` has three hidden edges and the higher pignistic probability; `quiet`
/// has two edges private to the viewer's own group. With `budget = 1` the one
/// node returned is the higher-degree one, so:
///
/// - an unfiltered degree returns `busy` (3 > 2);
/// - a predicate that drops every edge ties both at 0 and the pignistic
///   tie-break returns `busy`;
/// - only a degree that counts exactly the viewer's edges returns `quiet`.
#[sqlx::test(migrations = "../../migrations")]
async fn expand_cluster_degree_counts_only_edges_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "ev-expand").await;
    let busy = claim(&pool, &c, "ev expand: busy member").await;
    let quiet = claim(&pool, &c, "ev expand: quiet member").await;
    set_pignistic(&pool, busy, 0.9).await;
    set_pignistic(&pool, quiet, 0.1).await;
    for i in 0..3 {
        let far = claim(&pool, &c, &format!("ev expand: far {i}")).await;
        hidden(&pool, &c, busy, far, "supports").await;
    }
    for i in 0..2 {
        let far = claim(&pool, &c, &format!("ev expand: near {i}")).await;
        mine(&pool, &c, far, quiet, "supports").await;
    }
    let run = seed_run(&pool).await;
    join_cluster(&pool, &run, busy).await;
    join_cluster(&pool, &run, quiet).await;

    let rows = GraphViewRepository::expand_cluster_nodes(
        &pool,
        &c.viewer,
        run.cluster_id,
        run.run_id,
        &["supports".to_string()],
        1,
    )
    .await
    .expect("expand_cluster_nodes");
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    assert_eq!(
        ids,
        vec![quiet],
        "the top node by degree must be the one whose edges the viewer can read \
         (busy = {busy}, quiet = {quiet})"
    );

    // Zero visible edges must not drop a member: the filter belongs in the LEFT
    // JOIN's ON, not in WHERE.
    let all = GraphViewRepository::expand_cluster_nodes(
        &pool,
        &c.viewer,
        run.cluster_id,
        run.run_id,
        &["supports".to_string()],
        10,
    )
    .await
    .expect("expand_cluster_nodes");
    assert_eq!(
        all.len(),
        2,
        "both members are readable claims and must both be served"
    );
}

/// The degree counts an edge only when its other end is readable too, whatever
/// the edge's own tenancy says, and a member left with no counted edge stays.
///
/// `busy` has six public edges onto a stranger's private claims, three each
/// way; `out` has two onto claims of the viewer's own group and `into` one from
/// such a claim, so each direction of a readable edge decides a place too.
#[sqlx::test(migrations = "../../migrations")]
async fn expand_cluster_degree_counts_only_edges_onto_readable_claims(pool: PgPool) {
    let c = cast(&pool, "ev-expand-ends").await;
    let busy = claim(&pool, &c, "ev expand ends: busy member").await;
    let out = claim(&pool, &c, "ev expand ends: outgoing member").await;
    let into = claim(&pool, &c, "ev expand ends: incoming member").await;
    for (member, belief) in [(busy, 0.9), (into, 0.2), (out, 0.1)] {
        set_pignistic(&pool, member, belief).await;
    }
    let theirs = (c.stranger, c.stranger_group);
    let mine = (c.viewer_agent, c.viewer_group);
    for (member, (agent, group), outgoing, count) in [
        (busy, theirs, true, 3),
        (busy, theirs, false, 3),
        (out, mine, true, 2),
        (into, mine, false, 1),
    ] {
        for i in 0..count {
            let name = format!("ev expand ends: {member} {outgoing} {i}");
            let far = seed_group_claim(&pool, agent, group, &name).await;
            let (source, target) = if outgoing {
                (member, far)
            } else {
                (far, member)
            };
            public_edge(&pool, source, target, "supports").await;
        }
    }
    let run = seed_run(&pool).await;
    for member in [busy, out, into] {
        join_cluster(&pool, &run, member).await;
    }

    let ids: Vec<Uuid> = GraphViewRepository::expand_cluster_nodes(
        &pool,
        &c.viewer,
        run.cluster_id,
        run.run_id,
        &["supports".to_string()],
        10,
    )
    .await
    .expect("expand_cluster_nodes")
    .into_iter()
    .map(|r| r.id)
    .collect();
    assert_eq!(
        ids,
        vec![out, into, busy],
        "out = {out}, into = {into}, busy = {busy}"
    );
}

// ── frame ids ──

/// A frame's id is served only to a viewer who can read the frame. A claim in
/// a frame the viewer cannot read is still served, under the lowest frame the
/// viewer can read, or under none. Every projection that returns a frame id.
#[sqlx::test(migrations = "../../migrations")]
async fn a_frame_id_is_served_only_to_a_viewer_who_can_read_the_frame(pool: PgPool) {
    let c = cast(&pool, "ev-frames").await;
    let world = world_group(&pool).await;
    // Three frames, ids ascending: the stranger's, the viewer's, a public one.
    let mut frames = Vec::new();
    for i in 0..3 {
        frames.push(seed_frame(&pool, &format!("ev frames {i}")).await);
    }
    frames.sort();
    for (frame, visibility, group) in [
        (frames[0], "group", c.stranger_group),
        (frames[1], "group", c.viewer_group),
        (frames[2], "public", world),
    ] {
        sqlx::query("UPDATE frames SET visibility = $2, owner_group_id = $3 WHERE id = $1")
            .bind(frame)
            .bind(visibility)
            .bind(group)
            .execute(&pool)
            .await
            .expect("set the frame's tenancy");
    }
    // (claim, its frames, the frame id to serve)
    let arms = [
        (vec![frames[0]], None),
        (frames.clone(), Some(frames[1])),
        (vec![frames[0], frames[2]], Some(frames[2])),
    ];
    let relationships = ["supports".to_string()];
    for (i, (of, want)) in arms.into_iter().enumerate() {
        let run = seed_run(&pool).await;
        // One member that is a compound and one that is standalone, both in
        // the same frames.
        let compound = claim(&pool, &c, &format!("ev frames {i}: compound")).await;
        let alone = claim(&pool, &c, &format!("ev frames {i}: standalone")).await;
        let atom = claim(&pool, &c, &format!("ev frames {i}: atom")).await;
        public_edge(&pool, compound, atom, "decomposes_to").await;
        for member in [compound, alone] {
            join_neighborhood(&pool, &run, member).await;
            join_cluster(&pool, &run, member).await;
            for frame in &of {
                sqlx::query("INSERT INTO claim_frames (claim_id, frame_id) VALUES ($1, $2)")
                    .bind(member)
                    .bind(frame)
                    .execute(&pool)
                    .await
                    .expect("seed claim_frames");
            }
        }
        let both = |rows: Vec<(Uuid, Option<Uuid>)>, name: &str| {
            for member in [compound, alone] {
                assert_eq!(
                    rows.iter().find(|r| r.0 == member).map(|r| r.1),
                    Some(want),
                    "arm {i}, {name}: {member}"
                );
            }
        };
        let rows =
            GraphViewRepository::neighborhood_compound_nodes(&pool, &c.viewer, run.neighborhood_id)
                .await
                .expect("compound nodes");
        both(
            rows.into_iter().map(|r| (r.id, r.frame_id)).collect(),
            "neighborhood_compound_nodes",
        );
        let rows =
            GraphViewRepository::neighborhood_atomic_nodes(&pool, &c.viewer, run.neighborhood_id)
                .await
                .expect("atomic nodes");
        both(
            rows.into_iter().map(|r| (r.id, r.frame_id)).collect(),
            "neighborhood_atomic_nodes",
        );
        let rows = GraphViewRepository::expand_cluster_nodes(
            &pool,
            &c.viewer,
            run.cluster_id,
            run.run_id,
            &relationships,
            10,
        )
        .await
        .expect("expand");
        both(
            rows.into_iter().map(|r| (r.id, r.frame_id)).collect(),
            "expand_cluster_nodes",
        );
        for limit in [None, Some(1)] {
            let page = GraphViewRepository::cluster_overview(
                &pool, &c.viewer, run.run_id, false, None, limit,
            )
            .await
            .expect("overview");
            assert_eq!(page.clusters.len(), 1, "arm {i}, limit {limit:?}");
            assert_eq!(page.clusters[0].size, 2, "arm {i}, limit {limit:?}");
            assert_eq!(
                page.clusters[0].dominant_frame_id, want,
                "arm {i}, cluster_overview, limit {limit:?}"
            );
            let shown = page.clusters[0].label.contains(&frames[0].to_string());
            assert!(!shown, "arm {i}: {}", page.clusters[0].label);
        }
        let theme: Uuid =
            sqlx::query_scalar("SELECT theme_id FROM graph_neighborhoods WHERE id = $1")
                .bind(run.neighborhood_id)
                .fetch_one(&pool)
                .await
                .expect("theme");
        let rows =
            GraphViewRepository::theme_neighborhoods(&pool, &c.viewer, run.run_id, theme, 10)
                .await
                .expect("theme neighbourhoods");
        assert_eq!(rows.len(), 1, "arm {i}: theme_neighborhoods");
        assert_eq!(
            rows[0].dominant_frame_id, want,
            "arm {i}, theme_neighborhoods"
        );
    }
}

// ── structural links ──

type Link = (Uuid, Uuid, String, i64);

async fn links(pool: &PgPool, c: &Cast, run: &Run, limit: i64) -> Vec<Link> {
    GraphViewRepository::neighborhood_structural_edges(pool, &c.viewer, run.neighborhood_id, limit)
        .await
        .expect("neighborhood_structural_edges")
        .into_iter()
        .map(|l| (l.source, l.target, l.kind, l.atom_count))
        .collect()
}

fn link(a: Uuid, b: Uuid, kind: &str, count: i64) -> Link {
    (a.min(b), a.max(b), kind.to_string(), count)
}

/// A compound is linked through a parent only by edges the viewer can read, also
/// when it reads the parent and both compounds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_structural_link_needs_readable_edges_to_the_parent(pool: PgPool) {
    let c = cast(&pool, "ev-parent-edge").await;
    let run = seed_run(&pool).await;
    let mut compounds = Vec::new();
    for name in ["a", "b", "c"] {
        let compound = claim(&pool, &c, &format!("ev parent edge {name}")).await;
        let atom = claim(&pool, &c, &format!("ev parent edge atom {name}")).await;
        public_edge(&pool, compound, atom, "decomposes_to").await;
        join_neighborhood(&pool, &run, atom).await;
        compounds.push(compound);
    }
    let parent = claim(&pool, &c, "ev parent edge parent").await;
    public_edge(&pool, parent, compounds[0], "decomposes_to").await;
    mine(&pool, &c, parent, compounds[1], "decomposes_to").await;
    hidden(&pool, &c, parent, compounds[2], "decomposes_to").await;
    assert_eq!(
        links(&pool, &c, &run, 100).await,
        [link(compounds[0], compounds[1], "shared_ancestor", 1)]
    );
}

/// Links of one count and kind are cut by id, so the same ones are always kept.
#[sqlx::test(migrations = "../../migrations")]
async fn structural_links_of_one_count_are_cut_by_id(pool: PgPool) {
    let c = cast(&pool, "ev-ties").await;
    let run = seed_run(&pool).await;
    let parent = claim(&pool, &c, "ev ties parent").await;
    let mut compounds = Vec::new();
    for i in 0..12 {
        let compound = claim(&pool, &c, &format!("ev ties compound {i}")).await;
        let atom = claim(&pool, &c, &format!("ev ties atom {i}")).await;
        public_edge(&pool, compound, atom, "decomposes_to").await;
        public_edge(&pool, parent, compound, "decomposes_to").await;
        join_neighborhood(&pool, &run, atom).await;
        compounds.push(compound);
    }
    compounds.sort();
    let mut want = Vec::new();
    for (i, a) in compounds.iter().enumerate() {
        for b in &compounds[i + 1..] {
            want.push(link(*a, *b, "shared_ancestor", 1));
        }
    }
    for limit in [7, 30, 66] {
        assert_eq!(
            links(&pool, &c, &run, limit as i64).await,
            want[..limit],
            "limit {limit}"
        );
    }
}

/// Links are cut at `limit`, highest count first, atoms before ancestors at the
/// same count; each distinct common ancestor counts once however many edges
/// store it. A compound or an ancestor the viewer cannot read makes no link, so
/// it neither takes a place under the limit nor raises a count.
#[sqlx::test(migrations = "../../migrations")]
async fn structural_links_are_cut_by_count_over_readable_claims(pool: PgPool) {
    let c = cast(&pool, "ev-links").await;
    let run = seed_run(&pool).await;
    // Compounds p, q, r, each with an atom of its own. p and q have two common
    // readable parents, one of them stored twice, and one the viewer cannot
    // read; q and r have one common parent, and share an atom.
    let mut compounds = Vec::new();
    let mut atoms = Vec::new();
    for name in ["p", "q", "r"] {
        let compound = claim(&pool, &c, &format!("ev links compound {name}")).await;
        let atom = claim(&pool, &c, &format!("ev links atom {name}")).await;
        public_edge(&pool, compound, atom, "decomposes_to").await;
        join_neighborhood(&pool, &run, atom).await;
        compounds.push(compound);
        atoms.push(atom);
    }
    let [p, q, r] = compounds[..] else {
        unreachable!("three compounds")
    };
    public_edge(&pool, r, atoms[1], "decomposes_to").await;
    let private = seed_group_claim(
        &pool,
        c.stranger,
        c.stranger_group,
        "ev links hidden parent",
    )
    .await;
    for (parent, children) in [
        (claim(&pool, &c, "ev links parent 1").await, vec![p, q, q]),
        (claim(&pool, &c, "ev links parent 2").await, vec![p, q]),
        (claim(&pool, &c, "ev links parent 3").await, vec![q, r]),
        (private, vec![p, q, r]),
    ] {
        for child in children {
            public_edge(&pool, parent, child, "decomposes_to").await;
        }
    }
    // A compound the viewer cannot read, over all three atoms and beside p.
    let unread = seed_group_claim(&pool, c.stranger, c.stranger_group, "ev links hidden").await;
    for atom in &atoms {
        public_edge(&pool, unread, *atom, "decomposes_to").await;
        public_edge(&pool, compounds[0], *atom, "decomposes_to").await;
    }

    let all = [
        link(p, q, "shared_ancestor", 2),
        link(p, r, "shared_atom", 2),
        link(q, r, "shared_atom", 1),
        link(p, q, "shared_atom", 1),
        link(q, r, "shared_ancestor", 1),
    ];
    let mut want = all.to_vec();
    want.sort_by(|a, b| (-a.3, &b.2, a.0, a.1).cmp(&(-b.3, &a.2, b.0, b.1)));
    for limit in [1usize, 3, 5, 100] {
        assert_eq!(
            links(&pool, &c, &run, limit as i64).await,
            want[..limit.min(want.len())],
            "limit {limit}"
        );
    }
}

// ── neighborhood_compound_nodes ──

/// A compound whose only `decomposes_to` edge is hidden is not a compound to
/// this viewer, and its atom is served as standalone.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhood_compound_nodes_follow_only_edges_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "ev-cnodes").await;
    let their_parent = claim(&pool, &c, "ev cnodes: compound by a hidden edge").await;
    let orphan = claim(&pool, &c, "ev cnodes: atom whose parent edge is hidden").await;
    let my_parent = claim(&pool, &c, "ev cnodes: compound by my edge").await;
    let child = claim(&pool, &c, "ev cnodes: atom of my compound").await;
    hidden(&pool, &c, their_parent, orphan, "decomposes_to").await;
    mine(&pool, &c, my_parent, child, "decomposes_to").await;
    // A member whose only CHILD edge is hidden (the child is outside the
    // neighborhood): the source-side `NOT EXISTS` probe.
    let barren = claim(&pool, &c, "ev cnodes: member whose child edge is hidden").await;
    let outside = claim(&pool, &c, "ev cnodes: child outside the neighborhood").await;
    hidden(&pool, &c, barren, outside, "decomposes_to").await;
    let run = seed_run(&pool).await;
    join_neighborhood(&pool, &run, orphan).await;
    join_neighborhood(&pool, &run, child).await;
    join_neighborhood(&pool, &run, barren).await;

    let rows =
        GraphViewRepository::neighborhood_compound_nodes(&pool, &c.viewer, run.neighborhood_id)
            .await
            .expect("neighborhood_compound_nodes");
    let kind_of = |id: Uuid| {
        rows.iter()
            .find(|r| r.id == id)
            .map(|r| (r.kind.clone(), r.atom_count))
    };

    assert_eq!(
        kind_of(my_parent),
        Some(("compound".to_string(), 1)),
        "CALIBRATION: a compound reached by an edge private to the viewer's own group \
         must be served with its atom counted; got {rows:?}"
    );
    assert_eq!(
        kind_of(child),
        None,
        "CALIBRATION: an atom with a visible parent is not standalone; got {rows:?}"
    );
    assert_eq!(
        kind_of(their_parent),
        None,
        "a compound reached only through a hidden decomposes_to edge must be ABSENT; \
         got {rows:?}"
    );
    assert_eq!(
        kind_of(orphan),
        Some(("standalone".to_string(), 0)),
        "an atom whose only parent edge is hidden must be served as standalone, the \
         same as if the edge did not exist; got {rows:?}"
    );
    assert_eq!(
        kind_of(barren),
        Some(("standalone".to_string(), 0)),
        "a member whose only child edge is hidden must be served as standalone; \
         got {rows:?}"
    );
}

/// `atom_count` counts only atoms whose `claims` row the viewer can read.
///
/// The stranger's atom has its MEMBERSHIP row forced public and its edge
/// forced public, so neither the membership predicate nor the edge predicate
/// can drop it. Only a claims predicate on the atoms can.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhood_atom_count_excludes_an_atom_the_viewer_cannot_read(pool: PgPool) {
    let c = cast(&pool, "ev-acount").await;
    let world = world_group(&pool).await;
    let compound = claim(&pool, &c, "ev acount: the compound").await;
    let open_atom = claim(&pool, &c, "ev acount: public atom").await;
    let my_atom = seed_group_claim(
        &pool,
        c.viewer_agent,
        c.viewer_group,
        "ev acount: my private atom",
    )
    .await;
    let their_atom = seed_group_claim(
        &pool,
        c.stranger,
        c.stranger_group,
        "ev acount: their private atom",
    )
    .await;
    let run = seed_run(&pool).await;
    for atom in [open_atom, my_atom, their_atom] {
        public_edge(&pool, compound, atom, "decomposes_to").await;
        join_neighborhood(&pool, &run, atom).await;
    }
    sqlx::query(
        "UPDATE claim_neighborhood_membership SET visibility = 'public', owner_group_id = $2 \
         WHERE claim_id = $1",
    )
    .bind(their_atom)
    .bind(world)
    .execute(&pool)
    .await
    .expect("force the stranger atom's membership public");
    let m: String = sqlx::query_scalar(
        "SELECT visibility::text FROM claim_neighborhood_membership WHERE claim_id = $1",
    )
    .bind(their_atom)
    .fetch_one(&pool)
    .await
    .expect("read back membership");
    assert_eq!(m, "public", "CALIBRATION: the forced membership must stick");

    let rows =
        GraphViewRepository::neighborhood_compound_nodes(&pool, &c.viewer, run.neighborhood_id)
            .await
            .expect("neighborhood_compound_nodes");
    let count = rows.iter().find(|r| r.id == compound).map(|r| r.atom_count);
    assert_eq!(
        count,
        Some(2),
        "atom_count must be 2 (the public atom and the viewer's own private one); a 3 \
         counts an atom the viewer cannot read and a 1 drops the viewer's own; got {rows:?}"
    );
    assert!(
        !rows.iter().any(|r| r.id == their_atom),
        "the unreadable atom must not appear as a node either; got {rows:?}"
    );
}

// ── neighborhood_atomic_nodes / neighborhood_compound_groups ──

/// `compound_id` names only a parent reached through an edge the viewer can
/// read, and the compound groups list only such parents.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhood_atomic_parents_follow_only_edges_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "ev-atomic").await;
    let their_parent = claim(&pool, &c, "ev atomic: parent by a hidden edge").await;
    let orphan = claim(&pool, &c, "ev atomic: atom whose parent edge is hidden").await;
    let my_parent = claim(&pool, &c, "ev atomic: parent by my edge").await;
    let child = claim(&pool, &c, "ev atomic: atom of my parent").await;
    hidden(&pool, &c, their_parent, orphan, "decomposes_to").await;
    mine(&pool, &c, my_parent, child, "decomposes_to").await;
    let run = seed_run(&pool).await;
    join_neighborhood(&pool, &run, orphan).await;
    join_neighborhood(&pool, &run, child).await;

    let nodes =
        GraphViewRepository::neighborhood_atomic_nodes(&pool, &c.viewer, run.neighborhood_id)
            .await
            .expect("neighborhood_atomic_nodes");
    let parent_of = |id: Uuid| nodes.iter().find(|n| n.id == id).map(|n| n.compound_id);
    assert_eq!(
        parent_of(child),
        Some(Some(my_parent)),
        "CALIBRATION: a parent reached by the viewer's own edge must be named; got {nodes:?}"
    );
    assert_eq!(
        parent_of(orphan),
        Some(None),
        "an atom whose only parent edge is hidden must be served with NO compound_id; \
         got {nodes:?}"
    );

    let groups =
        GraphViewRepository::neighborhood_compound_groups(&pool, &c.viewer, run.neighborhood_id)
            .await
            .expect("neighborhood_compound_groups");
    let group_ids: Vec<Uuid> = groups.iter().map(|g| g.compound_id).collect();
    assert!(
        group_ids.contains(&my_parent),
        "CALIBRATION: the viewer's own compound group must be served; got {group_ids:?}"
    );
    assert!(
        !group_ids.contains(&their_parent),
        "a compound group reached only through a hidden edge must be ABSENT; got {group_ids:?}"
    );
}

/// `compound_id` names the lowest-id parent whose CLAIM the viewer can read.
/// Every edge is public, so only the claim predicate can act.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhood_atomic_parents_are_claims_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "cv-atomic").await;
    let theirs = seed_group_claim(&pool, c.stranger, c.stranger_group, "cv atomic: theirs").await;
    let my_parent =
        seed_group_claim(&pool, c.viewer_agent, c.viewer_group, "cv atomic: mine").await;
    let one = claim(&pool, &c, "cv atomic: only an unreadable parent").await;
    let both = claim(&pool, &c, "cv atomic: one parent of each").await;
    for (parent, atom) in [(theirs, one), (theirs, both), (my_parent, both)] {
        public_edge(&pool, parent, atom, "decomposes_to").await;
    }
    let run = seed_run(&pool).await;
    join_neighborhood(&pool, &run, one).await;
    join_neighborhood(&pool, &run, both).await;

    let got: std::collections::BTreeMap<Uuid, Option<Uuid>> =
        GraphViewRepository::neighborhood_atomic_nodes(&pool, &c.viewer, run.neighborhood_id)
            .await
            .expect("neighborhood_atomic_nodes")
            .into_iter()
            .map(|n| (n.id, n.compound_id))
            .collect();
    assert_eq!(got, [(one, None), (both, Some(my_parent))].into());
}

// ── compound_neighbors ──

/// The epistemic edges, and the `decomposes_to` edge that projects a neighbour
/// onto its parent compound, are both filtered.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighbors_walk_only_edges_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "ev-cn").await;
    let center = claim(&pool, &c, "ev cn: centre").await;

    // Epistemic edges.
    let behind_hidden = claim(&pool, &c, "ev cn: neighbour by a hidden edge").await;
    let behind_mine = claim(&pool, &c, "ev cn: neighbour by my edge").await;
    hidden(&pool, &c, behind_hidden, center, "supports").await;
    mine(&pool, &c, behind_mine, center, "supports").await;

    // Projection onto a parent compound.
    let atom_a = claim(&pool, &c, "ev cn: atom with a hidden parent").await;
    let hidden_parent = claim(&pool, &c, "ev cn: parent by a hidden edge").await;
    public_edge(&pool, center, atom_a, "supports").await;
    hidden(&pool, &c, hidden_parent, atom_a, "decomposes_to").await;
    let atom_b = claim(&pool, &c, "ev cn: atom with my parent").await;
    let my_parent = claim(&pool, &c, "ev cn: parent by my edge").await;
    public_edge(&pool, center, atom_b, "supports").await;
    mine(&pool, &c, my_parent, atom_b, "decomposes_to").await;

    let rows = GraphViewRepository::compound_neighbors(&pool, &c.viewer, center, 50)
        .await
        .expect("compound_neighbors");
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();

    assert!(
        ids.contains(&behind_mine),
        "CALIBRATION: a neighbour reached by the viewer's own edge must be served; got {ids:?}"
    );
    assert!(
        !ids.contains(&behind_hidden),
        "a neighbour reached only through a hidden epistemic edge must be ABSENT; got {ids:?}"
    );
    assert!(
        ids.contains(&my_parent) && !ids.contains(&atom_b),
        "CALIBRATION: an atom whose parent edge the viewer can read projects onto that \
         parent; got {ids:?}"
    );
    assert!(
        ids.contains(&atom_a) && !ids.contains(&hidden_parent),
        "an atom whose only parent edge is hidden must stand as itself, not project onto \
         the hidden parent; got {ids:?}"
    );
}

/// A centre whose only `decomposes_to` child edge is hidden is walked as a
/// standalone claim: its own edges are followed, and the hidden child's are not.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighbors_treat_a_centre_with_only_hidden_children_as_standalone(pool: PgPool) {
    let c = cast(&pool, "ev-cnc").await;
    let center = claim(&pool, &c, "ev cnc: centre").await;
    let child = claim(&pool, &c, "ev cnc: child by a hidden edge").await;
    hidden(&pool, &c, center, child, "decomposes_to").await;
    let via_child = claim(&pool, &c, "ev cnc: neighbour of the hidden child").await;
    let via_center = claim(&pool, &c, "ev cnc: neighbour of the centre").await;
    public_edge(&pool, child, via_child, "supports").await;
    public_edge(&pool, center, via_center, "supports").await;

    let rows = GraphViewRepository::compound_neighbors(&pool, &c.viewer, center, 50)
        .await
        .expect("compound_neighbors");
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    assert!(
        ids.contains(&via_center),
        "the centre has no child the viewer can see, so its own edges are walked; got {ids:?}"
    );
    assert!(
        !ids.contains(&via_child),
        "the hidden child's neighbours must not be reachable; got {ids:?}"
    );

    // CALIBRATION: the same shape with the child edge private to the viewer's
    // own group walks the child and not the centre.
    let c2 = claim(&pool, &c, "ev cnc: second centre").await;
    let child2 = claim(&pool, &c, "ev cnc: child by my edge").await;
    mine(&pool, &c, c2, child2, "decomposes_to").await;
    let via_child2 = claim(&pool, &c, "ev cnc: neighbour of my child").await;
    let via_c2 = claim(&pool, &c, "ev cnc: neighbour of the second centre").await;
    public_edge(&pool, child2, via_child2, "supports").await;
    public_edge(&pool, c2, via_c2, "supports").await;
    let rows = GraphViewRepository::compound_neighbors(&pool, &c.viewer, c2, 50)
        .await
        .expect("compound_neighbors");
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    assert!(
        ids.contains(&via_child2) && !ids.contains(&via_c2),
        "CALIBRATION: a centre with a child the viewer can see is walked through that \
         child; got {ids:?}"
    );
}

/// A neighbour projects onto a parent only when the viewer can read the parent
/// CLAIM, and otherwise stands as itself; an atom the viewer cannot read
/// contributes neither a parent nor a count. Every edge is public.
#[sqlx::test(migrations = "../../migrations")]
async fn compound_neighbors_project_only_between_claims_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "cv-cn").await;
    let center = claim(&pool, &c, "cv cn: centre").await;
    let theirs = seed_group_claim(&pool, c.stranger, c.stranger_group, "cv cn: theirs").await;
    let mine = seed_group_claim(&pool, c.viewer_agent, c.viewer_group, "cv cn: mine").await;
    let alone = claim(&pool, &c, "cv cn: neighbour, unreadable parent").await;
    let under_mine = claim(&pool, &c, "cv cn: neighbour, readable parent").await;
    let their_atom =
        seed_group_claim(&pool, c.stranger, c.stranger_group, "cv cn: their atom").await;
    for (parent, atom) in [(theirs, alone), (mine, under_mine), (mine, their_atom)] {
        public_edge(&pool, parent, atom, "decomposes_to").await;
        public_edge(&pool, center, atom, "supports").await;
    }

    let got: std::collections::BTreeMap<Uuid, i64> =
        GraphViewRepository::compound_neighbors(&pool, &c.viewer, center, 50)
            .await
            .expect("compound_neighbors")
            .into_iter()
            .map(|r| (r.id, r.atom_edge_count))
            .collect();
    assert_eq!(got, [(alone, 1), (mine, 1)].into());
}

/// The centre's kind and the edges walked from it follow only children and
/// parents whose CLAIM the viewer can read. Every edge is public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_centre_is_decomposed_only_into_claims_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "cv-cc").await;
    let theirs = (c.stranger, c.stranger_group, false);
    let mine = (c.viewer_agent, c.viewer_group, true);
    for (agent, group, readable) in [theirs, mine] {
        let center = claim(&pool, &c, &format!("cv cc: centre {readable}")).await;
        let child = seed_group_claim(&pool, agent, group, "cv cc: child").await;
        let parent = seed_group_claim(&pool, agent, group, "cv cc: parent").await;
        let via_child = claim(&pool, &c, &format!("cv cc: via child {readable}")).await;
        let via_center = claim(&pool, &c, &format!("cv cc: via centre {readable}")).await;
        public_edge(&pool, center, child, "decomposes_to").await;
        public_edge(&pool, parent, center, "decomposes_to").await;
        public_edge(&pool, child, via_child, "supports").await;
        public_edge(&pool, center, via_center, "supports").await;

        let ids: Vec<Uuid> = GraphViewRepository::compound_neighbors(&pool, &c.viewer, center, 50)
            .await
            .expect("compound_neighbors")
            .into_iter()
            .map(|r| r.id)
            .collect();
        let want = if readable { via_child } else { via_center };
        assert_eq!(ids, vec![want], "readable: {readable}");
        let kind = GraphViewRepository::center_decomposition(&pool, &c.viewer, center)
            .await
            .expect("center_decomposition");
        assert_eq!(kind, (readable, readable), "(has child, has parent)");
    }
}

// ── claim.rs: rag_hybrid_context / semantic_graph_neighbors ──

/// `edge_count` counts only edges the viewer can read, on BOTH sides of the
/// `source_id = c.id OR target_id = c.id` test.
///
/// The hidden edge has the claim as its SOURCE. A predicate appended without
/// parentheses binds only to the `target_id` arm (`AND` before `OR`) and still
/// counts it.
#[sqlx::test(migrations = "../../migrations")]
async fn rag_edge_count_counts_only_edges_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "ev-rag").await;
    let probe = probe_vector(0.1);
    let quiet = claim(&pool, &c, "ev rag: claim with a hidden edge").await;
    let busy = claim(&pool, &c, "ev rag: claim with my edges").await;
    set_claim_embedding(&pool, quiet, &probe).await;
    set_claim_embedding(&pool, busy, &probe).await;
    let far1 = claim(&pool, &c, "ev rag: far 1").await;
    let far2 = claim(&pool, &c, "ev rag: far 2").await;
    let far3 = claim(&pool, &c, "ev rag: far 3").await;
    hidden(&pool, &c, quiet, far1, "supports").await;
    mine(&pool, &c, busy, far2, "supports").await;
    mine(&pool, &c, far3, busy, "supports").await;

    let rows = ClaimRepository::rag_hybrid_context(&pool, &c.viewer, &probe, 0.0, None, 10)
        .await
        .expect("rag_hybrid_context");
    let count = |id: Uuid| rows.iter().find(|r| r.claim_id == id).map(|r| r.edge_count);
    assert_eq!(
        count(busy),
        Some(2),
        "CALIBRATION: both of the viewer's own edges count, outgoing and incoming"
    );
    assert_eq!(
        count(quiet),
        Some(0),
        "an edge the viewer cannot read must not count toward edge_count"
    );
}

/// The diverse-search neighbour walk follows only edges the viewer can read.
#[sqlx::test(migrations = "../../migrations")]
async fn semantic_graph_neighbors_follow_only_edges_the_viewer_can_read(pool: PgPool) {
    let c = cast(&pool, "ev-sgn").await;
    let probe = probe_vector(0.2);
    let selected = claim(&pool, &c, "ev sgn: selected").await;
    let behind_hidden = claim(&pool, &c, "ev sgn: neighbour by a hidden edge").await;
    let behind_mine = claim(&pool, &c, "ev sgn: neighbour by my edge").await;
    for id in [selected, behind_hidden, behind_mine] {
        set_claim_embedding(&pool, id, &probe).await;
    }
    hidden(&pool, &c, selected, behind_hidden, "supports").await;
    mine(&pool, &c, behind_mine, selected, "supports").await;

    let rows = ClaimRepository::semantic_graph_neighbors(
        &pool,
        &c.viewer,
        "embedding",
        &probe,
        &[selected],
    )
    .await
    .expect("semantic_graph_neighbors");
    let ids: Vec<Uuid> = rows.iter().map(|r| r.neighbor_id).collect();
    assert!(
        ids.contains(&behind_mine),
        "CALIBRATION: the neighbour by the viewer's own edge must be served; got {ids:?}"
    );
    assert!(
        !ids.contains(&behind_hidden),
        "a neighbour reached only through a hidden edge must be ABSENT; got {ids:?}"
    );
}
