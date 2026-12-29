//! `routes/lineage.rs::get_lineage` serves the whole lineage walk on ONE
//! viewer-stamped connection, and the walk suppresses on the viewer.
//!
//! # What this file is, in the series
//!
//! PR-26 is the FIRST conversion shard against
//! `D-PR17-request-path-never-stamps-session-gucs`, and its job is to establish
//! the template ~50 later shards copy. `routes/conflicts.rs::classify_conflict`
//! is the pilot this copies: direct `async fn` invocation, a CALIBRATION arm on
//! every negative assertion, an explicit `read.commit()`, and `ApiError::NotFound`
//! as the shape of "not visible" (a non-visible row is ABSENT, not blanked —
//! PR-14).
//!
//! # THE TRAP THE PILOT DOCUMENTS, AND WHAT THIS FILE DOES ABOUT IT
//!
//! `#[sqlx::test]` connects as `epigraph`, which is superuser, `BYPASSRLS` AND
//! the table owner, so **no RLS policy filters anything on the pool it hands
//! you**. Both halves of the pilot's negative assertion therefore observe the
//! in-query `$V` predicate and never the policy. Worse for a *conversion*
//! shard: `AppState::with_scoped_pool` sets `db_pool = scoped.inner().clone()`,
//! so on that fixture the converted and unconverted arms are the SAME POOL and
//! reverting a site to `&state.db_pool` changes not one observable row. A
//! mutation proof built on it reports a false pass — in the PR whose entire
//! purpose is to be copied.
//!
//! So [`viewer_fixture::downgraded_pool`] gives `AppState.db_pool` its own pool
//! whose every connection is `SET SESSION AUTHORIZATION epigraph_app` in
//! `after_connect`, while `AppState.scoped` holds an ordinary `ScopedPool`.
//! `db_pool != scoped.inner()`, the raw arm is FILTERED and unstamped, and
//! reverting any of the seven converted sites is observable. 079's own
//! preconditions state that `current_user` on the production API pool is
//! exactly `epigraph_app`, so this fixture is MORE production-faithful than the
//! superuser default, not less.
//!
//! # What is still NOT proven here, stated rather than left to be discovered
//!
//! `ScopedPoolOptions` exposes `max_connections` / `acquire_timeout` /
//! `statement_timeout` and no `after_connect`, so the SCOPED arm is still a
//! superuser session. The assertions below therefore observe the in-query
//! `$V` predicate on the converted path, exactly as the pilot's do. The policy
//! half — that a STAMPED connection and an UNSTAMPED one disagree about the
//! viewer's own rows once the session is filtered — is pinned on the repo
//! primitives in
//! `epigraph-db/tests/lineage_scoped_read_policy.rs`, on both `SessionGucMode`
//! arms. Neither file is sufficient alone.
//!
//! The handler is called directly rather than over HTTP, and what remains owed
//! at the HTTP level is NARROWER than this paragraph said before conversion
//! shard 4. **Corrected by that shard, which falsified the premise:** `spawn_app`
//! no longer builds `AppState` through a non-scoped constructor —
//! `build_app_for_tests` goes through `AppState::with_scoped_pool`, so an HTTP
//! fixture CAN reach a stamped read today and a converted route no longer 500s
//! there. What it still cannot do is tell a converted site from an unconverted
//! one: `with_scoped_pool` sets `db_pool = scoped.inner().clone()`, so both arms
//! are the SAME pool and a mutation proof built on it reports a false pass.
//! The owed thing is therefore a FILTERED pool for the fixture's `db_pool`,
//! which is exactly how `docs/tenancy/progress.json`'s `prs.next` re-specified
//! it — "give the api test fixture a filtered pool", re-specified away from "an
//! HTTP fixture that builds AppState through with_scoped_pool" precisely
//! because that half would have been cosmetic. It is still open. The instrument
//! that can see the difference remains `viewer_fixture::downgraded_pool`, used
//! by this file and by `belief_computation_scoped_read.rs`.
//!
//! Finally: `crates/epigraph-api/tests/integration/lineage_integration_tests.rs`
//! shares this endpoint's NAME and covers none of it — it declares its own DTOs
//! and routes `/lineage/:claim_id` to a `mock_lineage_handler`, importing
//! nothing from `epigraph_api`. A green run there is not evidence about this
//! shard.

mod split_state;
mod viewer_fixture;

#[path = "../../epigraph-db/tests/support/statement_log.rs"]
mod statement_log;

use axum::extract::{Path, Query, State};
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::lineage::{
    get_lineage, LineageDirection, LineageParams, LineageResponse,
};
use epigraph_api::state::AppState;
use split_state::split_state;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    seed_agent_with_group, seed_edge, seed_edge_owned_by, seed_group_claim, seed_public_claim,
    world_group,
};

fn params(direction: Option<LineageDirection>) -> LineageParams {
    LineageParams {
        max_depth: None,
        max_nodes: None,
        direction, // `None` defaults to Ancestors
        include_evidence: None,
        include_traces: None,
        include_retired: None,
    }
}

async fn walk(pool: &PgPool, state: AppState, agent: Uuid, root: Uuid) -> LineageResponse {
    walk_in(pool, state, agent, root, None).await
}

async fn walk_in(
    pool: &PgPool,
    state: AppState,
    agent: Uuid,
    root: Uuid,
    direction: Option<LineageDirection>,
) -> LineageResponse {
    // Resolved on the SUPERUSER pool. A resolve on the downgraded pool would
    // give the same viewer (`Viewer::resolve` reads memberships through a
    // SECURITY DEFINER; `epigraph-db/tests/downgraded_pool_viewer_resolve.rs`
    // pins it), but the superuser pool keeps this helper independent of that.
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve");

    get_lineage(
        ViewerExtractor(viewer),
        State(state),
        Path(root),
        Query(params(direction)),
    )
    .await
    .expect(
        "the viewer can see the root claim, so the walk must SERVE. Two different \
         defects surface here rather than in an assertion below, and both are real \
         findings: (a) the handler read the raw pool, so a filtered, unstamped session \
         could not see the viewer's own group-private root at all; (b) the recursive \
         term admitted a claim the per-node `get_by_id_conn` then refuses, which is the \
         half-conversion — the walk and the point read disagreeing about the same \
         viewer. Read the entity id against the fixture to tell them apart",
    )
    .0
}

fn node_ids(r: &LineageResponse) -> Vec<Uuid> {
    r.nodes.iter().map(|n| n.claim_id).collect()
}

/// THE OVER-SUPPRESSION DIRECTION, and the one that catches a reversion to the
/// raw pool.
///
/// A group-private ancestor the viewer IS entitled to read must still come back.
/// This direction is silent and permanent — it looks like data loss, not like a
/// leak — and it is the one PR-24's Mutation B broke.
///
/// It is also the mutation-1 detector: with the handler reverted to
/// `&state.db_pool`, the existence probe runs on a filtered, unstamped session
/// that cannot see the viewer's own group-private root, and the call 404s.
#[sqlx::test(migrations = "../../migrations")]
async fn the_walk_serves_the_viewers_own_group_private_ancestor(pool: PgPool) {
    let (agent, group) = seed_agent_with_group(&pool, "lineage-mine").await;

    let root = seed_group_claim(&pool, agent, group, "lineage root").await;
    let ancestor = seed_group_claim(&pool, agent, group, "my private ancestor").await;
    // Left exactly as the 070 trigger stamps it: both endpoints are private to
    // the SAME group, so the edge inherits that group and the viewer can see it.
    // Forcing this one public would destroy the calibration.
    seed_edge(&pool, ancestor, root).await;

    let state = split_state(&pool).await;
    let out = walk(&pool, state, agent, root).await;

    let ids = node_ids(&out);
    assert!(
        ids.contains(&root),
        "the root claim must be in its own lineage; got {ids:?}"
    );
    assert!(
        ids.contains(&ancestor),
        "a group-private ancestor the viewer is a MEMBER of must be served. Absence \
         here is the fail-closed drift that reads as data loss — and if the handler \
         is reading the raw pool instead of a stamped connection, this is where it \
         shows. got {ids:?}"
    );
}

/// THE SUPPRESSION DIRECTION, through the RECURSIVE term.
///
/// The stranger's ancestor is reachable over an edge the viewer CAN see, so the
/// only thing keeping it out of the walk is `/* {VISIBILITY:c} */` on the
/// recursive term. Marking only the anchor is the classic half-conversion, and
/// `visibility_lint.rs` checks that a marker is present, not WHERE.
///
/// The edge is forced public on purpose. Left as the 070 trigger stamps it, a
/// stranger-owned ancestor yields a stranger-owned edge, `{EDGE_VISIBILITY:e}`
/// suppresses the row independently, and this assertion passes with the
/// recursive claim predicate deleted.
#[sqlx::test(migrations = "../../migrations")]
async fn the_walk_does_not_serve_a_strangers_group_private_ancestor(pool: PgPool) {
    let (agent, group) = seed_agent_with_group(&pool, "lineage-recursive-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "lineage-recursive-theirs").await;
    let world = world_group(&pool).await;

    let root = seed_group_claim(&pool, agent, group, "recursive root").await;
    let mine = seed_group_claim(&pool, agent, group, "my ancestor").await;
    let theirs = seed_group_claim(&pool, stranger, stranger_group, "not my ancestor").await;

    seed_edge(&pool, mine, root).await;
    seed_edge_owned_by(&pool, theirs, root, "public", world).await;

    let state = split_state(&pool).await;
    let out = walk(&pool, state, agent, root).await;

    let ids = node_ids(&out);
    // CALIBRATION: the same walk, at the same depth, over an edge of the same
    // shape, DOES return an ancestor this viewer may read — so the absence below
    // is about tenancy and not about the graph, the depth cap or the fixture.
    assert!(
        ids.contains(&mine),
        "CALIBRATION: the viewer's own depth-1 ancestor must be reachable, or the \
         assertion below proves only that the walk found nothing; got {ids:?}"
    );
    assert!(
        !ids.contains(&theirs),
        "a claim owned by a group the viewer is not in must be ABSENT from the walk, \
         not present with its content blanked. It is reachable over a PUBLIC edge, so \
         the only control excluding it is the visibility predicate on the RECURSIVE \
         term; got {ids:?}"
    );
}

/// THE OTHER WALK. `get_descendants_conn` is a SEPARATE recursive CTE with its
/// own six markers, and the assertions above exercise none of it —
/// `direction` defaults to `ancestors`.
///
/// The shard converts both, and the register's own rule is that one function
/// being correct does not cover its twin. The two are also deliberately NOT
/// unified: the descendant walk sorts depth ASCENDING where the ancestor walk
/// sorts DESCENDING and has no `max_nodes` cap.
#[sqlx::test(migrations = "../../migrations")]
async fn the_descendant_walk_does_not_serve_a_strangers_group_private_descendant(pool: PgPool) {
    let (agent, group) = seed_agent_with_group(&pool, "lineage-desc-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "lineage-desc-theirs").await;
    let world = world_group(&pool).await;

    let root = seed_group_claim(&pool, agent, group, "descendant root").await;
    let mine = seed_group_claim(&pool, agent, group, "my descendant").await;
    let theirs = seed_group_claim(&pool, stranger, stranger_group, "not my descendant").await;

    // The descendant walk follows edges FORWARD: root is the SOURCE.
    seed_edge(&pool, root, mine).await;
    seed_edge_owned_by(&pool, root, theirs, "public", world).await;

    let state = split_state(&pool).await;
    let out = walk_in(
        &pool,
        state,
        agent,
        root,
        Some(LineageDirection::Descendants),
    )
    .await;

    let ids = node_ids(&out);
    assert!(
        ids.contains(&mine),
        "CALIBRATION: the viewer's own depth-1 DESCENDANT must be reachable, or the \
         assertion below proves only that the descendant walk found nothing; got {ids:?}"
    );
    assert!(
        !ids.contains(&theirs),
        "a descendant owned by a group the viewer is not in must be ABSENT. It is \
         reachable over a PUBLIC edge, so the only control excluding it is the \
         visibility predicate on get_descendants' RECURSIVE term; got {ids:?}"
    );
}

/// THE `Both` ARM — the only one that runs two walks on one connection, and
/// the arm the handler's atomicity prose is about.
///
/// Every other test here passes `None` (which defaults to `Ancestors`) or
/// `Descendants`, so before this test the `Both` branch was NEVER EXECUTED:
/// neither the second `get_ancestor_lineage`/`get_descendant_lineage` pair on
/// the same handle nor the node/edge merge that follows them. A later shard
/// re-introducing a second `state.read_as(&viewer)` inside
/// `get_descendant_lineage` — the single most likely regression, because that
/// is what the pre-conversion shape looked like — would have falsified the
/// handler's central claim and left every assertion in this file green.
///
/// This does NOT prove single-connection-ness; nothing here can observe the
/// checkout. It makes the arm executable, so the stronger assertion has
/// somewhere to hang, and it pins the dedup (nodes by `claim_id`, edges by
/// `(source_id, target_id)`) that is otherwise unexercised.
#[sqlx::test(migrations = "../../migrations")]
async fn the_both_arm_merges_one_ancestor_and_one_descendant_without_duplicating_the_root(
    pool: PgPool,
) {
    let (agent, group) = seed_agent_with_group(&pool, "lineage-both").await;

    let root = seed_group_claim(&pool, agent, group, "both root").await;
    let ancestor = seed_group_claim(&pool, agent, group, "both ancestor").await;
    let descendant = seed_group_claim(&pool, agent, group, "both descendant").await;

    // Left as the 070 trigger stamps them: all three claims are private to the
    // SAME group, so both edges inherit it and the viewer can traverse them.
    seed_edge(&pool, ancestor, root).await;
    seed_edge(&pool, root, descendant).await;

    let state = split_state(&pool).await;
    let out = walk_in(&pool, state, agent, root, Some(LineageDirection::Both)).await;

    let ids = node_ids(&out);
    assert!(
        ids.contains(&ancestor) && ids.contains(&descendant),
        "the Both arm must merge the results of BOTH walks — an ancestor from one and \
         a descendant from the other. A missing side means one walk did not run or its \
         nodes were dropped by the merge; got {ids:?}"
    );

    // The root is returned by BOTH walks, so it is the only row the node merge
    // can duplicate. Counting is the assertion: `contains` would pass on a
    // merge that appends blindly.
    assert_eq!(
        ids.iter().filter(|i| **i == root).count(),
        1,
        "the root appears in both walks, so the HashSet dedup on claim_id is what keeps \
         it single. A duplicate here is a merge regression, not a tenancy one; got {ids:?}"
    );
    let edge_keys: Vec<(Uuid, Uuid)> = out
        .edges
        .iter()
        .map(|e| (e.source_id, e.target_id))
        .collect();
    let mut unique = edge_keys.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        edge_keys.len(),
        unique.len(),
        "the edge merge dedups on (source_id, target_id); got {edge_keys:?}"
    );
    assert!(
        edge_keys.contains(&(ancestor, root)) && edge_keys.contains(&(root, descendant)),
        "both edges must survive the merge, or the dedup above is passing over an empty \
         set; got {edge_keys:?}"
    );
}

/// THE EDGE AXIS, which neither assertion above covers.
///
/// Both endpoints are PUBLIC, so `/* {VISIBILITY:c} */` admits the ancestor on
/// every term. The only thing stopping the walk is
/// `/* {EDGE_VISIBILITY:e} */` on the `edges` join that carries it. Without this
/// arm the shard would claim a three-part control (anchor + recursive claims +
/// edges join) while pinning two parts of it.
///
/// The private edge between two public endpoints is the ONE declaration
/// migration 070's trigger honours on INSERT — it is the case where the
/// endpoint meet would WIDEN a declared-private row — so the forced UPDATE is
/// belt-and-braces here rather than load-bearing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_walk_does_not_traverse_an_edge_outside_the_viewers_groups(pool: PgPool) {
    let (agent, _group) = seed_agent_with_group(&pool, "lineage-edge-mine").await;
    let (_stranger, stranger_group) = seed_agent_with_group(&pool, "lineage-edge-theirs").await;

    let root = seed_public_claim(&pool, agent, "edge-arm root").await;
    let reachable = seed_public_claim(&pool, agent, "ancestor over a public edge").await;
    let blocked = seed_public_claim(&pool, agent, "ancestor over a private edge").await;

    seed_edge(&pool, reachable, root).await;
    seed_edge_owned_by(&pool, blocked, root, "group", stranger_group).await;

    let state = split_state(&pool).await;
    let out = walk(&pool, state, agent, root).await;

    let ids = node_ids(&out);
    // CALIBRATION: an identical public ancestor IS reached, so the absence below
    // is about the edge's tenancy and not about the claim's or the walk's.
    assert!(
        ids.contains(&reachable),
        "CALIBRATION: a public ancestor over a public edge must be reachable; got {ids:?}"
    );
    assert!(
        !ids.contains(&blocked),
        "a PUBLIC claim reachable only over an edge owned by a group the viewer is not \
         in must not enter the walk: the edge itself is the tenanted object, and its \
         existence discloses a relationship. got {ids:?}"
    );
}

/// The edge axis on the OTHER walk. `get_descendants` has its own
/// `/* {EDGE_VISIBILITY:e} */`, on its own reversed join, and the ancestor arm
/// above does not reach it — MEASURED: with only that assertion, deleting the
/// descendant walk's edge marker left every test in this shard green.
#[sqlx::test(migrations = "../../migrations")]
async fn the_descendant_walk_does_not_traverse_an_edge_outside_the_viewers_groups(pool: PgPool) {
    let (agent, _group) = seed_agent_with_group(&pool, "lineage-desc-edge-mine").await;
    let (_stranger, stranger_group) =
        seed_agent_with_group(&pool, "lineage-desc-edge-theirs").await;

    let root = seed_public_claim(&pool, agent, "descendant edge-arm root").await;
    let reachable = seed_public_claim(&pool, agent, "descendant over a public edge").await;
    let blocked = seed_public_claim(&pool, agent, "descendant over a private edge").await;

    seed_edge(&pool, root, reachable).await;
    seed_edge_owned_by(&pool, root, blocked, "group", stranger_group).await;

    let state = split_state(&pool).await;
    let out = walk_in(
        &pool,
        state,
        agent,
        root,
        Some(LineageDirection::Descendants),
    )
    .await;

    let ids = node_ids(&out);
    assert!(
        ids.contains(&reachable),
        "CALIBRATION: a public descendant over a public edge must be reachable; got {ids:?}"
    );
    assert!(
        !ids.contains(&blocked),
        "the descendant walk must not traverse an edge owned by a group the viewer is \
         not in, for the same reason the ancestor walk must not; got {ids:?}"
    );
}

/// Seed `root` with `k` derivation PARENTS and `k` derivation CHILDREN, all
/// readable by `agent`. The parents are public claims written by a SECOND
/// author, so a node whose `agent_id` came from the wrong row is visible as a
/// mismatch; every claim gets a distinct `created_at` for the same reason.
async fn seed_fan(pool: &PgPool, agent: Uuid, group: Uuid, other: Uuid, k: usize) -> Uuid {
    let root = seed_group_claim(pool, agent, group, "footprint root").await;
    for i in 0..k {
        let parent = seed_public_claim(pool, other, &format!("footprint parent {i}")).await;
        seed_edge(pool, parent, root).await;
        let child = seed_group_claim(pool, agent, group, &format!("footprint child {i}")).await;
        seed_edge(pool, root, child).await;
    }
    // Distinct, deliberately non-`now()` timestamps: one per claim in the fan.
    sqlx::query(
        "UPDATE claims c SET created_at = TIMESTAMPTZ '2020-01-01 00:00:00+00' \
                + (n.rn * INTERVAL '1 day') \
           FROM (SELECT id, row_number() OVER (ORDER BY id) AS rn FROM claims \
                  WHERE id = $1 \
                     OR id IN (SELECT source_id FROM edges WHERE target_id = $1) \
                     OR id IN (SELECT target_id FROM edges WHERE source_id = $1)) n \
          WHERE c.id = n.id",
    )
    .bind(root)
    .execute(pool)
    .await
    .expect("spread created_at");
    root
}

/// One `GET /lineage/:root?direction=both` call for an already-resolved viewer.
async fn both_walks(
    state: AppState,
    viewer: epigraph_db::visibility::Viewer,
    root: Uuid,
) -> LineageResponse {
    get_lineage(
        ViewerExtractor(viewer),
        State(state),
        Path(root),
        Query(params(Some(LineageDirection::Both))),
    )
    .await
    .expect("the viewer can read every claim in the fan, so the walk must serve")
    .0
}

/// THE CONNECTION FOOTPRINT (`F-PR26-lineage-holds-one-connection-for-n-round-trips`).
///
/// The handler holds ONE viewer-stamped connection for the whole request, so
/// the number of statements it runs on that connection is how long it pins a
/// pool slot. That number must not grow with the size of the lineage: a root
/// with 20 parents and 20 children must cost exactly as many statements as a
/// root with 2 of each. `direction=both` runs both walks, so both per-node
/// loops (ancestor and descendant) are exercised.
///
/// The second half pins what the per-node fetch used to supply: each node's
/// `agent_id` and `created_at` must still be THAT claim's stored values.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lineage_statement_count_does_not_grow_with_the_lineage(pool: PgPool) {
    let (agent, group) = seed_agent_with_group(&pool, "lineage-footprint").await;
    let (other, _other_group) = seed_agent_with_group(&pool, "lineage-footprint-other").await;

    let narrow = seed_fan(&pool, agent, group, other, 2).await;
    let wide = seed_fan(&pool, agent, group, other, 20).await;

    let state = split_state(&pool).await;
    // `Viewer` is deliberately not `Clone`: resolve one per call, OUTSIDE the
    // capture, so `Viewer::resolve`'s own statements are not counted.
    let resolve = || async {
        epigraph_db::visibility::Viewer::resolve(&pool, agent)
            .await
            .expect("resolve")
    };

    // Warm-up: the first request on a fresh pool also opens its connection.
    let _ = both_walks(state.clone(), resolve().await, narrow).await;

    let viewer = resolve().await;
    let (narrow_out, narrow_stmts) =
        statement_log::capture(both_walks(state.clone(), viewer, narrow)).await;
    let viewer = resolve().await;
    let (wide_out, wide_stmts) =
        statement_log::capture(both_walks(state.clone(), viewer, wide)).await;

    // CALIBRATION: the two walks really differ in size, and the capture sees
    // the walk's own statements, so equal counts below are about the handler.
    assert_eq!(
        narrow_out.nodes.len(),
        1 + 2 * 2,
        "narrow fan: {:?}",
        node_ids(&narrow_out)
    );
    assert_eq!(
        wide_out.nodes.len(),
        1 + 2 * 20,
        "wide fan: {:?}",
        node_ids(&wide_out)
    );
    assert!(
        wide_stmts
            .iter()
            .any(|s| s.normalized().contains("WITH RECURSIVE lineage")),
        "CALIBRATION: the capture must see the ancestor walk's CTE, or the counts \
         below compare two empty logs:\n{}",
        statement_log::describe(&wide_stmts)
    );

    assert_eq!(
        wide_stmts.len(),
        narrow_stmts.len(),
        "the lineage handler must run a FIXED number of statements on its one \
         connection, independent of how many claims the walk returns. 41 nodes ran \
         {} statements, 5 nodes ran {}.\nwide:\n{}\nnarrow:\n{}",
        wide_stmts.len(),
        narrow_stmts.len(),
        statement_log::describe(&wide_stmts),
        statement_log::describe(&narrow_stmts)
    );

    // Every node's author and creation time are its OWN stored values.
    for node in &wide_out.nodes {
        let (stored_agent, stored_created): (Uuid, chrono::DateTime<chrono::Utc>) =
            sqlx::query_as("SELECT agent_id, created_at FROM claims WHERE id = $1")
                .bind(node.claim_id)
                .fetch_one(&pool)
                .await
                .expect("stored claim");
        assert_eq!(
            node.agent_id, stored_agent,
            "node {} must carry its own claim's agent_id",
            node.claim_id
        );
        assert_eq!(
            node.created_at, stored_created,
            "node {} must carry its own claim's created_at",
            node.claim_id
        );
    }
    // The fan has two authors, so the per-node check above can fail.
    let authors: std::collections::HashSet<Uuid> =
        wide_out.nodes.iter().map(|n| n.agent_id).collect();
    assert_eq!(
        authors,
        [agent, other].into_iter().collect(),
        "CALIBRATION: the wide fan mixes two authors"
    );
}

/// One lineage call with an explicit `max_depth`, for an already-seeded root.
async fn walk_to_depth(
    pool: &PgPool,
    agent: Uuid,
    root: Uuid,
    max_depth: u32,
    direction: LineageDirection,
) -> LineageResponse {
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve");
    get_lineage(
        ViewerExtractor(viewer),
        State(split_state(pool).await),
        Path(root),
        Query(LineageParams {
            max_depth: Some(max_depth),
            max_nodes: None,
            direction: Some(direction),
            include_evidence: None,
            include_traces: None,
            include_retired: None,
        }),
    )
    .await
    .expect("the viewer can read every claim in the chain, so the walk must serve")
    .0
}

/// `truncated` on `GET /lineage/:claim_id` is EXACT, in every direction: a chain
/// that ends exactly at `max_depth` is complete, and one with a claim beyond it
/// is cut.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lineage_truncated_flag_is_exact_at_max_depth(pool: PgPool) {
    const CUT: u32 = 3;
    let (agent, _group) = seed_agent_with_group(&pool, "lineage-trunc").await;

    // c0 -> c1 -> ... -> c{CUT + 1}. Ascending, c{CUT}'s ancestry ends at
    // exactly CUT and c{CUT + 1}'s runs one past it; descending, the same holds
    // for c1 and c0.
    let mut chain = Vec::new();
    for i in 0..=(CUT + 1) {
        let c = seed_public_claim(&pool, agent, &format!("trunc chain {i}")).await;
        if let Some(prev) = chain.last() {
            seed_edge(&pool, *prev, c).await;
        }
        chain.push(c);
    }
    let at_cut = chain[CUT as usize];
    let past_cut = chain[CUT as usize + 1];

    for (direction, complete_root, cut_root) in [
        (LineageDirection::Ancestors, at_cut, past_cut),
        (LineageDirection::Descendants, chain[1], chain[0]),
    ] {
        let complete = walk_to_depth(&pool, agent, complete_root, CUT, direction).await;
        assert_eq!(
            complete.depth_reached,
            CUT,
            "{direction:?}: {:?}",
            node_ids(&complete)
        );
        assert!(
            !complete.truncated,
            "{direction:?}: a lineage ending exactly at max_depth is complete and must \
             not be reported truncated"
        );

        let cut = walk_to_depth(&pool, agent, cut_root, CUT, direction).await;
        assert!(
            cut.truncated,
            "{direction:?}: a claim lies past max_depth, so the response must say it was cut"
        );
        assert_eq!(
            cut.nodes.len(),
            CUT as usize + 1,
            "{direction:?}: {:?}",
            node_ids(&cut)
        );
    }

    // `both`: complete only when NEITHER side is cut.
    let both_complete = walk_to_depth(&pool, agent, at_cut, CUT, LineageDirection::Both).await;
    assert!(
        !both_complete.truncated,
        "both: from c{CUT} the ancestors end exactly at max_depth and the descendants \
         before it, so the merged response is complete"
    );
    let both_cut = walk_to_depth(&pool, agent, chain[0], CUT, LineageDirection::Both).await;
    assert!(
        both_cut.truncated,
        "both: from c0 the descendants run past max_depth, so the merged response is cut \
         even though the ancestor side is empty"
    );
}

/// One lineage call with an explicit `max_nodes` (default depth).
async fn walk_capped(
    pool: &PgPool,
    agent: Uuid,
    root: Uuid,
    direction: LineageDirection,
    max_nodes: u32,
) -> LineageResponse {
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve");
    get_lineage(
        ViewerExtractor(viewer),
        State(split_state(pool).await),
        Path(root),
        Query(LineageParams {
            max_depth: None,
            max_nodes: Some(max_nodes),
            direction: Some(direction),
            include_evidence: None,
            include_traces: None,
            include_retired: None,
        }),
    )
    .await
    .expect("the viewer can read every claim in the fixture, so the walk must serve")
    .0
}

/// Every edge served joins two served claims: a cap that trims `nodes` but
/// not `edges` would hand the client edges into claims it never received.
fn assert_edges_closed(r: &LineageResponse, what: &str) {
    let ids: std::collections::HashSet<Uuid> = node_ids(r).into_iter().collect();
    for e in &r.edges {
        assert!(
            ids.contains(&e.source_id) && ids.contains(&e.target_id),
            "{what}: edge {} -> {} names a claim outside `nodes`",
            e.source_id,
            e.target_id
        );
    }
}

/// THE NODE CAP (backlog 04007084): a lineage WIDER than `max_nodes` comes
/// back with at most `max_nodes` claims, the root among them, and says exactly
/// how many readable claims it left out. A lineage exactly as wide as the cap
/// is complete and says so; the boundary is what proves the count exact rather
/// than "at least one".
///
/// Before the fix the route passed `max_nodes: None` to the ancestor walk and
/// the descendant walk had no cap at all, so `nodes` grew with the fan-out at
/// any depth and nothing in the response could report a cut.
#[sqlx::test(migrations = "../../migrations")]
async fn the_node_cap_cuts_a_wide_lineage_and_counts_exactly_what_it_left_out(pool: PgPool) {
    const FAN: usize = 6; // parents AND children of the root, all readable
    let (agent, group) = seed_agent_with_group(&pool, "lineage-cap").await;
    let (other, _other_group) = seed_agent_with_group(&pool, "lineage-cap-other").await;
    let root = seed_fan(&pool, agent, group, other, FAN).await;

    for direction in [LineageDirection::Ancestors, LineageDirection::Descendants] {
        // CALIBRATION: uncapped (default cap), the whole side comes back.
        let full = walk_in(
            &pool,
            split_state(&pool).await,
            agent,
            root,
            Some(direction),
        )
        .await;
        assert_eq!(
            full.nodes.len(),
            1 + FAN,
            "{direction:?}: {:?}",
            node_ids(&full)
        );
        assert!(!full.truncated && full.nodes_omitted == 0, "{direction:?}");

        let cap = 4u32;
        let cut = walk_capped(&pool, agent, root, direction, cap).await;
        assert_eq!(cut.max_nodes, cap, "{direction:?}: the cap is echoed");
        assert_eq!(
            cut.nodes.len(),
            cap as usize,
            "{direction:?}: nothing beyond the cap may be returned; got {:?}",
            node_ids(&cut)
        );
        assert!(
            node_ids(&cut).contains(&root),
            "{direction:?}: the root is always served"
        );
        assert!(
            cut.truncated,
            "{direction:?}: a capped response must say it was cut"
        );
        assert!(
            !cut.truncated_by_depth,
            "{direction:?}: the fan is one layer deep, so the cut is the cap's alone"
        );
        assert_eq!(
            cut.nodes_omitted as usize,
            1 + FAN - cap as usize,
            "{direction:?}: the count of left-out claims must be exact"
        );
        assert_edges_closed(&cut, &format!("{direction:?}"));

        // Exactly at the cap: complete.
        let exact = walk_capped(&pool, agent, root, direction, (1 + FAN) as u32).await;
        assert_eq!(exact.nodes.len(), 1 + FAN, "{direction:?}");
        assert!(
            !exact.truncated && exact.nodes_omitted == 0,
            "{direction:?}: a lineage exactly as wide as the cap is complete"
        );
    }

    // `both` shares one budget: 7 ancestors-side claims (root included) fit a
    // cap of 10, leaving the descendant walk 10 - 7 + 1 = 4 (its root is the
    // shared one), so 3 of the 6 children are served and 3 are counted.
    let both = walk_capped(&pool, agent, root, LineageDirection::Both, 10).await;
    assert_eq!(both.nodes.len(), 10, "both: {:?}", node_ids(&both));
    assert!(both.truncated && !both.truncated_by_depth);
    assert_eq!(both.nodes_omitted, 3);
    assert_edges_closed(&both, "both");

    // A cap of 0 is clamped to 1: the root, flagged as cut, never served as a
    // complete lineage.
    let zero = walk_capped(&pool, agent, root, LineageDirection::Ancestors, 0).await;
    assert_eq!(node_ids(&zero), vec![root]);
    assert_eq!(zero.max_nodes, 1);
    assert!(zero.truncated);
    assert_eq!(zero.nodes_omitted as usize, FAN);
}

/// `both`: a claim BOTH walks reach, cut by the descendant walk but served by
/// the ancestor walk, is in `nodes` and must not be counted as omitted.
///
/// The two walks follow different edges, so such a claim needs no special
/// graph: `x supports root` makes it an ancestor, `root supports x` a
/// descendant. With the cap exactly the ancestor side's size, the descendant
/// walk keeps only the root and cuts `x` and every child; summing the two
/// walks' cuts would report one claim too many.
#[sqlx::test(migrations = "../../migrations")]
async fn the_both_arm_counts_a_claim_one_walk_cut_and_the_other_served_once(pool: PgPool) {
    const PARENTS: usize = 2;
    const CHILDREN: usize = 3;
    let (agent, group) = seed_agent_with_group(&pool, "lineage-cap-overlap").await;
    let root = seed_group_claim(&pool, agent, group, "overlap root").await;
    let x = seed_group_claim(&pool, agent, group, "both an ancestor and a descendant").await;
    seed_edge(&pool, x, root).await;
    seed_edge(&pool, root, x).await;
    for i in 0..PARENTS {
        let p = seed_group_claim(&pool, agent, group, &format!("overlap parent {i}")).await;
        seed_edge(&pool, p, root).await;
    }
    for i in 0..CHILDREN {
        let c = seed_group_claim(&pool, agent, group, &format!("overlap child {i}")).await;
        seed_edge(&pool, root, c).await;
    }

    // Ancestor side: root, x and the parents.
    let cap = (2 + PARENTS) as u32;
    let up = walk_capped(&pool, agent, root, LineageDirection::Ancestors, cap).await;
    assert!(
        !up.truncated && node_ids(&up).contains(&x),
        "CALIBRATION: the ancestor side fits the cap exactly and serves x; got {:?}",
        node_ids(&up)
    );

    let both = walk_capped(&pool, agent, root, LineageDirection::Both, cap).await;
    assert_eq!(
        both.nodes.len(),
        cap as usize,
        "both: {:?}",
        node_ids(&both)
    );
    assert!(
        node_ids(&both).contains(&x),
        "x is served by the ancestor walk"
    );
    assert!(both.truncated, "the descendant walk was cut");
    assert_eq!(
        both.nodes_omitted as usize, CHILDREN,
        "only the children are missing from `nodes`; x was cut by one walk but \
         served by the other and must not be counted"
    );
    assert_edges_closed(&both, "both");
}

/// The descendant cap runs before the edges are read: a back-edge from a cut
/// claim into a kept one is not served (T104 review finding 1).
///
/// The fan fixtures above cannot tell the order apart for the DESCENDANT walk:
/// a cut child's only parent is the kept root, and its edge hangs off the cut
/// child, so no served claim names it. Here `root -> a -> c` and `root -> k`
/// put `c` at depth 2 and `k` at depth 1, and `c -> k` makes `k` name `c` as a
/// parent. A cap of 3 keeps root, a and k and cuts c, so the edge `c -> k`
/// must not be served.
#[sqlx::test(migrations = "../../migrations")]
async fn the_descendant_cap_does_not_serve_a_back_edge_from_a_cut_claim(pool: PgPool) {
    let (agent, group) = seed_agent_with_group(&pool, "lineage-cap-back-edge").await;
    let root = seed_group_claim(&pool, agent, group, "back-edge root").await;
    let a = seed_group_claim(&pool, agent, group, "back-edge a").await;
    let k = seed_group_claim(&pool, agent, group, "back-edge k").await;
    let c = seed_group_claim(&pool, agent, group, "back-edge c").await;
    seed_edge(&pool, root, a).await;
    seed_edge(&pool, a, c).await;
    seed_edge(&pool, root, k).await;
    seed_edge(&pool, c, k).await; // the back-edge into a kept claim

    // CALIBRATION: with room for all four, c is served and so is c -> k.
    let full = walk_capped(&pool, agent, root, LineageDirection::Descendants, 4).await;
    assert_eq!(full.nodes.len(), 4, "{:?}", node_ids(&full));
    assert!(
        full.edges
            .iter()
            .any(|e| e.source_id == c && e.target_id == k),
        "CALIBRATION: the back-edge c -> k must be served uncapped, or the capped \
         assertion below proves nothing"
    );

    let cut = walk_capped(&pool, agent, root, LineageDirection::Descendants, 3).await;
    let mut ids = node_ids(&cut);
    ids.sort();
    let mut want = vec![root, a, k];
    want.sort();
    assert_eq!(ids, want, "the cap keeps the root and the depth-1 layer");
    assert!(cut.truncated && !cut.truncated_by_depth);
    assert_eq!(cut.nodes_omitted, 1);
    assert_edges_closed(&cut, "descendants with a back-edge from a cut claim");
}

/// `nodes_omitted` counts only claims the viewer can READ (T104 review
/// finding 2). The count is a new disclosure surface: a cap applied before the
/// visibility filter, or a count taken from an unfiltered walk, would tell the
/// viewer how many claims it cannot see hang off the root.
///
/// The root is the viewer's; `READABLE` claims on each side are readable to
/// it, and `HIDDEN` more are group-private to a stranger's group, reachable
/// over PUBLIC edges so that only the claim predicate excludes them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_node_cap_counts_only_claims_the_viewer_can_read(pool: PgPool) {
    const READABLE: usize = 4;
    const HIDDEN: usize = 3;
    let (agent, group) = seed_agent_with_group(&pool, "lineage-cap-mine").await;
    let (stranger, stranger_group) = seed_agent_with_group(&pool, "lineage-cap-theirs").await;
    let world = world_group(&pool).await;

    let root = seed_group_claim(&pool, agent, group, "count root").await;
    let mut hidden = Vec::new();
    for i in 0..READABLE {
        let p = seed_public_claim(&pool, stranger, &format!("readable parent {i}")).await;
        seed_edge(&pool, p, root).await;
        let c = seed_group_claim(&pool, agent, group, &format!("readable child {i}")).await;
        seed_edge(&pool, root, c).await;
    }
    for i in 0..HIDDEN {
        let p = seed_group_claim(
            &pool,
            stranger,
            stranger_group,
            &format!("hidden parent {i}"),
        )
        .await;
        seed_edge_owned_by(&pool, p, root, "public", world).await;
        let c = seed_group_claim(
            &pool,
            stranger,
            stranger_group,
            &format!("hidden child {i}"),
        )
        .await;
        seed_edge_owned_by(&pool, root, c, "public", world).await;
        hidden.extend([p, c]);
    }

    // CALIBRATION: the hidden claims are really in the graph, one edge each.
    let edges_at_root: i64 =
        sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1 OR target_id = $1")
            .bind(root)
            .fetch_one(&pool)
            .await
            .expect("count edges");
    assert_eq!(edges_at_root as usize, 2 * (READABLE + HIDDEN));

    for direction in [LineageDirection::Ancestors, LineageDirection::Descendants] {
        // CALIBRATION: uncapped, exactly the readable side is served.
        let full = walk_capped(&pool, agent, root, direction, 100).await;
        assert_eq!(
            full.nodes.len(),
            1 + READABLE,
            "{direction:?}: {:?}",
            node_ids(&full)
        );
        assert!(!full.truncated && full.nodes_omitted == 0, "{direction:?}");

        let cap = 3u32;
        let cut = walk_capped(&pool, agent, root, direction, cap).await;
        assert_eq!(cut.nodes.len(), cap as usize, "{direction:?}");
        assert!(
            node_ids(&cut).iter().all(|id| !hidden.contains(id)),
            "{direction:?}: a hidden claim was served"
        );
        assert!(cut.truncated, "{direction:?}");
        assert_eq!(
            cut.nodes_omitted as usize,
            1 + READABLE - cap as usize,
            "{direction:?}: the count must cover readable claims only, not the {HIDDEN} \
             the viewer cannot see"
        );
    }

    // `both`: root + 4 parents fill a cap of 5; the descendant walk keeps only
    // the shared root, so the 4 readable children are counted and nothing else.
    let both = walk_capped(&pool, agent, root, LineageDirection::Both, 5).await;
    assert_eq!(both.nodes.len(), 5, "both: {:?}", node_ids(&both));
    assert!(both.truncated);
    assert_eq!(both.nodes_omitted as usize, READABLE);
}

/// A retired link and what lies past it are served only with
/// `include_retired`, each such edge marked. A link retired as derivation but in
/// force under another relationship, which only the downward walk follows, is
/// live in the merged answer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_link_is_served_only_on_request_and_marked(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "lineage-retired").await;
    let root = seed_public_claim(&pool, agent, "root").await;
    let up = seed_public_claim(&pool, agent, "ancestor").await;
    let down = seed_public_claim(&pool, agent, "descendant").await;
    for (source, target) in [(up, root), (root, down)] {
        seed_edge(&pool, source, target).await;
    }
    sqlx::query(
        "UPDATE edges SET relationship = 'supports', valid_to = now() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .expect("retire both links");
    let ask = |direction, include_retired| {
        let pool = pool.clone();
        async move {
            let viewer = epigraph_db::visibility::Viewer::resolve(&pool, agent)
                .await
                .expect("resolve");
            let out = get_lineage(
                ViewerExtractor(viewer),
                State(split_state(&pool).await),
                Path(root),
                Query(LineageParams {
                    include_retired,
                    ..params(Some(direction))
                }),
            )
            .await
            .expect("lineage")
            .0;
            let mut links: Vec<(Uuid, Uuid, bool)> = out
                .edges
                .iter()
                .map(|e| (e.source_id, e.target_id, e.retired))
                .collect();
            links.sort();
            (out.nodes.len(), links)
        }
    };
    for direction in [
        LineageDirection::Ancestors,
        LineageDirection::Descendants,
        LineageDirection::Both,
    ] {
        assert_eq!(ask(direction, None).await, (1, vec![]), "{direction:?}");
    }
    assert_eq!(
        ask(LineageDirection::Ancestors, Some(true)).await,
        (2, vec![(up, root, true)])
    );
    assert_eq!(
        ask(LineageDirection::Descendants, Some(true)).await,
        (2, vec![(root, down, true)])
    );
    let mut both = vec![(up, root, true), (root, down, true)];
    both.sort();
    assert_eq!(
        ask(LineageDirection::Both, Some(true)).await,
        (3, both.clone())
    );

    // `down -> up` closes a loop, so the downward walk also meets `up -> root`,
    // which `refines` now gives in force.
    seed_edge(&pool, down, up).await;
    seed_edge(&pool, up, root).await;
    sqlx::query("UPDATE edges SET relationship = 'refines' WHERE valid_to IS NULL")
        .execute(&pool)
        .await
        .expect("another relationship");
    let (_, links) = ask(LineageDirection::Both, Some(true)).await;
    assert!(links.contains(&(up, root, false)), "{links:?}");
    assert!(links.contains(&(root, down, true)), "{links:?}");
}
