//! A first edge wire whose BBA may not enter the target's cache leaves the
//! cache as it was (backlog d96bf019).
//!
//! # What was wrong
//!
//! A non-owner links a believed claim of its own group (private) to a PUBLIC
//! claim with `corroborates`, the way MCP `link_epistemic` does it: the edge
//! is written on the caller's stamped application session and
//! `auto_wire_edge_if_epistemic` stores the edge's BBA on the target. The
//! derivation scope rule (ruling R-22) keeps that BBA out of the public
//! target's cache, because its source is narrower than the target. The wire
//! then refolded the target anyway. When the target had a cache but no other
//! admissible input, ruling R-80's vacate took the new row for the cache's only
//! input and wrote full ignorance: Bel 0, Pl 1, BetP 0.5, `not_enough_info`.
//! One edge from a believed source blanked a believed claim, and every reader
//! of the public claim saw the moment a hidden edge was wired onto it.
//!
//! # What is pinned
//!
//! * the reported shape: after the wire, the target's whole cache is what it
//!   was (Bel > 0), and the edge's BBA is stored;
//! * the control: the same wire from a PUBLIC believed source still refolds
//!   the target from the edge's BBA (the gate is not "never refold");
//! * a RE-wire of a row that was folded while admissible and has since been
//!   narrowed still refolds (here R-80 vacates), so the gate is keyed on a
//!   first wire, not on admissibility alone.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{EdgeRepository, ScopedPool, SessionGucMode};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, auto_wire_edge_if_epistemic, ensure_binary_frame, EdgeFactorOutcome,
};
use sqlx::PgPool;
use uuid::Uuid;

/// (Bel, Pl, BetP, belief_frame_id, classification).
type Cache = (
    Option<f64>,
    Option<f64>,
    Option<f64>,
    Option<Uuid>,
    Option<String>,
);

async fn cache(pool: &PgPool, claim: Uuid) -> Cache {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, belief_frame_id, classification \
         FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the cache")
}

async fn claim(pool: &PgPool, author: Uuid, group: Uuid, visibility: &str, what: &str) -> Uuid {
    let content = format!("d96bf019 {what} {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, sha256($1::bytea), 0.6, $2, true, $3, $4) RETURNING id",
    )
    .bind(&content)
    .bind(author)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// A believed source: interval [0.7, 0.9].
async fn believe(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("plant the source interval");
}

/// A believed cache on `binary_truth` with no combine input behind it (a cache
/// whose input was since retracted, or one an older writer left).
async fn cached_without_input(pool: &PgPool, claim: Uuid, binary: Uuid) -> Cache {
    sqlx::query(
        "UPDATE claims SET belief = 0.5, plausibility = 0.8, pignistic_prob = 0.65, \
                           belief_frame_id = $2, classification = 'supported' \
         WHERE id = $1",
    )
    .bind(claim)
    .bind(binary)
    .execute(pool)
    .await
    .expect("plant the cache");
    cache(pool, claim).await
}

async fn edge_rows(pool: &PgPool, edge: Uuid, target: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions \
         WHERE slot_kind = 'edge' AND slot_id = $1 AND claim_id = $2 AND retracted_at IS NULL",
    )
    .bind(edge)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("count the edge's rows")
}

struct World {
    binary: Uuid,
    author: Uuid,
    author_group: Uuid,
    linker: Uuid,
    linker_group: Uuid,
    linker_viewer: Viewer,
    scoped: ScopedPool,
}

async fn world(pool: &PgPool) -> World {
    let public = fixture::public_viewer(pool).await;
    let binary = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &public)
        .await
        .expect("binary_truth");
    let (author, author_group) = fixture::seed_agent_with_group(pool, "d96bf019-author").await;
    let (linker, linker_group) = fixture::seed_agent_with_group(pool, "d96bf019-linker").await;
    let linker_viewer = Viewer::resolve(pool, linker).await.expect("linker viewer");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        binary,
        author,
        author_group,
        linker,
        linker_group,
        linker_viewer,
        scoped,
    }
}

/// `link_epistemic`'s write and wire, as the linker on its stamped
/// application session: the symmetric `corroborates` edge, then
/// `auto_wire_edge_if_epistemic` with the BBA attributed to the source's
/// author. Returns the edge and the wire's outcome.
async fn link(
    w: &World,
    source: Uuid,
    source_author: Uuid,
    target: Uuid,
) -> (Uuid, Option<EdgeFactorOutcome>) {
    let mut tx = w
        .scoped
        .begin_as(&w.linker_viewer)
        .await
        .expect("stamped app session");
    let up = EdgeRepository::create_symmetric_if_absent_oriented_conn(
        &mut tx,
        source,
        target,
        "corroborates",
        serde_json::json!({}),
    )
    .await
    .expect("write the edge as the linker");
    assert!(up.was_created, "PREMISE: a fresh edge");
    let outcome = auto_wire_edge_if_epistemic(
        &mut tx,
        &w.linker_viewer,
        true,
        up.edge_id,
        up.source_id,
        "claim",
        up.target_id,
        "claim",
        "corroborates",
        source_author,
    )
    .await;
    tx.commit().await.expect("commit");
    (up.edge_id, outcome)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_sources_first_wire_onto_a_public_claim_leaves_its_cache(pool: PgPool) {
    let w = world(&pool).await;
    let target = claim(&pool, w.author, w.author_group, "public", "public target").await;
    let source = claim(&pool, w.linker, w.linker_group, "group", "private source").await;
    believe(&pool, source).await;
    let before = cached_without_input(&pool, target, w.binary).await;

    let (edge, outcome) = link(&w, source, w.linker, target).await;

    assert_eq!(
        outcome,
        Some(EdgeFactorOutcome::Wired),
        "PREMISE: the edge's BBA is materialized"
    );
    assert_eq!(
        edge_rows(&pool, edge, target).await,
        1,
        "PREMISE: the edge's BBA is stored on the target"
    );
    let after = cache(&pool, target).await;
    assert!(
        after.0.is_some_and(|bel| bel > 0.0),
        "a believed claim must not drop to Bel 0 on an edge from a believed source: {after:?}"
    );
    assert_eq!(
        after, before,
        "a BBA the target's cache may not fold must leave the whole cache as it was"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_sources_first_wire_still_refolds_the_target(pool: PgPool) {
    let w = world(&pool).await;
    let target = claim(&pool, w.author, w.author_group, "public", "public target").await;
    // The linker's group owns the source, so the linker may link from it (482).
    let source = claim(&pool, w.author, w.linker_group, "public", "public source").await;
    believe(&pool, source).await;
    let before = cached_without_input(&pool, target, w.binary).await;

    let (edge, outcome) = link(&w, source, w.author, target).await;

    assert_eq!(outcome, Some(EdgeFactorOutcome::Wired), "PREMISE: wired");
    assert_eq!(edge_rows(&pool, edge, target).await, 1, "PREMISE: stored");
    let after = cache(&pool, target).await;
    assert_ne!(
        after, before,
        "an admissible edge BBA is folded into the target's cache"
    );
    assert!(
        after.0.is_some_and(|bel| bel > 0.0) && after.3 == Some(w.binary),
        "the refold is the edge's support on binary_truth: {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rewire_of_a_since_narrowed_edge_still_refolds(pool: PgPool) {
    let (_bypass_pool, bypass) = fixture::bypass(&pool).await;
    let w = world(&pool).await;
    let target = claim(&pool, w.author, w.author_group, "public", "public target").await;
    // The linker's group owns the source, so the linker may link from it (482).
    let source = claim(&pool, w.author, w.linker_group, "public", "public source").await;
    believe(&pool, source).await;
    cached_without_input(&pool, target, w.binary).await;
    let (edge, outcome) = link(&w, source, w.author, target).await;
    assert_eq!(outcome, Some(EdgeFactorOutcome::Wired), "PREMISE: wired");
    let folded = cache(&pool, target).await;
    assert!(
        folded.0.is_some_and(|bel| bel > 0.0),
        "PREMISE: the admissible edge is folded: {folded:?}"
    );

    // The edge is narrowed to a group after its BBA was folded: the cache now
    // carries a row no reader of the public target may see behind it.
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(edge)
    .bind(w.linker_group)
    .execute(&pool)
    .await
    .expect("narrow the edge");

    // The factor backfill's re-wire (maintenance session, rewrites the row in
    // place) must still refold: with no other admissible input, R-80 vacates.
    let mut conn = pool.acquire().await.expect("acquire");
    let rewired = auto_wire_ds_for_edge(
        &mut conn,
        &bypass,
        edge,
        w.author,
        source,
        target,
        "corroborates",
    )
    .await
    .expect("re-wire");
    drop(conn);
    assert_eq!(rewired, EdgeFactorOutcome::Wired, "PREMISE: re-wired");
    let after = cache(&pool, target).await;
    assert_eq!(
        (after.0, after.1, after.2, after.4.as_deref()),
        (Some(0.0), Some(1.0), Some(0.5), Some("not_enough_info")),
        "a re-wire of a row the cache folded must drop it (R-80 vacate): {after:?}"
    );
}
