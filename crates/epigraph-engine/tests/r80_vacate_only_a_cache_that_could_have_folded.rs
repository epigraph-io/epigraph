//! Ruling R-80 vacates only a cache that could have folded the input it now
//! finds inadmissible (backlog d96bf019; migration 415).
//!
//! # What was wrong
//!
//! R-80 replaces a claim's cache with full ignorance (Bel 0, Pl 1, BetP 0.5,
//! `not_enough_info`) when the claim has combine inputs, the derivation scope
//! rule (R-22) admits none of them, and the claim has a cache. "Has a cache"
//! was the whole provenance test. A claim with a believed cache, onto which a
//! group-private believed source was later wired (an edge-factor BBA its
//! public readers may not see), kept its cache on the wire (the first-wire
//! guard) and lost it on the next claim-wide recompute: the maintenance
//! recompute, a cascade repair, a widening act. That destroyed a legitimate
//! value and told every reader of the claim that a hidden input had been
//! wired.
//!
//! # What is pinned
//!
//! * a cache written BEFORE an inadmissible input was first stored survives
//!   the claim-wide recompute (it fails on a tree without the fold provenance
//!   marker);
//! * a widening act's recompute asks more, because the audience of the value
//!   itself grows: the cache survives only when it equals a fold of what the
//!   new audience may read, whatever its age, its recorded frame or the kind of
//!   rows beside it (backlog 34ce3bac);
//! * R-80's guarantee: a cache that folded an input while it was admissible is
//!   vacated once the input is narrowed (the edge, or the edge's source
//!   claim), including after the narrowed row is rewritten in place (the BBA
//!   upsert resets `created_at`, so the comparison must not read it);
//! * the guarantee holds for every derivation source R-22 reads: the BBA row
//!   itself, the evidence it cites, the edge and the edge's source claim;
//! * it holds when ANY folded input is narrowed, even when a later hidden
//!   input sits beside it (the gate is "some inadmissible input could have
//!   been folded", not "all of them could");
//! * a write that leaves the cache's value as it was (a re-applied value) does
//!   not re-date the cache past a later hidden input;
//! * the oracle for the other recompute paths: a later hidden input changes
//!   nothing about what the retraction cascade does when the admissible input
//!   the cache folded is withdrawn (it vacates, exactly as it does for the
//!   same claim without the hidden input).
//!
//! The "survives a claim-wide recompute" test and the re-apply test read only
//! columns that exist without migration 415, so they run unchanged against a tree without
//! it and show the defect there. The any-vs-all test reads 415's columns for
//! its timing premise.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{EdgeRepository, ScopedPool, SessionGucMode};
use epigraph_engine::edge_factor::{
    auto_wire_edge_if_epistemic, ensure_binary_frame, preview_claim_belief_on_frame,
    recompute_claim_cached_belief, recompute_widened_claim_cached_belief, EdgeFactorOutcome,
};
use epigraph_engine::retraction_cascade::cascade_after_edge_withdrawal;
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

/// The vacuous cache R-80 and the cascade's unbacked arm write.
fn is_vacuous(c: &Cache) -> bool {
    (c.0, c.1, c.2, c.4.as_deref()) == (Some(0.0), Some(1.0), Some(0.5), Some("not_enough_info"))
}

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
    let content = format!("d96bf019-r80 {what} {}", Uuid::new_v4());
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

/// A believed source: interval [lo, hi].
async fn believe(pool: &PgPool, claim: Uuid, lo: f64, hi: f64) {
    sqlx::query("UPDATE claims SET belief = $2, plausibility = $3 WHERE id = $1")
        .bind(claim)
        .bind(lo)
        .bind(hi)
        .execute(pool)
        .await
        .expect("plant the source interval");
}

/// A believed cache on `binary_truth` with no combine input behind it: the
/// value a claim carries before anything below is wired onto it.
async fn legacy_cache(pool: &PgPool, claim: Uuid, binary: Uuid) -> Cache {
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

async fn edge_rows(pool: &PgPool, edge: Uuid, target: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM mass_functions \
         WHERE slot_kind = 'edge' AND slot_id = $1 AND claim_id = $2 AND retracted_at IS NULL",
    )
    .bind(edge)
    .bind(target)
    .fetch_all(pool)
    .await
    .expect("read the edge's rows")
}

struct World {
    binary: Uuid,
    author: Uuid,
    author_group: Uuid,
    linker: Uuid,
    linker_group: Uuid,
    linker_viewer: Viewer,
    scoped: ScopedPool,
    bypass: fixture::BypassViewer,
    _bypass_pool: ScopedPool,
}

async fn world(pool: &PgPool) -> World {
    let (bypass_pool, bypass) = fixture::bypass(pool).await;
    let public = fixture::public_viewer(pool).await;
    let binary = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &public)
        .await
        .expect("binary_truth");
    let (author, author_group) = fixture::seed_agent_with_group(pool, "r80-author").await;
    let (linker, linker_group) = fixture::seed_agent_with_group(pool, "r80-linker").await;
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
        bypass,
        _bypass_pool: bypass_pool,
    }
}

/// `link_epistemic`'s write and wire, as the linker on its stamped
/// application session, in its own transaction: the symmetric `corroborates`
/// edge, then `auto_wire_edge_if_epistemic` with the BBA attributed to the
/// source's author.
async fn link(w: &World, source: Uuid, source_author: Uuid, target: Uuid) -> Uuid {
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
    assert_eq!(
        outcome,
        Some(EdgeFactorOutcome::Wired),
        "PREMISE: the edge's BBA is materialized"
    );
    up.edge_id
}

/// A public target with a believed cache, and a group-private believed
/// source of another group wired onto it AFTER the cache was written. The
/// wire leaves the cache (the first-wire guard); returns the target, the
/// edge and the cache as it stands.
async fn legacy_cache_then_private_wire(pool: &PgPool, w: &World) -> (Uuid, Uuid, Cache) {
    let target = claim(pool, w.author, w.author_group, "public", "public target").await;
    let source = claim(pool, w.linker, w.linker_group, "group", "private source").await;
    believe(pool, source, 0.7, 0.9).await;
    let before = legacy_cache(pool, target, w.binary).await;
    let edge = link(w, source, w.linker, target).await;
    assert_eq!(
        edge_rows(pool, edge, target).await.len(),
        1,
        "PREMISE: the edge's BBA is stored on the target"
    );
    assert_eq!(
        cache(pool, target).await,
        before,
        "PREMISE: the first wire leaves the cache"
    );
    (target, edge, before)
}

/// A public target whose cache FOLDED a public believed source's edge BBA.
/// Returns the target, the source and the edge.
async fn folded_from_public_edge(pool: &PgPool, w: &World) -> (Uuid, Uuid, Uuid) {
    let target = claim(pool, w.author, w.author_group, "public", "public target").await;
    // The linker's group owns the source, so the linker may link from it (482).
    let source = claim(pool, w.author, w.linker_group, "public", "public source").await;
    believe(pool, source, 0.7, 0.9).await;
    let before = legacy_cache(pool, target, w.binary).await;
    let edge = link(w, source, w.author, target).await;
    let folded = cache(pool, target).await;
    assert_ne!(folded, before, "PREMISE: the admissible edge BBA is folded");
    assert!(
        folded.0.is_some_and(|bel| bel > 0.0) && !is_vacuous(&folded),
        "PREMISE: the fold carries the edge's support: {folded:?}"
    );
    (target, source, edge)
}

async fn narrow_edge(pool: &PgPool, edge: Uuid, group: Uuid) {
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(edge)
    .bind(group)
    .execute(pool)
    .await
    .expect("narrow the edge");
}

async fn recompute(pool: &PgPool, viewer: &Viewer, target: Uuid) -> bool {
    let mut conn = pool.acquire().await.expect("acquire");
    recompute_claim_cached_belief(&mut conn, viewer, target)
        .await
        .expect("claim-wide recompute")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_written_before_a_private_wire_survives_a_claim_wide_recompute(pool: PgPool) {
    let w = world(&pool).await;
    let (target, _edge, before) = legacy_cache_then_private_wire(&pool, &w).await;

    // The maintenance recompute (`recompute_beliefs`), the cascades' repair,
    // the factor backfill: every claim-wide recompute decides R-80 here. With
    // no admissible input and nothing to vacate it writes nothing at all (so
    // it cannot re-date the cache either).
    let wrote = recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert!(
        !is_vacuous(&after),
        "a cache written before the private input existed cannot carry it; \
         the claim-wide recompute must not blank it: {after:?}"
    );
    assert_eq!(
        after, before,
        "the recompute leaves the cache exactly as it was"
    );
    assert!(!wrote, "the recompute must write nothing over the cache");
}

/// The widening act's recompute as `viewer`: what it answers, and the cache.
async fn widen(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> (bool, Cache) {
    let settled = recompute_widened_claim_cached_belief(
        &mut pool.acquire().await.expect("acquire"),
        viewer,
        claim,
    )
    .await
    .expect("widening recompute");
    (settled, cache(pool, claim).await)
}

/// Record `frame` as the one the cache was folded on; its value and its fold
/// time stay.
async fn on_frame(pool: &PgPool, claim: Uuid, frame: Option<Uuid>) -> Cache {
    sqlx::query("UPDATE claims SET belief_frame_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(frame)
        .execute(pool)
        .await
        .expect("record the frame");
    cache(pool, claim).await
}

/// The columns a belief propagation writes (`apply_bp_updates`): the recorded
/// frame is left as it is.
async fn propagate_onto(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "UPDATE claims SET pignistic_prob = 0.88, belief = 0.85, plausibility = 0.91 \
          WHERE id = $1",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("apply a propagation");
}

/// An ingest template row on its own frame, which is returned.
async fn template_row(pool: &PgPool, claim: Uuid, agent: Uuid) -> Uuid {
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('research_validity', ARRAY['supported', 'unsupported']) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("the template frame");
    epigraph_db::MassFunctionRepository::store(
        pool,
        claim,
        frame,
        Some(agent),
        &serde_json::json!({"0": 0.1, "0,1": 0.9}),
        None,
        None,
        None,
        "unknown",
        None,
    )
    .await
    .expect("the template row");
    sqlx::query(
        "UPDATE mass_functions SET source_strength = 0.3 WHERE claim_id = $1 AND frame_id = $2",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("the template's strength");
    frame
}

/// Write the claim's cache as the fold of its rows on `frame`.
async fn fold_onto(pool: &PgPool, w: &World, claim: Uuid, frame: Uuid) -> Cache {
    let fold = preview_claim_belief_on_frame(
        &mut pool.acquire().await.expect("acquire"),
        &w.bypass,
        claim,
        frame,
    )
    .await
    .expect("preview")
    .expect("a fold");
    sqlx::query(
        "UPDATE claims SET belief = $2, plausibility = $3, pignistic_prob = $4, \
                mass_on_empty = $5, mass_on_missing = $6, open_world_mass = $7, \
                classification = $8, belief_frame_id = $9 WHERE id = $1",
    )
    .bind(claim)
    .bind(fold.belief)
    .bind(fold.plausibility)
    .bind(fold.pignistic_prob)
    .bind(fold.conflict_k)
    .bind(fold.missing_mass)
    .bind(fold.open_world_mass)
    .bind(&fold.classification)
    .bind(frame)
    .execute(pool)
    .await
    .expect("write the fold");
    cache(pool, claim).await
}

/// A cache older than the claim's only input, a private one, on the owner
/// frame or on none, is no fold of what the new audience may read: a widening
/// act vacates it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_with_no_admissible_input_is_vacated_on_widening_whatever_its_age(pool: PgPool) {
    let w = world(&pool).await;
    for frame in [Some(w.binary), None] {
        let (target, _edge, _) = legacy_cache_then_private_wire(&pool, &w).await;
        on_frame(&pool, target, frame).await;

        let (settled, after) = widen(&pool, &w.bypass, target).await;

        assert!(is_vacuous(&after), "recorded frame {frame:?}: {after:?}");
        assert!(settled, "truth_value may take the vacated value");
    }
}

/// The same when the one who widens the claim cannot read the private row, or
/// the frame it sits on: the answer does not depend on what the caller sees.
#[sqlx::test(migrations = "../../migrations")]
async fn an_input_the_caller_cannot_read_does_not_clear_a_cache_on_widening(pool: PgPool) {
    let w = world(&pool).await;
    let author = Viewer::resolve(&pool, w.author).await.expect("the author");
    let mut kept = Vec::new();
    for with_template in [false, true] {
        let (target, edge, _) = legacy_cache_then_private_wire(&pool, &w).await;
        sqlx::query(
            "UPDATE mass_functions SET visibility = 'group', owner_group_id = $2 \
              WHERE slot_id = $1",
        )
        .bind(edge)
        .bind(w.linker_group)
        .execute(&pool)
        .await
        .expect("a row of the linker's own");
        if with_template {
            template_row(&pool, target, w.author).await;
        }
        // Written after the row was stored, recording no frame.
        propagate_onto(&pool, target).await;
        on_frame(&pool, target, None).await;

        let mut tx = w.scoped.begin_as(&author).await.expect("the author's own");
        let seen: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND slot_id = $2",
        )
        .bind(target)
        .bind(edge)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
        assert_eq!(seen, 0, "PREMISE: the author cannot read the row");
        recompute_widened_claim_cached_belief(&mut tx, &author, target)
            .await
            .expect("widening recompute");
        tx.commit().await.expect("commit");

        let after = cache(&pool, target).await;
        if !is_vacuous(&after) {
            kept.push((with_template, after));
        }
    }
    assert!(
        kept.is_empty(),
        "kept (with a template beside it?): {kept:#?}"
    );
}

/// A cache folded from the claim's ingest template is kept by a widening act,
/// private input beside it or not, and `truth_value` is to take it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_template_cache_survives_a_widening_recompute(pool: PgPool) {
    let w = world(&pool).await;
    let (wired, _edge, _) = legacy_cache_then_private_wire(&pool, &w).await;
    let alone = claim(&pool, w.author, w.author_group, "public", "template only").await;
    let template_frame = template_row(&pool, alone, w.author).await;
    let before = fold_onto(&pool, &w, alone, template_frame).await;
    assert!(!is_vacuous(&before), "PREMISE: {before:?}");
    assert_eq!(widen(&pool, &w.bypass, alone).await, (true, before));
    // Recording no frame, it is compared on the frames the claim has rows on.
    let unframed = on_frame(&pool, alone, None).await;
    assert_eq!(widen(&pool, &w.bypass, alone).await, (true, unframed));

    // The owner frame of a wired claim is the wire's; the cache still records
    // the template's, and is still its fold.
    template_row(&pool, wired, w.author).await;
    let before = fold_onto(&pool, &w, wired, template_frame).await;
    assert_eq!(widen(&pool, &w.bypass, wired).await, (true, before));
}

/// A value a propagation wrote over a template claim's cache is no fold of the
/// template: a widening act vacates it, on a current claim, a retired one and
/// a compound, with the template's frame recorded or none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_propagated_value_beside_a_template_is_vacated_on_widening(pool: PgPool) {
    let w = world(&pool).await;
    let mut kept = Vec::new();
    for role in ["current", "retired", "compound"] {
        for framed in [true, false] {
            let target = claim(&pool, w.author, w.author_group, "public", role).await;
            let frame = template_row(&pool, target, w.author).await;
            fold_onto(&pool, &w, target, frame).await;
            match role {
                "retired" => {
                    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
                        .bind(target)
                        .execute(&pool)
                        .await
                        .expect("retire the claim");
                }
                "compound" => {
                    let part = claim(&pool, w.author, w.author_group, "public", "a part").await;
                    sqlx::query(
                        "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                            relationship) \
                         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
                    )
                    .bind(target)
                    .bind(part)
                    .execute(&pool)
                    .await
                    .expect("decompose the claim");
                }
                _ => {}
            }
            propagate_onto(&pool, target).await;
            on_frame(&pool, target, framed.then_some(frame)).await;

            let (_, after) = widen(&pool, &w.bypass, target).await;

            if !is_vacuous(&after) {
                kept.push((role, framed, after));
            }
        }
    }
    assert!(kept.is_empty(), "kept: {kept:#?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_folded_from_a_since_narrowed_edge_is_vacated(pool: PgPool) {
    let w = world(&pool).await;
    let (target, _source, edge) = folded_from_public_edge(&pool, &w).await;

    // Narrowed after the fold: the cache now carries a row its public readers
    // may not see behind it.
    narrow_edge(&pool, edge, w.linker_group).await;
    recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert!(
        is_vacuous(&after),
        "R-80: a cache that folded an input later narrowed is vacated: {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_folded_from_a_since_narrowed_source_claim_is_vacated(pool: PgPool) {
    let w = world(&pool).await;
    let (target, source, _edge) = folded_from_public_edge(&pool, &w).await;

    // The edge stays public; its SOURCE claim moves into a group after the
    // fold.
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(source)
        .bind(w.linker_group)
        .execute(&pool)
        .await
        .expect("narrow the source claim");
    recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert!(
        is_vacuous(&after),
        "R-80: a cache that folded an edge whose source was later narrowed is vacated: {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_folded_row_rewritten_in_place_after_narrowing_is_still_vacated(pool: PgPool) {
    let w = world(&pool).await;
    let (target, _source, edge) = folded_from_public_edge(&pool, &w).await;
    narrow_edge(&pool, edge, w.linker_group).await;

    // The BBA upsert (`MassFunctionRepository::store_keyed`) rewrites a keyed
    // row in place when its content changed (a re-wire after the source's
    // belief moved) and stamps `created_at = NOW()`, WITHOUT a refold here (a
    // re-wire the target's cache may not fold stores the row only). The row
    // is the one the cache folded; it is still the cache's input.
    let rows = edge_rows(&pool, edge, target).await;
    assert_eq!(rows.len(), 1, "PREMISE: one edge row");
    sqlx::query(
        "UPDATE mass_functions \
            SET masses = '{\"0\": 0.55, \"0,1\": 0.45}'::jsonb, created_at = now() \
          WHERE id = $1",
    )
    .bind(rows[0])
    .execute(&pool)
    .await
    .expect("rewrite the folded row in place");
    let rewritten = cache(&pool, target).await;
    assert!(
        !is_vacuous(&rewritten),
        "PREMISE: the rewrite itself wrote no cache: {rewritten:?}"
    );

    recompute(&pool, &w.bypass, target).await;
    let after = cache(&pool, target).await;
    assert!(
        is_vacuous(&after),
        "R-80: rewriting a folded row in place must not date it after the fold \
         (the comparison reads when the row was FIRST stored): {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_later_private_input_does_not_change_the_cascade_after_the_folded_input_goes(
    pool: PgPool,
) {
    let w = world(&pool).await;

    // Control: a target whose cache folded one public edge, which is then
    // withdrawn. The cascade finds no BBA left and vacates.
    let (control, _cs, control_edge) = folded_from_public_edge(&pool, &w).await;
    // Subject: the same, plus a group-private believed source wired AFTER the
    // fold (the cache never carried it).
    let (subject, _ss, subject_edge) = folded_from_public_edge(&pool, &w).await;
    let private = claim(&pool, w.linker, w.linker_group, "group", "private source").await;
    believe(&pool, private, 0.7, 0.9).await;
    let folded = cache(&pool, subject).await;
    link(&w, private, w.linker, subject).await;
    assert_eq!(
        cache(&pool, subject).await,
        folded,
        "PREMISE: the private first wire leaves the fold"
    );

    // The folded public edge is withdrawn: its BBA goes, and the withdrawal
    // cascade repairs each target.
    for (target, edge) in [(control, control_edge), (subject, subject_edge)] {
        let gone =
            sqlx::query("DELETE FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1")
                .bind(edge)
                .execute(&pool)
                .await
                .expect("withdraw the edge's BBA")
                .rows_affected();
        assert_eq!(gone, 1, "PREMISE: the folded row is removed");
        let mut conn = pool.acquire().await.expect("acquire");
        let report = cascade_after_edge_withdrawal(&mut conn, &w.bypass, &[target], gone).await;
        assert!(
            report.errors.is_empty(),
            "cascade errors: {:?}",
            report.errors
        );
    }

    let without = cache(&pool, control).await;
    let with = cache(&pool, subject).await;
    assert!(
        is_vacuous(&without),
        "PREMISE (control): with its only input gone, the cascade vacates: {without:?}"
    );
    assert_eq!(
        with, without,
        "a private input the cache never folded must not change what the cascade \
         leaves: kept, the stale fold would stand and, by the difference, tell the \
         claim's readers that a hidden BBA exists"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_folded_edge_narrowed_beside_a_later_private_wire_is_still_vacated(pool: PgPool) {
    let w = world(&pool).await;
    let (target, _source, edge) = folded_from_public_edge(&pool, &w).await;
    // A hidden input the cache never folded, wired after the fold.
    let private = claim(&pool, w.linker, w.linker_group, "group", "private source").await;
    believe(&pool, private, 0.7, 0.9).await;
    let folded = cache(&pool, target).await;
    let private_edge = link(&w, private, w.linker, target).await;
    assert_eq!(
        cache(&pool, target).await,
        folded,
        "PREMISE: the private first wire leaves the fold"
    );
    let later: bool = sqlx::query_scalar(
        "SELECT bool_and(mf.first_stored_at > c.belief_folded_at) \
           FROM mass_functions mf JOIN claims c ON c.id = mf.claim_id \
          WHERE mf.slot_kind = 'edge' AND mf.slot_id = $1 AND mf.claim_id = $2",
    )
    .bind(private_edge)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("compare the private row with the fold");
    assert!(later, "PREMISE: the private row was stored after the fold");

    // Now the input the cache DID fold is narrowed: no input is admissible,
    // and one of them is behind the cache.
    narrow_edge(&pool, edge, w.linker_group).await;
    recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert!(
        is_vacuous(&after),
        "R-80: one folded input narrowed is enough; a later input the cache never \
         folded must not shield it: {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_folded_from_a_since_narrowed_bba_row_is_vacated(pool: PgPool) {
    let w = world(&pool).await;
    let (target, _source, edge) = folded_from_public_edge(&pool, &w).await;

    // The edge and its source stay public; the folded BBA ROW is narrowed.
    let rows = edge_rows(&pool, edge, target).await;
    assert_eq!(rows.len(), 1, "PREMISE: one edge row");
    sqlx::query(
        "UPDATE mass_functions SET visibility = 'group', owner_group_id = $2 WHERE id = $1",
    )
    .bind(rows[0])
    .bind(w.linker_group)
    .execute(&pool)
    .await
    .expect("narrow the folded row");
    recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert!(
        is_vacuous(&after),
        "R-80: a cache that folded a BBA row later narrowed is vacated: {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cache_folded_from_since_narrowed_evidence_is_vacated(pool: PgPool) {
    let w = world(&pool).await;
    let target = claim(&pool, w.author, w.author_group, "public", "public target").await;
    let evidence = fixture::seed_evidence(&pool, target, "observation").await;
    epigraph_db::MassFunctionRepository::store_for_evidence(
        &pool,
        target,
        w.binary,
        Some(w.author),
        Some(evidence),
        &serde_json::json!({"0": 0.7, "0,1": 0.3}),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(evidence),
    )
    .await
    .expect("store a BBA citing public evidence");
    recompute(&pool, &w.bypass, target).await;
    let folded = cache(&pool, target).await;
    assert!(
        folded.0.is_some_and(|bel| bel > 0.0) && !is_vacuous(&folded),
        "PREMISE: the evidence BBA is folded: {folded:?}"
    );

    // Narrowed after the fold, as `epigraph-operator hide-evidence` leaves it
    // (pinned, or the next evidence INSERT on the claim re-publishes it); the
    // BBA row stays public.
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: hidden')",
    )
    .bind(evidence)
    .bind(w.author)
    .execute(&pool)
    .await
    .expect("pin the evidence");
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(evidence)
        .bind(w.linker_group)
        .execute(&pool)
        .await
        .expect("narrow the evidence");
    let row_visibility: Vec<String> = sqlx::query_scalar(
        "SELECT visibility FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL",
    )
    .bind(target)
    .fetch_all(&pool)
    .await
    .expect("read the BBA row");
    assert_eq!(
        row_visibility,
        ["public"],
        "PREMISE: only the evidence is narrowed; the BBA row stays public"
    );
    recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert!(
        is_vacuous(&after),
        "R-80: a cache that folded a BBA whose evidence was later narrowed is vacated: {after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn re_applying_the_same_cache_value_does_not_expose_it_to_a_later_private_wire(pool: PgPool) {
    let w = world(&pool).await;
    let (target, _edge, before) = legacy_cache_then_private_wire(&pool, &w).await;

    // A writer that re-applies the value the claim already holds (a belief
    // propagation pass, a restore of the same image) after the private wire.
    // The cache still folded nothing new.
    sqlx::query(
        "UPDATE claims SET belief = belief, plausibility = plausibility, \
                           pignistic_prob = pignistic_prob WHERE id = $1",
    )
    .bind(target)
    .execute(&pool)
    .await
    .expect("re-apply the cache value");
    recompute(&pool, &w.bypass, target).await;

    let after = cache(&pool, target).await;
    assert_eq!(
        after, before,
        "a write that left the value as it was must not date the cache after the \
         private input and expose it to R-80: {after:?}"
    );
}
