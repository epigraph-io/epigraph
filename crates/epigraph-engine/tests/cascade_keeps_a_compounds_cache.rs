//! The retraction cascade keeps a COMPOUND's cached belief (backlog 34ce3bac).
//!
//! A compound (a claim with an in-force `decomposes_to` out-edge) takes its
//! belief from its leaves, and its cache has no cache-owner frame
//! (`update_with_evidence` alone folds the compound's own BBAs into it). The
//! edge wire, the BBA retraction and the cascade that follows a supersede, a
//! retraction, a dedup or an edge withdrawal leave it as it is, whether or not
//! direct evidence remains.
//!
//! Each case drives the real act plus the real cascade over a compound and an
//! ATOM TWIN holding the same evidence: the compound's cache must be exactly
//! what it was, and the twin's must move (or the case would hold on a cascade
//! that repairs nothing).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, MassFunctionRepository, PgPool, SupersedeActor, SupersedeTool};
use epigraph_engine::admin_cascade::{
    apply_after_dedup, apply_unmark, CascadeCause, CascadeTrigger,
};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_belief_on_frame, EdgeFactorOutcome,
};
use epigraph_engine::retraction_cascade::{
    cascade_after_edge_withdrawal, cascade_after_retraction, cascade_after_supersede,
    mark_duplicate_with_cascade, sweep_retired_source_bbas, CascadeReport,
};
use epigraph_engine::supersede_delta::r173::R173Options;
use epigraph_engine::supersede_delta::{
    retired_source_edge_bbas, run_read_only, DeltaItems, DeltaOptions, DeltaOutcome,
};
use uuid::Uuid;

/// belief, plausibility, pignistic, the frame the cache records.
type Cache = (Option<f64>, Option<f64>, Option<f64>, Option<Uuid>);

async fn cache(pool: &PgPool, id: Uuid) -> Cache {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, belief_frame_id FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the cache")
}

/// Live BBAs on `id`.
async fn live_bbas(pool: &PgPool, id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("count BBAs")
}

async fn believed(pool: &PgPool, agent: Uuid, tag: &str, bel: f64, pl: f64) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, tag).await;
    sqlx::query("UPDATE claims SET belief = $2, plausibility = $3 WHERE id = $1")
        .bind(id)
        .bind(bel)
        .bind(pl)
        .execute(pool)
        .await
        .expect("plant an interval");
    id
}

async fn edge(pool: &PgPool, s: Uuid, t: Uuid, rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(s)
    .bind(t)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("insert edge")
}

async fn wire(pool: &PgPool, viewer: &Viewer, agent: Uuid, s: Uuid, t: Uuid, rel: &str) -> Uuid {
    let e = edge(pool, s, t, rel).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let out = auto_wire_ds_for_edge(&mut conn, viewer, e, agent, s, t, rel)
        .await
        .expect("auto-wire");
    assert_eq!(
        out,
        EdgeFactorOutcome::Wired,
        "PREMISE: {rel} {s}->{t} wires"
    );
    e
}

async fn retire(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("retire by a plain flip");
}

struct World {
    /// Held: dropping it closes the pool the bypass viewer was minted from.
    _scoped: epigraph_db::ScopedPool,
    viewer: fixture::BypassViewer,
    agent: Uuid,
    /// A source of both, and the edges it holds onto each.
    source: Uuid,
    onto_compound: Uuid,
    onto_twin: Uuid,
    /// The compound: two atoms, a cache of its own (the leaves').
    compound: Uuid,
    /// The same evidence on a claim that is no compound.
    twin: Uuid,
    compound_before: Cache,
    twin_before: Cache,
}

/// `source` bears `rel` on the compound and on the twin; `second` adds an
/// independent supporter to both.
async fn world(pool: &PgPool, rel: &str, second: bool) -> World {
    let (scoped, bypass) = fixture::bypass(pool).await;
    let public = fixture::public_viewer(pool).await;
    let (agent, _) = fixture::seed_agent_with_group(pool, "compound-cascade").await;
    let compound = fixture::seed_public_claim(pool, agent, "cc compound").await;
    let twin = fixture::seed_public_claim(pool, agent, "cc twin").await;
    for n in 0..2 {
        let atom = believed(pool, agent, &format!("cc atom {n}"), 0.4, 0.8).await;
        edge(pool, compound, atom, "decomposes_to").await;
    }
    let source = believed(pool, agent, "cc source", 0.9, 0.95).await;
    let onto_compound = wire(pool, &public, agent, source, compound, rel).await;
    let onto_twin = wire(pool, &public, agent, source, twin, rel).await;
    if second {
        let other = believed(pool, agent, "cc other supporter", 0.6, 0.7).await;
        wire(pool, &public, agent, other, compound, "supports").await;
        wire(pool, &public, agent, other, twin, "supports").await;
    }
    // A value planted on the compound, unlike any fold of the rows above.
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &public)
        .await
        .expect("binary frame");
    sqlx::query(
        "UPDATE claims SET belief = 0.16, plausibility = 0.64, pignistic_prob = 0.4, \
                           belief_frame_id = $2 WHERE id = $1",
    )
    .bind(compound)
    .bind(frame)
    .execute(pool)
    .await
    .expect("plant the compound's cache");
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(
        epigraph_engine::compound_write_guard::is_compound(&mut conn, compound)
            .await
            .expect("role")
            && !epigraph_engine::compound_write_guard::is_compound(&mut conn, twin)
                .await
                .expect("role"),
        "PREMISE: one compound, one not"
    );
    drop(conn);
    assert_eq!(
        live_bbas(pool, compound).await,
        live_bbas(pool, twin).await,
        "PREMISE: the same evidence on both"
    );
    let compound_before = cache(pool, compound).await;
    let twin_before = cache(pool, twin).await;
    assert!(twin_before.0.is_some(), "PREMISE: the twin holds a fold");
    World {
        _scoped: scoped,
        viewer: bypass,
        agent,
        source,
        onto_compound,
        onto_twin,
        compound,
        twin,
        compound_before,
        twin_before,
    }
}

/// The compound's cache is exactly what it was and it is reported under
/// `unchanged`; the twin's moved; nothing failed.
async fn assert_only_the_twin_moved(pool: &PgPool, w: &World, report: &CascadeReport) {
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(
        cache(pool, w.compound).await,
        w.compound_before,
        "the cascade wrote the compound's cache: {report:?}"
    );
    assert_eq!(
        report.unchanged,
        vec![w.compound],
        "the compound is reported as kept: {report:?}"
    );
    assert!(!report.targets.contains(&w.compound), "{report:?}");
    assert_ne!(
        cache(pool, w.twin).await,
        w.twin_before,
        "CALIBRATION: the same cascade must move the twin: {report:?}"
    );
    assert!(report.targets.contains(&w.twin), "{report:?}");
}

/// Supersede `w.source` through the real act and run its cascade.
async fn supersede_source(pool: &PgPool, w: &World) -> CascadeReport {
    let (new, _) = ClaimRepository::supersede(
        pool,
        ClaimId::from_uuid(w.source),
        "cc source, revised",
        TruthValue::clamped(0.7),
        "revision",
        SupersedeActor::new(w.agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    sqlx::query("UPDATE claims SET belief = 0.5, plausibility = 0.8 WHERE id = $1")
        .bind(new)
        .execute(pool)
        .await
        .expect("the successor's own interval");
    let mut conn = pool.acquire().await.expect("acquire");
    cascade_after_supersede(&mut conn, &w.viewer, w.source, new).await
}

/// The item's DONE case: one of the compound's sources is superseded. Its
/// supporting edge moves to the successor, so the compound's row is re-derived
/// while its cache stays.
#[sqlx::test(migrations = "../../migrations")]
async fn superseding_one_of_a_compounds_sources_keeps_its_cache(pool: PgPool) {
    let w = world(&pool, "supports", true).await;
    let report = supersede_source(&pool, &w).await;
    assert_only_the_twin_moved(&pool, &w, &report).await;
    assert_eq!(
        live_bbas(&pool, w.compound).await,
        2,
        "the edge's BBA was re-derived from the successor"
    );
}

/// The compound's ONLY evidence goes: a refuting edge stays on the retired
/// source, so its BBA is removed and none is re-derived. The twin is vacated;
/// the compound is not.
#[sqlx::test(migrations = "../../migrations")]
async fn superseding_a_compounds_only_source_does_not_vacate_it(pool: PgPool) {
    let w = world(&pool, "refutes", false).await;
    let report = supersede_source(&pool, &w).await;
    assert_only_the_twin_moved(&pool, &w, &report).await;
    assert_eq!(report.unbacked, vec![w.twin], "{report:?}");
    assert_eq!(
        live_bbas(&pool, w.compound).await,
        0,
        "the retired source's BBA is still removed from the compound"
    );
}

/// A retraction, with and without another source left.
#[sqlx::test(migrations = "../../migrations")]
async fn retracting_a_compounds_source_keeps_its_cache(pool: PgPool) {
    for second in [true, false] {
        let w = world(&pool, "supports", second).await;
        retire(&pool, w.source).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let report = cascade_after_retraction(&mut conn, &w.viewer, w.source).await;
        assert_only_the_twin_moved(&pool, &w, &report).await;
        assert_eq!(
            live_bbas(&pool, w.compound).await,
            i64::from(second),
            "the retracted source's BBA is removed from the compound"
        );
    }
}

/// A source marked duplicate of another claim.
#[sqlx::test(migrations = "../../migrations")]
async fn marking_a_compounds_source_duplicate_keeps_its_cache(pool: PgPool) {
    let w = world(&pool, "supports", true).await;
    let canonical = believed(&pool, w.agent, "cc canonical", 0.3, 0.6).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let report = mark_duplicate_with_cascade(&mut conn, &w.viewer, w.source, canonical)
        .await
        .expect("mark duplicate");
    assert_only_the_twin_moved(&pool, &w, &report).await;
}

/// The edges themselves withdrawn, their BBAs removed by the caller first (as
/// the administrative cleanup does).
#[sqlx::test(migrations = "../../migrations")]
async fn withdrawing_a_compounds_edge_keeps_its_cache(pool: PgPool) {
    let w = world(&pool, "supports", true).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let mut removed = 0;
    for e in [w.onto_compound, w.onto_twin] {
        removed += MassFunctionRepository::delete_for_edge(&mut *conn, e)
            .await
            .expect("remove the edge's BBA");
    }
    assert_eq!(removed, 2, "PREMISE");
    let report =
        cascade_after_edge_withdrawal(&mut conn, &w.viewer, &[w.compound, w.twin], removed).await;
    assert_only_the_twin_moved(&pool, &w, &report).await;
}

/// The read-only delta predicts what the sweep then does: the compound kept,
/// the twin recomputed.
#[sqlx::test(migrations = "../../migrations")]
async fn the_delta_predicts_a_compound_kept_and_the_sweep_keeps_it(pool: PgPool) {
    let w = world(&pool, "refutes", true).await;
    retire(&pool, w.source).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let delta = run_read_only(
        &mut conn,
        &w.viewer,
        &DeltaOptions {
            items: DeltaItems {
                k10_retro: true,
                ..DeltaItems::default()
            },
            top: 50,
            statement_timeout_ms: None,
            r173: R173Options {
                thresholds: Vec::new(),
                chunk: None,
                canary: None,
                only: None,
            },
        },
    )
    .await
    .expect("the delta runs");
    let block = &delta.k10_retro.as_ref().expect("k10-retro block").delta;
    let of = |id: Uuid| {
        block
            .claims
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("{id} is in the block: {block:?}"))
    };
    let kept = of(w.compound);
    assert_eq!(kept.outcome, DeltaOutcome::KeptCompound, "{kept:?}");
    assert_eq!(kept.new, Some(kept.old), "{kept:?}");
    assert_eq!(block.totals.kept_compound, 1, "{:?}", block.totals);
    let moved = of(w.twin);
    assert_eq!(moved.outcome, DeltaOutcome::Recomputed, "{moved:?}");

    let rows = retired_source_edge_bbas(&mut conn, None)
        .await
        .expect("the selection");
    let sweep = sweep_retired_source_bbas(&mut conn, &w.viewer, &rows).await;
    assert_only_the_twin_moved(&pool, &w, &sweep.report).await;
    let predicted = moved.new.expect("a prediction");
    let written = cache(&pool, w.twin).await;
    for (a, b) in [
        (written.0, predicted.belief),
        (written.1, predicted.plausibility),
        (written.2, predicted.betp),
    ] {
        assert!(
            matches!((a, b), (Some(x), Some(y)) if (x - y).abs() < 1e-12),
            "the twin's written {written:?} is not the predicted {predicted:?}"
        );
    }
}

/// Which end of a mark is a compound, and what its cache holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Merge {
    /// The duplicate, its cache its leaves' value.
    DuplicateCached,
    /// The duplicate, its cache a fold made before it was decomposed.
    DuplicateFolded,
    /// The duplicate, sharing its atoms with the canonical: the mark RETRACTS
    /// its `decomposes_to` edges instead of re-sourcing them.
    BothSharingAtoms,
    /// The canonical, with no cache.
    CanonicalUncached,
    CanonicalCached,
    /// The duplicate, folded, with a BBA of the agent's own beside the edge's.
    /// A compound takes no such BBA from its duplicate, so T is supported by
    /// less while the mark stands.
    DuplicateOwnEvidence,
    /// The duplicate, folded, its cache set to full ignorance under the mark.
    DuplicateVacated,
    /// Neither.
    None,
}

impl Merge {
    fn duplicate(self) -> bool {
        matches!(
            self,
            Self::DuplicateCached
                | Self::DuplicateFolded
                | Self::BothSharingAtoms
                | Self::DuplicateOwnEvidence
                | Self::DuplicateVacated
        )
    }
    fn canonical(self) -> bool {
        matches!(
            self,
            Self::BothSharingAtoms | Self::CanonicalUncached | Self::CanonicalCached
        )
    }
}

async fn plant_leaf_cache(pool: &PgPool, id: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = 0.16, plausibility = 0.64, pignistic_prob = 0.4 WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("plant a compound's cache");
}

/// Marking a duplicate and un-marking it, with a compound at either end: an
/// ordinary claim T the duplicate supports keeps its one BBA and its belief
/// throughout, and a compound's cache is what it was throughout.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mark_and_its_unmark_keep_what_the_merged_claim_supports(pool: PgPool) {
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "compound-merge").await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &public)
        .await
        .expect("binary frame");
    let mut wrong: Vec<String> = Vec::new();
    for case in [
        Merge::DuplicateCached,
        Merge::DuplicateFolded,
        Merge::BothSharingAtoms,
        Merge::CanonicalUncached,
        Merge::CanonicalCached,
        Merge::DuplicateOwnEvidence,
        Merge::DuplicateVacated,
        Merge::None,
    ] {
        let dup = fixture::seed_public_claim(&pool, agent, "merge duplicate").await;
        let canonical = fixture::seed_public_claim(&pool, agent, "merge canonical").await;
        let source = believed(&pool, agent, "merge source", 0.9, 0.95).await;
        wire(&pool, &public, agent, source, dup, "supports").await;
        if case == Merge::DuplicateOwnEvidence {
            MassFunctionRepository::store(
                &pool,
                dup,
                frame,
                Some(agent),
                &serde_json::json!({"0": 0.5, "0,1": 0.5}),
                None,
                Some("discount"),
                None,
                "unknown",
                None,
            )
            .await
            .expect("the duplicate's own BBA");
        }
        assert!(
            recompute_claim_belief_on_frame(
                &mut pool.acquire().await.expect("acquire"),
                &public,
                dup,
                frame
            )
            .await
            .expect("fold the duplicate"),
            "PREMISE: the duplicate is believed"
        );
        let target = fixture::seed_public_claim(&pool, agent, "merge target").await;
        wire(&pool, &public, agent, dup, target, "supports").await;
        for n in 0..2 {
            let atom = believed(&pool, agent, &format!("merge atom {n}"), 0.4, 0.8).await;
            if case.duplicate() {
                edge(&pool, dup, atom, "decomposes_to").await;
            }
            if case.canonical() {
                edge(&pool, canonical, atom, "decomposes_to").await;
            }
        }
        if case == Merge::DuplicateCached {
            plant_leaf_cache(&pool, dup).await;
        }
        if case == Merge::CanonicalCached {
            plant_leaf_cache(&pool, canonical).await;
        }

        let state = || async {
            (
                (cache(&pool, target).await, live_bbas(&pool, target).await),
                case.duplicate().then_some(cache(&pool, dup).await),
                case.canonical().then_some(cache(&pool, canonical).await),
            )
        };
        let before = state().await;
        assert!(
            before.0 .0 .0.is_some_and(|b| b > 0.2) && before.0 .1 == 1,
            "PREMISE: the duplicate supports T: {before:?}"
        );

        let mut conn = pool.acquire().await.expect("acquire");
        ClaimRepository::mark_duplicate_act_conn(
            &mut conn,
            ClaimId::from_uuid(dup),
            ClaimId::from_uuid(canonical),
        )
        .await
        .expect("mark");
        let mark =
            CascadeTrigger::new(CascadeCause::Dedup, Some(agent), None, dup, Some(canonical));
        let (_, marked) =
            apply_after_dedup(&mut conn, &bypass, &bypass, &mark, dup, canonical).await;
        let mut after_mark = state().await;
        if case == Merge::DuplicateOwnEvidence {
            let (bel, held) = (after_mark.0 .0 .0, after_mark.0 .1);
            assert!(
                bel.is_some_and(|b| b > 0.2) && held == 1,
                "{case:?}: T keeps a supporter: {after_mark:?}"
            );
            after_mark.0 = before.0;
        }
        if case == Merge::DuplicateVacated {
            sqlx::query(
                "UPDATE claims SET belief = 0, plausibility = 1, pignistic_prob = 0.5 \
                  WHERE id = $1",
            )
            .bind(dup)
            .execute(&pool)
            .await
            .expect("vacate the duplicate's cache");
        }
        let unmark = CascadeTrigger::new(
            CascadeCause::Undedup,
            Some(agent),
            None,
            dup,
            Some(canonical),
        );
        let (_, unmarked) = apply_unmark(&mut conn, &bypass, &bypass, &unmark, dup, canonical)
            .await
            .expect("un-mark");
        let after_unmark = state().await;

        for (when, now, report) in [
            ("marked", after_mark, &marked),
            ("un-marked", after_unmark, &unmarked),
        ] {
            if now != before {
                wrong.push(format!("{case:?} {when}: {now:?}, was {before:?}"));
            }
            for (is_compound, id) in [(case.duplicate(), dup), (case.canonical(), canonical)] {
                let restored = case == Merge::DuplicateVacated
                    && when == "un-marked"
                    && report.recomputed.contains(&id);
                if is_compound && !report.unchanged.contains(&id) && !restored {
                    let cached =
                        cache(&pool, id).await.0.is_some() || live_bbas(&pool, id).await > 0;
                    if cached {
                        wrong.push(format!("{case:?} {when}: compound not in `unchanged`"));
                    }
                }
            }
            assert!(report.errors.is_empty(), "{case:?} {when}: {report:?}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
