//! Cascading belief repair downstream of a retraction (`supersede_claim`,
//! `mark_duplicate`).
//!
//! Backlog claim `20e9ed83-c5f1-4f26-bee5-d6eb105d2635`. Formalised by MemTX
//! (arXiv:2607.23929) invariant I2, *cascade-repair completeness*: "retracting
//! a belief leaves no orphaned derived record and no uncompensated side
//! effect".
//!
//! # Why recomputation alone cannot do this
//!
//! [`crate::edge_factor::auto_wire_ds_for_edge`] freezes the supporter's
//! epistemic interval into a **stored mass shape** at wire time
//! (`restricted.to_mass_function(&frame)` → `store_in_slot`, keyed on the
//! edge's slot, `BbaSlot::Edge(edge_id)`). The combine path
//! ([`crate::edge_factor::preview_claim_belief_on_frame`] and friends) loads
//! `mass_functions.masses` verbatim and re-derives only the reliability
//! discount; it never queries `claims`. So calling the ordinary
//! "recompute this claim's belief" entry point after retracting a supporter
//! returns **bit-identical** scalars — a cascade built that way reports
//! success and changes nothing.
//!
//! The required primitive is therefore **invalidation**, not recombination:
//! delete the edge-slot BBA
//! ([`MassFunctionRepository::delete_for_edge`]), optionally re-derive
//! it from whatever now sits at the edge's source, and only then recompute the
//! target from what survives. Deletion (not overwrite) is mandatory because
//! [`crate::edge_factor::auto_wire_edge_if_epistemic`] short-circuits on
//! `MassFunctionRepository::exists_for_edge`, so a re-wire that leaves
//! the stale row behind is a permanent no-op.
//!
//! # Empty surviving set: the "unbacked" decision
//!
//! `recompute_claim_belief_on_frame` returns `Ok(false)` and writes **nothing**
//! when the claim has no BBAs left. The cached scalars on `claims` are a stale
//! cache, not a derived view, so "nothing to recompute" is not "nothing to
//! change": a claim whose sole supporter was retracted would keep believing its
//! pre-retraction number with zero evidence behind it.
//!
//! **Decision: such a claim is marked _unbacked_ by an explicit vacuous
//! cache** (backlog 75726018, aligning this cascade with the recompute's
//! every-input-inadmissible vacate, the BBA-retraction route and the
//! atom-cache writer, under which a cache is vacated and never NULLed): Bel
//! 0, Pl 1, BetP 0.5, no conflict or missing mass, stamped `binary_truth`,
//! classification `not_enough_info`
//! ([`crate::edge_factor::write_vacuous_cache`], the one vacate write those
//! paths share). It reads back as `unproven`, so a reader still tells
//! "unbacked" from "believed at 0.79".
//!
//! **Only a claim that had a derived cache to begin with is vacated**: the
//! cascade first reads whether one of `belief`, `plausibility`,
//! `pignistic_prob` or `classification` is non-NULL. Writing the vacuous value
//! where there was no cache would tell readers that an unseen BBA exists, and
//! would mutate (and bump `updated_at` on) claims the retraction never
//! touched: both endpoints of every BBA-free `mark_duplicate`, at bulk-sweep
//! scale. A claim with nothing to vacate is left alone (a never-cached claim
//! stays NULL) and is absent from the report, rather than being announced as
//! `unbacked`. A claim that holds a cache whose vacate migration 114's
//! non-owner rule declined keeps its cache and is reported under
//! [`CascadeReport::unchanged`].
//!
//! Claims that still hold BBAs on some *other* frame are left alone: the cached
//! scalars are frame-agnostic and last-writer-wins, so vacating them would
//! discard a live cross-frame result. They are reported under
//! [`CascadeReport::unchanged`], so the caller can see the cache was kept.
//!
//! **A compound keeps its cache here** (backlog 34ce3bac). A compound's
//! belief is a query over its leaves, and its cache has no cache-owner frame
//! ([`MassFunctionRepository::cache_owner_frame_for_claim`]). One writer folds
//! the compound's own BBAs into that cache, `update_with_evidence`; the edge
//! wire, the BBA retraction and this cascade leave it as it is. The BBA the
//! retracted source froze onto the compound still goes; the compound's cache is
//! neither refolded from the BBAs that remain nor vacated when none does, and
//! the compound is reported under [`CascadeReport::unchanged`]. So a cache
//! `update_with_evidence` wrote can still hold the influence of a BBA that is
//! gone, until `update_with_evidence` writes it again, an act widens the
//! compound's audience
//! ([`crate::edge_factor::recompute_widened_claim_cached_belief`]) or the
//! replay of an act re-derives the compound's edges ([`settle_rederived`]).
//! Whether a
//! claim is a compound is decided on the whole graph, whatever the session can
//! see ([`crate::compound_write_guard::is_compound`]).
//!
//! A merge follows the same rule on both ends: a duplicate that was a compound
//! keeps its cache while it is marked, and the edges a compound now sources are
//! re-derived from the fold of its own BBAs, which is not written to its cache.
//! One exception: an un-marked compound whose cache is full ignorance is
//! refolded from the BBAs it holds again.
//!
//! **Lock order.** The holders' `claims` rows in id order
//! ([`MassFunctionRepository::lock_claim_for_refold`]), then the edge's row
//! where the edge is re-wired ([`EdgeRepository::lock_in_force`]), then the
//! holders' `claim_frames` and `mass_functions` rows. Every holder of a walk is
//! locked before its first edge. It is the order the edge wire, the evidence
//! writers, a BBA retraction, a seal and the visibility acts take them.
//!
//! # After a widening act
//!
//! A publicize or a share rewrites the moved claims' caches, and the BBAs
//! their outgoing edges hold on other claims were derived from the values
//! before. [`cascade_after_widening`] replaces them, with the same two walks:
//!
//! 1. every live BBA a moved claim's edges give is deleted
//!    ([`invalidate_only`]) and its holder refolded without it; when that
//!    changes the holder's cache, the BBAs the holder's own edges give go too,
//!    and so on down the chain;
//! 2. then each claim, sources before targets, is refolded once and its edges
//!    are re-derived from the new value ([`invalidate_and_rewire`]).
//!
//! **How it ends.** Each edge is emptied at most once and re-derived at most
//! once, over a set of claims fixed and locked beforehand
//! ([`lock_downstream`]). Inside a cycle one claim goes first; the claim that
//! closes the cycle is refolded once more at the end and not followed again,
//! so there a BBA can be one step behind. An act keeps the cache of a compound
//! that did not move itself, as this cascade does everywhere, and stops there.
//! The replay judges it once the compound's edges have their new BBAs
//! ([`settle_rederived`]), where it may have been written since the act or for
//! another audience than the compound has now: a cache that is no fold of the
//! BBAs the compound holds is vacated, and the walk goes on from it. One that
//! may only be for another audience, and is a fold of what the compound holds
//! without the replaced BBAs, stays.
//!
//! **A source that gives nothing.** The old BBA of an edge the walk repairs goes
//! even where the source gives nothing at that moment: it can hold what the new
//! readers may not see. A number may be lower until its links are derived again.
//! `epigraph-operator factor-audit` lists the links without a BBA whose source
//! has something to give, and `backfill_factors --phase missing-factors` derives
//! those of a list.
//!
//! **What the act's caller cannot repair.** A target it cannot write (or an
//! edge it cannot re-derive) keeps its BBA and its cache together, and one it
//! cannot read, or beyond [`MAX_ACT_DOWNSTREAM`] claims, is not visited. The
//! caller is told nothing about either. The maintenance replay then repeats
//! the walk for the act ([`replay_widening`], cause `widening` of
//! [`crate::admin_cascade`]) from the moved claims and the claims refolded
//! since: every BBA their edges give is derived anew, whenever it was stored,
//! because one stored after the act can carry a value read before it. It does
//! so in passes of up to [`MAX_REPLAY_DOWNSTREAM`] claims, one per run, sources
//! before targets across the passes too; each pass commits, with the claims
//! the next one starts from ([`left_to_walk`]), until none is left. A client
//! transaction can hold a BBA derived from an earlier value and commit it
//! later, so the replay is done only when a whole walk that began after every
//! such transaction had ended changed nothing
//! ([`crate::admin_cascade::apply_after_widening`]). The
//! stored scoped folds of the claims concerned are deleted, and written afresh
//! where there is something to fold.
//!
//! # After a supersession
//!
//! The edge migration re-points the retired claim's incoming support onto its
//! successor. Each such link that counted on the retired claim counts on the
//! successor instead ([`move_support`]): the BBA on the retired claim is
//! deleted and one is worked out for the successor from what the supporter
//! believes NOW. It runs before the successor's own outgoing edges are
//! re-derived, because they read the successor's belief.
//!
//! The successor gets no number the retired claim earned. A supporter that the
//! retired claim supports in turn holds some of it: such a one counts with what
//! it believes without the retired claim, and one further round a loop is left
//! out and reported ([`CascadeReport::support_left_out`], [`move_round`]). It
//! is left out as long as the loop stands, whether or not the retired claim
//! believed anything.
//!
//! Only links that the migration moved count. One that contradicts or refutes the
//! retired claim stays with it, since it was made against the old wording, so
//! the successor can show more than the retired claim did. An observation of a
//! workflow step stays with the version that ran, link and BBA.
//!
//! # Structural discipline
//!
//! Mirrors the in-repo precedent
//! `epigraph-api/src/routes/edges.rs::propagate_to_dependents`:
//!
//! * **1 hop**, with an explicit `visited` set (a widening act excepted, see
//!   above: it follows a fixed set and visits each edge once) — deeper propagation on a
//!   support graph does not terminate (each pass re-derives BBAs from freshly
//!   written intervals; DS combination being a contraction is not a
//!   termination argument for a graph walk).
//! * **Best-effort.** Every failure is `tracing::warn!`-ed and collected into
//!   [`CascadeReport::errors`]; nothing here returns `Err`. The retraction
//!   transaction has *already committed* by the time the cascade runs, so
//!   surfacing a cascade error to the caller would report failure for a write
//!   that succeeded — and the retry then gets "Claim <uuid> has already been
//!   superseded", a wedged state for an autonomous agent.
//! * **Recompute strictly last.** Every entry point mutates rows first and
//!   recomputes afterwards, in exactly one pass. Interleaving the two — a
//!   recompute phase and then a mutation phase sharing one "already handled"
//!   set — silently skips any claim that lands in both, leaving its cache
//!   describing a supporter set that no longer exists while the report claims
//!   it was repaired. The dedup path still needs `canonical`'s own interval
//!   refreshed before its edges are re-derived from it, so that single
//!   prerequisite write is done silently and separately (phase 1 below).
//! * **Call-site orchestration.** All SQL stays in
//!   `epigraph-db/src/repos/`; this module sequences repo calls and the DS
//!   pipeline. It is awaited in-line rather than `tokio::spawn`ed: the caller
//!   must be able to report what was repaired ([`CascadeReport`]), a detached
//!   task would race `#[sqlx::test]` teardown, and the precedent above is
//!   likewise awaited. The cascade never gates the write's own success.
//!
//! # Known remaining gaps (deliberately out of scope)
//!
//! Enumerated from every writer of `is_current = false`
//! (`grep -rn "SET is_current = false" crates/epigraph-db/src/repos/`), so the
//! list below is the complete set of retraction paths this module does **not**
//! cover:
//!
//! * `ClaimRepository::consolidate` (live MCP tool `consolidate_claims`, and
//!   where `sweep_semantic_duplicates` routes its near-clusters) performs the
//!   **identical** three edge operations `mark_duplicate_with_repair` was just
//!   taught to repair — a bulk edge `DELETE`, an `UPDATE edges SET source_id`
//!   and an `UPDATE edges SET target_id` — with no `mass_functions` handling
//!   anywhere in its body. It is equally broken before and after this change;
//!   it is named here so the omission is a recorded decision rather than an
//!   oversight. Repairing it needs its own pre-registration: consolidation
//!   fuses *several* sources into one synthesis, so "which supporters does the
//!   synthesis inherit" is a semantic question, not the mechanical re-pointing
//!   that dedup does.
//! * `ClaimRepository::deprecate_claim` retires a claim without moving its
//!   edges, so only the frozen-downstream-BBA half applies to it, not the
//!   orphan/strand half. `ClaimRepository::evolve_step` with `supersedes`
//!   records `claims.supersedes`, and its request paths run the Supersede
//!   admin cascade (`admin_cascade::apply_after_supersede`, backlog 8d3b4527);
//!   with `revises` nothing is retired.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use sqlx::Acquire;

use uuid::Uuid;

use epigraph_db::repos::claim::EdgeSourceInterval;
use epigraph_db::{
    ClaimRepository, DedupRepair, DivergenceRepository, EdgeRepository, MassFunctionRepository,
    ScopedBeliefRepository, SourcedEdgeBba,
};

use crate::edge_factor::{
    auto_wire_ds_for_edge_with, auto_wire_edge_if_epistemic_with, ensure_binary_frame,
    recompute_claim_belief_on_frame, refold_target_after_edge_wires, TargetRefold,
};

/// What a cascade actually did, so the caller can report it instead of telling
/// readers to sleep-and-hope.
///
/// A post-retraction read of a downstream claim is racy in principle; handing
/// the caller the target set and the outcome converts that into something it
/// can observe and act on.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CascadeReport {
    /// Downstream claims whose derived records the cascade actually touched
    /// (or tried and failed to touch): exactly the union of `recomputed`,
    /// `unbacked` and the claims named in `errors`. A candidate that turned
    /// out to have no derived record at all (no BBA and no cache, as the
    /// cascade's session reads it) is absent from every field. A candidate
    /// that still has BBAs but whose refold wrote nothing, or that holds a
    /// cache whose vacate the database declined, is not here either: it is in
    /// [`Self::unchanged`].
    ///
    /// So every repair candidate that holds a BBA or a cache the session can
    /// read lands in exactly one of `recomputed`, `unbacked`, `unchanged` or
    /// `errors`.
    pub targets: Vec<Uuid>,
    /// Stale edge-factor BBAs deleted (invalidation, not recombination).
    pub invalidated_bbas: u64,
    /// Targets whose belief was recomputed from a non-empty surviving BBA set.
    pub recomputed: Vec<Uuid>,
    /// Targets that **had** a cached belief and were left with no BBA at all,
    /// so their cache was set to the explicit vacuous value (Bel 0, Pl 1,
    /// BetP 0.5, `not_enough_info`; see the module doc). Distinguished from
    /// `recomputed` precisely so "the cache was vacated because nothing backs
    /// it" is not
    /// reported as "nothing to do" — and never populated for a claim that
    /// never had a cache in the first place, which would be the mirror-image
    /// lie.
    pub unbacked: Vec<Uuid>,
    /// Repair candidates the cascade wrote NOTHING to although they hold BBAs
    /// or a cache, so their cache is left as it was (backlog 541d7104): a
    /// compound, whose cache the cascade keeps (backlog 34ce3bac), no
    /// BBA on the repaired frame (the claim is backed only on another frame), a
    /// fold that admitted none of them with nothing to vacate, a write the
    /// database declined because the session does not own the claim's cache
    /// (migration 114), or a vacate of a cache with no BBA behind it that
    /// migration 114's non-owner rule declined (a non-owner may not re-point a
    /// cache recorded on another frame, or with no recorded frame, to
    /// `binary_truth`). A vacate that row-level security refuses on a claim
    /// the session can read but not write raises an error instead, so that
    /// claim is in `errors`. Listed so a caller can tell that the cache of such a claim may
    /// still fold the retired evidence, instead of the claim silently
    /// vanishing from the report. Not part of `targets` (nothing was written),
    /// and disjoint from `recomputed`, `unbacked` and the claims in `errors`.
    pub unchanged: Vec<Uuid>,
    /// Best-effort failures, already logged at `warn`. Never returned as `Err`.
    pub errors: Vec<String>,
    /// Retracted edge-keyed BBAs (migration 184) the cascade found on an edge
    /// it invalidated and KEPT: never deleted, because a retracted row is kept
    /// for audit and holds its key (rulings R-79, R-103). It counts every such
    /// row, whatever its key; the re-wire is skipped only for an edge where
    /// one of them sits at the key the re-wire would write (the upsert there
    /// would be refused), so those skips are a subset of this count.
    ///
    /// Both walks count: the re-wire walk over every edge it enumerates, and
    /// the stayed-edge arm (K10(2), and the retroactive sweep) over every edge
    /// it visits. The stayed-edge selection names LIVE rows only, so a stayed
    /// edge holding nothing but retracted rows is never visited and is not
    /// counted here (the dry-run delta's `K10RetroReport::retracted_key_kept`
    /// is the wider count that includes it).
    pub retracted_key_kept: u64,
    /// Supporters whose link a supersession moved and which the successor does
    /// not count, because what they believe can come from the retired claim by
    /// way of a third one ([`cascade_after_supersede`]). The link's BBA stays on
    /// the retired claim. Not a failure: a replay leaves them out again.
    pub support_left_out: Vec<Uuid>,
}

impl CascadeReport {
    fn note_error(&mut self, context: &str, err: impl std::fmt::Display) {
        let msg = format!("{context}: {err}");
        tracing::warn!("retraction cascade (non-fatal) {msg}");
        self.errors.push(msg);
    }
}

/// Repair belief downstream of `ClaimRepository::supersede`.
///
/// The support that moved to `new_claim_id` first ([`move_support`]), then two
/// walks, then one recompute pass over everything they touched:
///
/// * the edges the migration re-sourced onto `new_claim_id` (the
///   **replacement**): their BBAs still encode the retired claim's interval,
///   so each is invalidated and re-derived from the replacement
///   ([`invalidate_and_rewire`], enumerated by
///   [`EdgeRepository::list_current_claim_targets`]);
/// * the edges that STAYED on `old_claim_id` (the weakening ones, #398, and
///   the frozen sets): a retired claim is inert, it exerts no belief on
///   anything, so the BBAs they froze onto current claims are invalidated
///   and NOT re-derived ([`invalidate_only`]). Re-wiring them would re-mint the
///   retired claim's mass, which is what `invalidate_and_rewire` does from
///   whatever sources the edge.
///
/// Never fails: see the module docs on best-effort semantics.
pub async fn cascade_after_supersede(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    old_claim_id: Uuid,
    new_claim_id: Uuid,
) -> CascadeReport {
    let mut report = CascadeReport::default();

    let frame_id = match ensure_binary_frame(&mut *conn, viewer).await {
        Ok(id) => id,
        Err(e) => {
            report.note_error("ensure_binary_frame", e);
            return report;
        }
    };

    // Read before the support moves and again after it. A link listed here came
    // with the edges that carry the successor's support, so that is in place
    // before the link is re-derived; one that arrives later is left to the
    // cascade that brings it, and one that has gone since to the cascade of the
    // claim it went to.
    let mut outgoing =
        match EdgeRepository::list_current_claim_targets(&mut *conn, viewer, new_claim_id).await {
            Ok(rows) => rows,
            Err(e) => {
                report.note_error("enumerate downstream targets", e);
                Vec::new()
            }
        };

    // Before the walk below: it re-derives the successor's outgoing edges from
    // the successor's belief, which this gives it.
    let support = move_support(
        &mut *conn,
        viewer,
        frame_id,
        old_claim_id,
        new_claim_id,
        &mut report,
    )
    .await;

    // Seeded with the origin so a cycle (`A supports B`, `B supports A`)
    // cannot pull the retraction's own replacement back into the walk.
    let mut visited: HashSet<Uuid> = HashSet::from([new_claim_id]);
    let mut targets = Vec::new();
    // Not before all the support has moved: an edge whose source gives nothing
    // loses its BBA, and with it the mark by which a later run knows to
    // re-derive it.
    if support.complete {
        match EdgeRepository::list_current_claim_targets(&mut *conn, viewer, new_claim_id).await {
            Ok(rows) => {
                let still: HashSet<Uuid> = rows.into_iter().map(|(edge, ..)| edge).collect();
                outgoing.retain(|(edge, ..)| still.contains(edge));
            }
            Err(e) => {
                report.note_error("enumerate downstream targets", e);
                outgoing.clear();
            }
        }
        targets = rederive_outgoing(
            &mut *conn,
            viewer,
            frame_id,
            new_claim_id,
            &outgoing,
            &mut visited,
            &mut report,
        )
        .await;
    }

    // The retired claim is inert: the BBAs its stayed edges froze onto
    // current claims go, with nothing re-derived in their place. The
    // selection is the one the dry-run delta measures
    // (`supersede_delta::RETIRED_SOURCE_EDGE_BBAS_SQL`). Its own `visited`:
    // a claim the first walk queued may also hold a stayed edge's BBA, and
    // that BBA must still be invalidated.
    let stayed =
        match crate::supersede_delta::retired_source_edge_bbas(&mut *conn, Some(&[old_claim_id]))
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                report.note_error("enumerate the retired claim's stayed edge BBAs", e);
                Vec::new()
            }
        };
    let mut inert_visited: HashSet<Uuid> = HashSet::from([old_claim_id]);
    let inert = invalidate_only(
        &mut *conn,
        viewer,
        frame_id,
        &stayed,
        InertDelete::EdgePerspective,
        &mut inert_visited,
        &mut report,
    )
    .await;

    // One recompute pass, strictly after every invalidation (module docs).
    let mut seen: HashSet<Uuid> = HashSet::new();
    let to_repair: Vec<Uuid> = targets
        .iter()
        .chain(inert.iter())
        .chain(support.retired_to_repair.iter())
        .copied()
        .filter(|id| seen.insert(*id))
        .collect();
    repair_targets(&mut *conn, viewer, frame_id, &to_repair, &mut report).await;

    tracing::info!(
        retired = %old_claim_id,
        replacement = %new_claim_id,
        targets = ?report.targets,
        invalidated_bbas = report.invalidated_bbas,
        "supersede belief cascade complete"
    );
    report
}

/// Re-derive the BBAs that `edges`, those of `source_id`, give, from what it believes now
/// ([`invalidate_and_rewire`]). A compound's cache is kept, so its edges read
/// the fold of its own BBAs instead ([`compound_source_interval`]), on a
/// replay as on the first run. When that cannot be read the edges are left as
/// they are and it is reported.
async fn rederive_outgoing(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    source_id: Uuid,
    edges: &[(Uuid, Uuid, String)],
    visited: &mut HashSet<Uuid>,
    report: &mut CascadeReport,
) -> Vec<Uuid> {
    if edges.is_empty() {
        return Vec::new();
    }
    let interval = match is_compound_target(&mut *conn, source_id).await {
        Ok(false) => Ok(None),
        Ok(true) => compound_source_interval(&mut *conn, viewer, frame_id, source_id).await,
        Err(e) => Err(e),
    };
    match interval {
        Ok(interval) => {
            invalidate_and_rewire(
                &mut *conn,
                viewer,
                frame_id,
                source_id,
                interval,
                EdgeRows::Stale,
                edges,
                visited,
                report,
            )
            .await
        }
        Err(e) => {
            report.note_error(&format!("read what {source_id} gives its edges"), e);
            Vec::new()
        }
    }
}

/// How often [`move_support`] looks again for links that moved on while it
/// waited for their claims.
const MAX_MOVE_ROUNDS: usize = 5;

/// What [`move_support`] leaves to the rest of the supersede cascade.
#[derive(Debug, Default)]
struct MovedSupport {
    /// The claims whose support changed: the successor, or a claim that
    /// replaced it since.
    onto: BTreeSet<Uuid>,
    /// Every link counts where it points now, those left out for a loop
    /// excepted. When false, `errors` says why, and a later run finishes it.
    complete: bool,
    /// The retired claims that lost a BBA: their caches must follow.
    retired_to_repair: BTreeSet<Uuid>,
}

/// Count on the claim that replaced `retired` the support a supersession moved
/// to it.
///
/// For each BBA the retired claim, or an earlier version, still holds on an edge
/// that points elsewhere now ([`crate::supersede_delta::moved_support`]): delete
/// it and wire the edge afresh from its source's current belief. A link this step
/// moves never holds two live BBAs.
/// When the supporter gives nothing today (it has no belief any more, or its
/// link is of a kind that carries none) the BBA goes and none replaces it, so a
/// later wake-up of the link finds it free. Where the successor held the same
/// link already, unwired, that one is wired instead.
///
/// **One transaction** ([`move_round`]), and one refold of the successor at its
/// end: the BBAs and the cache change together or not at all. Each link has a
/// savepoint of its own, so one that fails keeps its row on the retired claim
/// and is reported.
///
/// **A successor that is replaced meanwhile.** The edge decides: under the
/// lock, a link counts on the claim it points at. A link still on the successor
/// counts there, and the later supersession, which moves the edge after this
/// transaction, moves its BBA in turn. One that has moved on already counts on
/// the later claim, whose own cascade may have looked before it arrived.
///
/// Running it again finds no row to move and changes nothing.
async fn move_support(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    retired: Uuid,
    successor: Uuid,
    report: &mut CascadeReport,
) -> MovedSupport {
    let mut out = MovedSupport::default();
    let mut settled: HashSet<Uuid> = HashSet::new();
    let mut failed = false;
    for round in 0..=MAX_MOVE_ROUNDS {
        let mut links =
            match crate::supersede_delta::moved_support(&mut *conn, retired, successor).await {
                Ok(rows) => rows,
                Err(e) => {
                    report.note_error("enumerate the support that moved to the successor", e);
                    failed = true;
                    break;
                }
            };
        links.retain(|link| !settled.contains(&link.edge_id));
        if links.is_empty() {
            break;
        }
        if round == MAX_MOVE_ROUNDS {
            report.note_error(
                &format!("count the support of {retired} on the claim that replaced it"),
                format!("{} link(s) kept moving on", links.len()),
            );
            failed = true;
            break;
        }
        let done = async {
            let mut tx = conn.begin().await.map_err(|e| format!("begin: {e}"))?;
            match move_round(&mut tx, viewer, frame_id, &links).await {
                Ok(done) => tx
                    .commit()
                    .await
                    .map(|()| done)
                    .map_err(|e| format!("commit: {e}")),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
        .await;
        match done {
            Ok(done) => {
                settled.extend(done.settled);
                failed |= !done.errors.is_empty();
                for (context, e) in done.errors {
                    report.note_error(&context, e);
                }
                out.retired_to_repair.extend(done.taken_from);
                report.invalidated_bbas += done.deleted;
                report.retracted_key_kept += done.kept;
                report.support_left_out.extend(done.left_out);
                out.onto.extend(done.onto);
                for claim in done.refolded {
                    if !report.recomputed.contains(&claim) {
                        report.targets.push(claim);
                        report.recomputed.push(claim);
                    }
                }
            }
            // The other transaction goes first; this one starts over.
            Err(e) if is_deadlock(&e) && round + 1 < MAX_MOVE_ROUNDS => {}
            Err(e) => {
                report.note_error(
                    &format!("count the support of {retired} on the claim that replaced it"),
                    format!("{e}; nothing was moved (rolled back)"),
                );
                failed = true;
                break;
            }
        }
    }
    out.complete = !failed;
    report.support_left_out.sort_unstable();
    report.support_left_out.dedup();

    for claim in out.onto.clone() {
        match is_compound_target(&mut *conn, claim).await {
            Ok(false) => {}
            // It keeps its cache, and so does the retired claim, which was the
            // compound until its `decomposes_to` edges moved.
            Ok(true) => {
                report_kept(&mut *conn, viewer, claim, report).await;
                for retired in std::mem::take(&mut out.retired_to_repair) {
                    report_kept(&mut *conn, viewer, retired, report).await;
                }
            }
            // Not known to be a compound no longer: its cache is not touched.
            Err(e) => {
                out.retired_to_repair.clear();
                report.note_error(&format!("decide whether {claim} keeps its cache"), e);
            }
        }
    }
    out
}

/// What one transaction of [`move_support`] did.
#[derive(Debug, Default)]
struct MoveRound {
    /// Edges not to look at again: moved, left out, or failed.
    settled: Vec<Uuid>,
    left_out: Vec<Uuid>,
    onto: BTreeSet<Uuid>,
    taken_from: BTreeSet<Uuid>,
    refolded: Vec<Uuid>,
    deleted: u64,
    kept: u64,
    errors: Vec<(String, String)>,
}

/// One transaction of [`move_support`]. An error undoes all of it.
///
/// **What a supporter gives back.** Its belief can hold what the retired claim
/// gave it, and that must not return to the successor
/// ([`crate::supersede_delta::reached_from`]):
///
/// * a supporter that the retired claim or its successor links to directly, and
///   nothing else on the way does, counts with what it believes without them
///   ([`interval_without`]);
/// * one they reach by way of another claim is left out, its BBA where it was.
///   What it holds of them cannot be told apart in one step.
///
/// Locks: every claim it writes, folds or reads for a loop, then every edge, each
/// in id order (the module's lock order).
async fn move_round(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    links: &[crate::supersede_delta::MovedLink],
) -> Result<MoveRound, String> {
    let mut done = MoveRound::default();
    let mut origins: Vec<Uuid> = links
        .iter()
        .flat_map(|link| [link.held_by, link.target_id])
        .collect();
    origins.sort_unstable();
    origins.dedup();
    let sources: Vec<Uuid> = links.iter().map(|link| link.source_id).collect();
    let looped: HashMap<Uuid, bool> =
        crate::supersede_delta::reached_from(&mut *conn, &origins, &sources)
            .await
            .map_err(|e| format!("look for loops: {e}"))?
            .into_iter()
            .collect();
    let mut claims = origins.clone();
    claims.extend(looped.iter().filter(|(_, far)| !**far).map(|(id, _)| *id));
    lock_holders(&mut *conn, viewer, &claims)
        .await
        .map_err(|e| format!("lock the claims: {e}"))?;
    let edges: Vec<Uuid> = links.iter().map(|link| link.edge_id).collect();
    let points_at: HashMap<Uuid, Uuid> = EdgeRepository::lock_targets_in_force(&mut *conn, &edges)
        .await
        .map_err(|e| format!("lock the links: {e}"))?
        .into_iter()
        .collect();

    let mut given: HashMap<Uuid, Option<EdgeSourceInterval>> = HashMap::new();
    let mut to_refold: BTreeSet<Uuid> = BTreeSet::new();
    for link in links {
        // Retracted, or moved on, since it was read: the next round looks again.
        if points_at.get(&link.edge_id) != Some(&link.target_id) {
            continue;
        }
        done.settled.push(link.edge_id);
        let near = match looped.get(&link.source_id) {
            Some(true) => {
                done.left_out.push(link.source_id);
                continue;
            }
            near => near.is_some(),
        };
        let mut sp = conn.begin().await.map_err(|e| format!("savepoint: {e}"))?;
        let moved = async {
            let interval = match given.get(&link.source_id) {
                Some(interval) => *interval,
                None if near => {
                    interval_without(&mut sp, viewer, frame_id, link.source_id, &origins).await?
                }
                None => None,
            };
            let one = move_one(&mut sp, viewer, link, interval).await?;
            Ok::<_, String>((interval, one))
        }
        .await;
        match moved {
            Ok((interval, one)) => {
                sp.commit().await.map_err(|e| format!("savepoint: {e}"))?;
                given.insert(link.source_id, interval);
                done.deleted += one.deleted;
                done.kept += one.kept;
                if one.deleted > 0 {
                    done.taken_from.insert(link.held_by);
                }
                if one.deleted > 0 || one.refold_due {
                    done.onto.insert(link.target_id);
                }
                if one.refold_due {
                    to_refold.insert(link.target_id);
                }
            }
            Err(e) => {
                sp.rollback().await.map_err(|e| format!("savepoint: {e}"))?;
                done.errors.push((
                    format!(
                        "count moved edge {} on claim {}",
                        link.edge_id, link.target_id
                    ),
                    format!("{e}; its BBA was left on the retired claim (rolled back)"),
                ));
            }
        }
    }
    for claim in to_refold {
        if refold_target_after_edge_wires(&mut *conn, viewer, claim)
            .await
            .map_err(|e| format!("refold {claim}: {e}"))?
        {
            done.refolded.push(claim);
        }
    }
    Ok(done)
}

/// What [`move_one`] did with one link.
struct MovedOne {
    deleted: u64,
    /// Retracted BBAs left on the edge.
    kept: u64,
    /// The target's cache may use what was stored.
    refold_due: bool,
}

/// One link of [`move_round`], inside its savepoint. `interval` is what the
/// supporter gives when that is not what its cache holds.
async fn move_one(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    link: &crate::supersede_delta::MovedLink,
    interval: Option<EdgeSourceInterval>,
) -> Result<MovedOne, String> {
    let mut one = MovedOne {
        deleted: 0,
        kept: 0,
        refold_due: false,
    };
    let signer = ClaimRepository::get_agent_id(&mut *conn, viewer, link.source_id)
        .await
        .map_err(|e| format!("resolve the author of {}: {e}", link.source_id))?
        .ok_or_else(|| format!("supporter {} not found", link.source_id))?;
    if !link.unwired_twin {
        one.deleted = MassFunctionRepository::delete_for_edge(&mut *conn, link.edge_id)
            .await
            .map_err(|e| format!("delete the BBA on the retired claim: {e}"))?;
        one.kept =
            MassFunctionRepository::count_retracted_for_edge(&mut *conn, viewer, link.edge_id)
                .await
                .map_err(|e| format!("count its retracted BBAs: {e}"))?;
    }
    // Another run got here first: it moved the BBA, or wired the twin.
    if one.deleted == 0
        && (!link.unwired_twin
            || MassFunctionRepository::exists_for_edge(&mut *conn, viewer, link.edge_id)
                .await
                .map_err(|e| format!("look for its BBA: {e}"))?)
    {
        return Ok(one);
    }
    // Deferred, so the wire itself says whether the target's cache may use what
    // it stored; if not, the cache is left alone.
    one.refold_due = auto_wire_ds_for_edge_with(
        &mut *conn,
        viewer,
        link.edge_id,
        signer,
        link.source_id,
        link.target_id,
        &link.relationship,
        TargetRefold::Deferred,
        interval,
    )
    .await?
    .refold_due;
    Ok(one)
}

/// What `claim_id` believes without the BBAs that the edges of `origins` give
/// it, or `None` when they give it none or it believes nothing: read its cache.
/// Worked out in a savepoint that is always rolled back.
async fn interval_without(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    claim_id: Uuid,
    origins: &[Uuid],
) -> Result<Option<EdgeSourceInterval>, String> {
    if !claim_holds_belief_cache(&mut *conn, claim_id)
        .await
        .map_err(|e| format!("read the cache of {claim_id}: {e}"))?
    {
        return Ok(None);
    }
    let edges: BTreeSet<Uuid> =
        EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, origins)
            .await
            .map_err(|e| format!("read what {claim_id} was given: {e}"))?
            .into_iter()
            .filter(|row| row.holder_id == claim_id)
            .map(|row| row.edge_id)
            .collect();
    if edges.is_empty() {
        return Ok(None);
    }
    let mut trial = conn
        .begin()
        .await
        .map_err(|e| format!("savepoint for what {claim_id} gives: {e}"))?;
    let read = async {
        for edge in edges {
            MassFunctionRepository::delete_for_edge(&mut *trial, edge)
                .await
                .map_err(|e| format!("set aside edge {edge}: {e}"))?;
        }
        if !refold_on_repair_frames(&mut trial, viewer, frame_id, claim_id).await?
            && !bbas_left_for_cache(&mut trial, viewer, claim_id)
                .await
                .map_err(|e| format!("read what {claim_id} still holds: {e}"))?
        {
            vacate_unbacked(&mut trial, viewer, claim_id).await?;
        }
        ClaimRepository::edge_source_interval(&mut trial, viewer, claim_id)
            .await
            .map_err(|e| format!("interval of {claim_id}: {e}"))
    }
    .await;
    // The trial wrote the claim's cache: an unconfirmed rollback is an error.
    trial
        .rollback()
        .await
        .map_err(|e| format!("undo the trial fold of {claim_id}: {e}"))?;
    read.map(|interval| Some(interval.unwrap_or((None, None, None))))
}

/// Repair belief downstream of a RETRACTION (migration 398, backlog
/// 5f0c974a): the retired claim is inert and nothing moves, so this is the
/// stayed-edge arm of [`cascade_after_supersede`] alone, over EVERY outgoing
/// edge of the retired claim: the live edge-keyed BBAs those edges froze onto
/// current claims (`supersede_delta::RETIRED_SOURCE_EDGE_BBAS_SQL`) are
/// invalidated and NOT re-derived ([`invalidate_only`]), then each holder is
/// recomputed from what survives, or vacated when nothing does.
///
/// Never fails: see the module docs on best-effort semantics.
pub async fn cascade_after_retraction(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    retracted_id: Uuid,
) -> CascadeReport {
    let mut report = CascadeReport::default();
    let frame_id = match ensure_binary_frame(&mut *conn, viewer).await {
        Ok(id) => id,
        Err(e) => {
            report.note_error("ensure_binary_frame", e);
            return report;
        }
    };
    let stayed =
        match crate::supersede_delta::retired_source_edge_bbas(&mut *conn, Some(&[retracted_id]))
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                report.note_error("enumerate the retracted claim's edge BBAs", e);
                return report;
            }
        };
    let mut visited: HashSet<Uuid> = HashSet::from([retracted_id]);
    let holders = invalidate_only(
        &mut *conn,
        viewer,
        frame_id,
        &stayed,
        InertDelete::EdgePerspective,
        &mut visited,
        &mut report,
    )
    .await;
    repair_targets(&mut *conn, viewer, frame_id, &holders, &mut report).await;
    tracing::info!(
        retracted = %retracted_id,
        targets = ?report.targets,
        invalidated_bbas = report.invalidated_bbas,
        "retraction belief cascade complete"
    );
    report
}

/// Repair belief on the claims whose edge-keyed BBAs a withdrawn edge's
/// administrative cleanup removed (migration 120, cause `edge_retract`).
///
/// `claims` are the targets the removed BBAs lived on, plus the claims whose
/// own edge-keyed BBAs the edge's owner deleted in its act; `invalidated` is
/// how many the administrative removal deleted (recorded in the report, not
/// re-derived). Each target is
/// recomputed from its surviving BBAs, or has its cache vacated when none
/// remain. Never fails: see the module docs on best-effort semantics.
pub async fn cascade_after_edge_withdrawal(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claims: &[Uuid],
    invalidated: u64,
) -> CascadeReport {
    let mut report = CascadeReport {
        invalidated_bbas: invalidated,
        ..CascadeReport::default()
    };
    if claims.is_empty() {
        return report;
    }
    let frame_id = match ensure_binary_frame(&mut *conn, viewer).await {
        Ok(id) => id,
        Err(e) => {
            report.note_error("ensure_binary_frame", e);
            return report;
        }
    };
    repair_targets(&mut *conn, viewer, frame_id, claims, &mut report).await;
    report
}

/// Repair belief downstream of
/// [`ClaimRepository::mark_duplicate_with_repair`].
///
/// The orphaned/stranded BBA rows were already fixed inside the dedup
/// transaction; this recomputes everything whose supporter set changed, and
/// re-derives the BBAs of edges that now hang off `canonical` instead of the
/// duplicate.
///
/// Never fails: see the module docs on best-effort semantics.
pub async fn cascade_after_dedup(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    canonical_id: Uuid,
    repair: &DedupRepair,
) -> CascadeReport {
    let mut report = CascadeReport::default();
    report.invalidated_bbas += repair.deleted_bbas;

    let frame_id = match ensure_binary_frame(&mut *conn, viewer).await {
        Ok(id) => id,
        Err(e) => {
            report.note_error("ensure_binary_frame", e);
            return report;
        }
    };

    // Phase 1 — refresh `canonical`'s OWN interval, and nothing else. This has
    // to happen before phase 2, because `auto_wire_ds_for_edge` reads
    // `claims.belief/plausibility` off the edge's source: `canonical` has just
    // inherited the duplicate's supporters, and re-deriving from the pre-merge
    // value would bake in a number this same call already superseded.
    //
    // Deliberately silent — no `repair_targets`. Reporting (and the unbacked
    // decision) belongs to phase 3, once every row-level mutation is done;
    // deciding `canonical` is unbacked here would also vacate the very
    // interval phase 2 is about to read.
    //
    // A COMPOUND's cache is not written (module docs), so its interval is
    // computed and handed to phase 2 instead (`compound_source_interval`).
    let mut source_interval = None;
    match conn.begin().await {
        Ok(mut sp) => match refresh_edge_source(&mut sp, viewer, frame_id, canonical_id).await {
            Ok(interval) => {
                source_interval = interval;
                if let Err(e) = sp.commit().await {
                    report.note_error(
                        &format!("release savepoint for canonical {canonical_id}"),
                        e,
                    );
                }
            }
            Err(e) => {
                let _ = sp.rollback().await;
                report.note_error(
                    &format!("pre-refresh canonical {canonical_id} before re-deriving its edges"),
                    e,
                );
            }
        },
        Err(e) => report.note_error("savepoint for the canonical pre-refresh", e),
    }

    // Phase 2 — edges re-sourced from `dup` onto `canonical`. Their BBAs sit on
    // the far end and still encode `dup`'s interval, so they are invalidated
    // and re-derived from `canonical`.
    //
    // `visited` is a fresh set, used ONLY as this walk's dedup guard. Sharing
    // it with the recompute bookkeeping is the bug this structure exists to
    // avoid: a claim that is both a phase-1 stale target and a phase-2
    // re-sourced-edge target would be marked "already handled" and skipped
    // here, leaving its cache describing a BBA set phase 2 had just replaced.
    let mut visited: HashSet<Uuid> = HashSet::from([canonical_id]);
    let resourced = invalidate_and_rewire(
        &mut *conn,
        viewer,
        frame_id,
        canonical_id,
        source_interval,
        EdgeRows::Stale,
        &repair.resourced_edges,
        &mut visited,
        &mut report,
    )
    .await;

    // Phase 3 — one recompute pass over everything whose BBA set changed,
    // strictly after all row-level mutation: both dedup endpoints, every third
    // claim that lost a BBA to a collision pre-delete, and every target whose
    // edge factor phase 2 just rewrote.
    //
    // A duplicate that was a compound before the merge keeps its cache, as
    // every compound does. Its own `decomposes_to` edges are gone by now, so
    // `repair_targets` would take it for an atom: it is left out here.
    let mut seen: HashSet<Uuid> = HashSet::new();
    if let Some(dup_id) = repair.compound_duplicate {
        seen.insert(dup_id);
        report_kept(&mut *conn, viewer, dup_id, &mut report).await;
    }
    if repair.is_reversal
        && restore_unmarked_compound(&mut *conn, viewer, frame_id, canonical_id, &mut report).await
    {
        seen.insert(canonical_id);
    }
    let to_repair: Vec<Uuid> = repair
        .stale_claims
        .iter()
        .chain(resourced.iter())
        .copied()
        .filter(|id| seen.insert(*id))
        .collect();
    repair_targets(&mut *conn, viewer, frame_id, &to_repair, &mut report).await;

    tracing::info!(
        canonical = %canonical_id,
        targets = ?report.targets,
        invalidated_bbas = report.invalidated_bbas,
        moved_bbas = repair.moved_bbas,
        "mark_duplicate belief cascade complete"
    );
    report
}

/// Bring the interval `source_id`'s edges are re-derived from up to date with
/// its BBAs. A non-compound's cache is refolded, and `None` says "read the
/// cache"; a compound's cache is left as it is, and the interval is returned
/// ([`compound_source_interval`]).
async fn refresh_edge_source(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    source_id: Uuid,
) -> Result<Option<EdgeSourceInterval>, String> {
    if is_compound_target(&mut *conn, source_id).await? {
        return compound_source_interval(conn, viewer, frame_id, source_id).await;
    }
    refold_on_repair_frames(conn, viewer, frame_id, source_id).await?;
    Ok(None)
}

/// The interval compound `source_id` gives the edges it now sources: the fold
/// of its own BBAs, or its cache when they fold to nothing. The fold runs in a
/// savepoint that is always rolled back, so it is the value a refold writes
/// and the compound's cache is untouched.
async fn compound_source_interval(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    source_id: Uuid,
) -> Result<Option<EdgeSourceInterval>, String> {
    let mut trial = conn
        .begin()
        .await
        .map_err(|e| format!("savepoint for the interval of {source_id}: {e}"))?;
    let interval = match refold_on_repair_frames(&mut trial, viewer, frame_id, source_id).await {
        Ok(_) => ClaimRepository::edge_source_interval(&mut trial, viewer, source_id)
            .await
            .map_err(|e| format!("interval of {source_id}: {e}")),
        Err(e) => Err(e),
    };
    // The trial wrote the compound's cache: an unconfirmed rollback is an error.
    trial
        .rollback()
        .await
        .map_err(|e| format!("undo the trial fold of {source_id}: {e}"))?;
    interval
}

/// List `claim_id`, whose cache the cascade keeps, under
/// [`CascadeReport::unchanged`] while it holds a BBA or a cache.
async fn report_kept(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    report: &mut CascadeReport,
) {
    let held = match bbas_left_for_cache(&mut *conn, viewer, claim_id).await {
        Ok(true) => Ok(true),
        Ok(false) => claim_holds_belief_cache(&mut *conn, claim_id)
            .await
            .map_err(epigraph_db::DbError::from),
        Err(e) => Err(e),
    };
    match held {
        Ok(true) => report.unchanged.push(claim_id),
        Ok(false) => {}
        Err(e) => {
            report.targets.push(claim_id);
            report.note_error(&format!("read what {claim_id} still holds"), e);
        }
    }
}

/// An un-marked compound whose cache is full ignorance (a mark vacated it
/// before marks kept a compound's cache) while it holds BBAs again: refold it
/// from them. The one refold of a compound here; the cache it replaces says
/// nothing. Returns whether the claim was handled (written, or failed and
/// reported).
async fn restore_unmarked_compound(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    claim_id: Uuid,
    report: &mut CascadeReport,
) -> bool {
    let restored = async {
        let mut sp = conn.begin().await.map_err(|e| format!("savepoint: {e}"))?;
        lock_holders(&mut sp, viewer, &[claim_id])
            .await
            .map_err(|e| format!("lock: {e}"))?;
        let cache = ClaimRepository::edge_source_interval(&mut sp, viewer, claim_id)
            .await
            .map_err(|e| format!("read its cache: {e}"))?;
        let vacuous = matches!(cache, Some((Some(bel), Some(pl), _)) if bel == 0.0 && pl == 1.0);
        let wrote = vacuous
            && is_compound_target(&mut sp, claim_id).await?
            && refold_on_repair_frames(&mut sp, viewer, frame_id, claim_id).await?;
        sp.commit().await.map_err(|e| format!("savepoint: {e}"))?;
        Ok::<bool, String>(wrote)
    }
    .await;
    match restored {
        Ok(true) => {
            report.targets.push(claim_id);
            report.recomputed.push(claim_id);
            true
        }
        Ok(false) => false,
        Err(e) => {
            report.targets.push(claim_id);
            report.note_error(&format!("restore un-marked compound {claim_id}"), e);
            true
        }
    }
}

/// What [`invalidate_and_rewire`] finds on the edges it is handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeRows {
    /// The BBAs frozen from the old source, which it deletes. An edge with
    /// none is not wired.
    Stale,
    /// Nothing: the caller has deleted them ([`cascade_after_widening`]), so
    /// every edge is wired.
    Emptied,
}

/// For each `(edge_id, target_id, relationship)`: delete the BBA frozen from
/// the retracted source, then attempt a re-wire from whatever now sources the
/// edge, and queue the target for recomputation. `source_interval` is the
/// source's interval when it is not the one its cache holds.
///
/// Returns the newly queued targets (deduplicated against `visited`).
///
/// Only edges that actually carried a BBA become targets. An edge whose source
/// was factorless at wire time has no derived record to repair, so recomputing
/// its target would be a write with no cause — the cascade stays surgical.
///
/// A RETRACTED edge BBA (migration 184) is kept for audit (rulings R-79,
/// R-103): the invalidation deletes live rows only, and every retracted row
/// left on the edge is counted in [`CascadeReport::retracted_key_kept`]. The
/// re-wire skips the KEY a retracted row holds, not the whole edge: when one
/// sits at exactly the key the re-wire would write (the target, the binary
/// frame, the source's author, the edge), the upsert would be refused by
/// 184's rewrite guard (RT07, no bypass), so the edge is not re-wired and its
/// target is repaired from what survives. A retracted row on any other key
/// (another author's, after a dedup re-sources the edge onto a canonical with
/// a different author) does not stop the re-wire: it is attempted past
/// `auto_wire_edge_if_epistemic`'s wake-up gate, which would otherwise count
/// that row as "already wired" and leave the target without the source's
/// support.
#[allow(clippy::too_many_arguments)]
async fn invalidate_and_rewire(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    source_id: Uuid,
    source_interval: Option<EdgeSourceInterval>,
    rows: EdgeRows,
    edges: &[(Uuid, Uuid, String)],
    visited: &mut HashSet<Uuid>,
    report: &mut CascadeReport,
) -> Vec<Uuid> {
    let mut queued = Vec::new();
    if edges.is_empty() {
        return queued;
    }

    // Attribution mirrors the edge-write path: the BBA belongs to the SOURCE
    // claim's author ("A's author asserts A SUPPORTS B"), not to whoever
    // triggered the retraction.
    //
    // Failing to resolve it aborts the WHOLE loop rather than continuing with
    // `None`. Deletion is unconditional and re-derivation is what puts the
    // supporter back, so proceeding without an agent id would delete every
    // BBA in the list and re-derive none of them — bulk, permanent evidence
    // loss reported as a single line.
    let source_agent_id = match ClaimRepository::get_agent_id(&mut *conn, viewer, source_id).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            report.note_error(
                "resolve source agent",
                format!("claim {source_id} not found; refusing to invalidate {} edge factor(s) that could not be re-derived", edges.len()),
            );
            return queued;
        }
        Err(e) => {
            report.note_error(
                &format!(
                    "resolve source agent for {source_id}; refusing to invalidate {} edge factor(s)",
                    edges.len()
                ),
                e,
            );
            return queued;
        }
    };

    let mut edges: Vec<&(Uuid, Uuid, String)> = edges.iter().collect();
    edges.sort_unstable_by_key(|(edge, target, _)| (*target, *edge));
    let targets: Vec<Uuid> = edges.iter().map(|(_, target, _)| *target).collect();
    if let Err(e) = lock_all_holders(&mut *conn, viewer, &targets).await {
        report.note_error("lock the targets of the re-wired edges", e);
        return queued;
    }

    for (edge_id, target_id, relationship) in edges {
        // ONE SAVEPOINT PER EDGE (batch H-b). The cascade now runs on a
        // transaction stamped from the retracting caller, and inside a
        // transaction a refused statement (a target in a group the caller cannot
        // write: `42501`) aborts everything after it. Without the savepoint one
        // foreign target would silently void every other target's repair at
        // COMMIT. With it, a refusal rolls back THIS edge alone — its stale BBA
        // is restored rather than deleted with no re-derivation — and is
        // reported, and the walk continues.
        let mut sp = match conn.begin().await {
            Ok(sp) => sp,
            Err(e) => {
                report.note_error(&format!("savepoint for edge {edge_id}"), e);
                return queued;
            }
        };
        // The target's row, then the edge's: the re-wire below takes both, and
        // a plain edge wire takes them in this order.
        let locked = match lock_holders(&mut sp, viewer, &[*target_id]).await {
            Ok(()) => EdgeRepository::lock_in_force(&mut sp, *edge_id)
                .await
                .map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = locked {
            report.note_error(&format!("lock claim {target_id} for edge {edge_id}"), e);
            let _ = sp.rollback().await;
            continue;
        }
        let removed = match rows {
            EdgeRows::Stale => MassFunctionRepository::delete_for_edge(&mut *sp, *edge_id).await,
            EdgeRows::Emptied => Ok(0),
        };
        let deleted = match removed {
            Ok(n) => n,
            Err(e) => {
                report.note_error(&format!("invalidate BBA for edge {edge_id}"), e);
                let _ = sp.rollback().await;
                continue;
            }
        };
        let kept = match MassFunctionRepository::count_retracted_for_edge(
            &mut *sp, viewer, *edge_id,
        )
        .await
        {
            Ok(n) => n,
            Err(e) => {
                report.note_error(&format!("count retracted BBAs for edge {edge_id}"), e);
                let _ = sp.rollback().await;
                continue;
            }
        };
        if deleted == 0 && rows == EdgeRows::Stale {
            let _ = sp.rollback().await;
            report.retracted_key_kept += kept;
            continue;
        }

        // Re-derive from the current source. After a supersede the replacement
        // believes what the support that moved to it gives
        // ([`move_support`]). With none it has NULL belief/plausibility
        // and this yields `SourceFactorless`, a *decided* outcome (the retracted
        // supporter stops supporting until the replacement earns its own
        // interval), and the target is still recomputed/marked unbacked below.
        // After a dedup the canonical claim usually does have an interval, so
        // the supporter is re-established with the right provenance.
        //
        // `None` is different: it is a genuine failure inside
        // `auto_wire_edge_if_epistemic`, which logs at `warn` and swallows.
        // The BBA is already deleted at that point, so silence here would mean
        // evidence destroyed with `CascadeReport::errors` still empty —
        // precisely the state C1(b) promises the caller can rule out.
        // The re-wire's own key: the target, the binary frame, the source's
        // author, the edge. Only a retracted row AT that key skips it; the
        // lookup fails closed (this edge rolls back, its stale BBA kept).
        let key_held = if kept == 0 {
            false
        } else {
            // The frame the edge's rows on the target sit on: a hypothesis
            // target's are on its status frame (backlog 4146768d).
            let key_frame = match MassFunctionRepository::edge_slot_frame(
                &mut *sp, viewer, *target_id, *edge_id,
            )
            .await
            {
                Ok(held) => held.unwrap_or(frame_id),
                Err(e) => {
                    report.note_error(&format!("look up the frame of edge {edge_id}'s BBA"), e);
                    let _ = sp.rollback().await;
                    continue;
                }
            };
            match MassFunctionRepository::retracted_row_at_key(
                &mut *sp,
                viewer,
                *target_id,
                key_frame,
                Some(source_agent_id),
                None,
                Some(epigraph_db::BbaSlot::Edge(*edge_id)),
            )
            .await
            {
                Ok(held) => held.is_some(),
                Err(e) => {
                    report.note_error(
                        &format!("look up the re-wire key of edge {edge_id} for a retracted BBA"),
                        e,
                    );
                    let _ = sp.rollback().await;
                    continue;
                }
            }
        };
        if !key_held
            && auto_wire_edge_if_epistemic_with(
                &mut sp,
                viewer,
                // Past the wake-up gate: this edge held a BBA until it was
                // deleted above (or by the caller), and is given it again. The
                // gate would count a retracted row of another key, or a repeat
                // of this link that holds a BBA too, as "wired", and it would
                // ask for a pair's lock while this walk holds claim rows.
                /* was_created */
                true,
                *edge_id,
                source_id,
                "claim",
                *target_id,
                "claim",
                relationship,
                source_agent_id,
                TargetRefold::Immediate,
                source_interval,
            )
            .await
            .is_none()
        {
            // Rolled back, not committed: `auto_wire_edge_if_epistemic` swallows
            // its own failure, and inside the savepoint that failure may have
            // aborted it. Rolling back keeps the stale BBA rather than deleting
            // a supporter nothing re-derives.
            let _ = sp.rollback().await;
            report.note_error(
                &format!("re-derive edge factor for edge {edge_id} on claim {target_id}"),
                format!(
                    "auto-wire from {source_id} failed; the stale BBA was NOT invalidated \
                     (rolled back), so the target keeps the retracted supporter's frozen \
                     interval until the edge is re-asserted"
                ),
            );
            continue;
        }
        // THE TARGET MUST BE REPAIRABLE BY THIS CALLER, IN THE SAME SAVEPOINT
        // (batch H-b review, measured on config A). The invalidation and the
        // target's repair used to commit separately: `mass_functions_tenancy`
        // admits a DELETE of any PUBLIC row (DELETE is checked against USING
        // only), so a caller deleted a FOREIGN public target's edge BBA, and
        // then `repair_targets` failed on `claims` RLS, leaving the evidence
        // gone and the cached belief stale (T: BBAs 1 -> 0, belief 0.7). The
        // repair is now attempted here too, before this savepoint commits: a
        // target the caller cannot write rolls back ITS OWN invalidation, so it
        // keeps both its BBA and a belief that matches it, and is reported.
        // `repair_targets` still runs strictly last and writes the final value;
        // this attempt only decides whether the invalidation may stand.
        if let Err(e) = repair_one(&mut sp, viewer, frame_id, *target_id).await {
            let _ = sp.rollback().await;
            report.note_error(
                &format!("repair claim {target_id} after invalidating edge {edge_id}"),
                format!(
                    "{e}; the edge BBA was NOT invalidated (rolled back), so the target keeps \
                     its supporter and a belief consistent with it"
                ),
            );
            continue;
        }
        if let Err(e) = sp.commit().await {
            report.note_error(&format!("release savepoint for edge {edge_id}"), e);
            continue;
        }
        report.invalidated_bbas += deleted;
        report.retracted_key_kept += kept;

        if visited.insert(*target_id) {
            queued.push(*target_id);
        }
    }
    queued
}

/// Invalidate the edge-keyed BBAs a RETIRED claim's stayed edges froze onto
/// current claims (`rows`, from
/// [`crate::supersede_delta::retired_source_edge_bbas`]), and queue their
/// holders for the recompute pass. Nothing is re-wired: a retired claim
/// exerts no belief, so nothing it sources may be re-derived.
///
/// Per edge, like [`invalidate_and_rewire`]: one savepoint, the delete
/// ([`MassFunctionRepository::delete_for_edge`], whose privileged arm
/// keeps retracted rows; the selection already names live rows only), the
/// count of the retracted rows left on the edge (added to
/// [`CascadeReport::retracted_key_kept`] once the edge's savepoint commits),
/// and a repair probe of every holder before the savepoint commits, so a
/// holder this connection cannot write keeps both its BBA and a belief
/// consistent with it, and is reported.
///
/// Returns the newly queued holders (deduplicated against `visited`).
///
/// `delete` picks what goes per edge: the cascade's
/// [`InertDelete::EdgePerspective`] (every live row keyed on the edge), or the
/// retroactive sweep's [`InertDelete::ExactRows`] (exactly the selected rows,
/// each recorded as stored).
async fn invalidate_only(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    rows: &[crate::supersede_delta::EdgeKeyedBba],
    mut delete: InertDelete<'_>,
    visited: &mut HashSet<Uuid>,
    report: &mut CascadeReport,
) -> Vec<Uuid> {
    let mut queued = Vec::new();
    // Rows arrive ordered by edge; group each edge's holders and row ids.
    let mut edges: Vec<(Uuid, Vec<Uuid>, Vec<Uuid>)> = Vec::new();
    for row in rows {
        match edges.last_mut() {
            Some((edge, holders, ids)) if *edge == row.edge_id => {
                if !holders.contains(&row.holder_id) {
                    holders.push(row.holder_id);
                }
                ids.push(row.mass_function_id);
            }
            _ => edges.push((row.edge_id, vec![row.holder_id], vec![row.mass_function_id])),
        }
    }
    let all: Vec<Uuid> = rows.iter().map(|r| r.holder_id).collect();
    if let Err(e) = lock_all_holders(&mut *conn, viewer, &all).await {
        report.note_error("lock the holders of the stayed edges", e);
        return queued;
    }
    'edges: for (edge_id, holders, ids) in &edges {
        let mut sp = match conn.begin().await {
            Ok(sp) => sp,
            Err(e) => {
                report.note_error(&format!("savepoint for stayed edge {edge_id}"), e);
                return queued;
            }
        };
        if let Err(e) = lock_holders(&mut sp, viewer, holders).await {
            report.note_error(&format!("lock the holders of stayed edge {edge_id}"), e);
            let _ = sp.rollback().await;
            continue;
        }
        let mut images = Vec::new();
        let removed = match &delete {
            InertDelete::EdgePerspective | InertDelete::Widening(_) => {
                MassFunctionRepository::delete_for_edge(&mut *sp, *edge_id)
                    .await
                    .map_err(|e| e.to_string())
            }
            InertDelete::ExactRows(_) => delete_exact_edge_rows(&mut sp, *edge_id, ids)
                .await
                .map(|rows| {
                    images = rows;
                    images.len() as u64
                })
                .map_err(|e| e.to_string()),
        };
        let deleted = match removed {
            Ok(n) => n,
            Err(e) => {
                report.note_error(&format!("invalidate BBA for stayed edge {edge_id}"), e);
                let _ = sp.rollback().await;
                continue;
            }
        };
        // The retracted rows the delete left on this edge, counted as
        // `invalidate_and_rewire` counts them (backlog 7c1bdeec (1)): kept for
        // audit, never deleted, and reported in `retracted_key_kept`.
        let kept = match MassFunctionRepository::count_retracted_for_edge(
            &mut *sp, viewer, *edge_id,
        )
        .await
        {
            Ok(n) => n,
            Err(e) => {
                report.note_error(
                    &format!("count retracted BBAs for stayed edge {edge_id}"),
                    e,
                );
                let _ = sp.rollback().await;
                continue;
            }
        };
        if deleted == 0 {
            let _ = sp.rollback().await;
            report.retracted_key_kept += kept;
            continue;
        }
        for holder in holders {
            let repairable = match &delete {
                InertDelete::Widening(rows) => {
                    let row = rows
                        .iter()
                        .find(|r| r.edge_id == *edge_id && r.holder_id == *holder);
                    probe_rederive(&mut sp, viewer, frame_id, *holder, row).await
                }
                _ => repair_one(&mut sp, viewer, frame_id, *holder).await,
            };
            if let Err(e) = repairable {
                let _ = sp.rollback().await;
                report.note_error(
                    &format!("repair claim {holder} after invalidating stayed edge {edge_id}"),
                    format!(
                        "{e}; the edge BBA was NOT invalidated (rolled back), so the claim keeps \
                         the retired claim's frozen mass and a belief consistent with it"
                    ),
                );
                continue 'edges;
            }
        }
        if let Err(e) = sp.commit().await {
            report.note_error(&format!("release savepoint for stayed edge {edge_id}"), e);
            continue;
        }
        report.invalidated_bbas += deleted;
        report.retracted_key_kept += kept;
        if let InertDelete::ExactRows(out) = &mut delete {
            out.extend(images);
        }
        for holder in holders {
            if visited.insert(*holder) {
                queued.push(*holder);
            }
        }
    }
    queued
}

/// What [`invalidate_only`] deletes on each edge.
enum InertDelete<'a> {
    /// Every live row keyed on the edge
    /// ([`MassFunctionRepository::delete_for_edge`]): the supersede
    /// cascade's K10(2) arm.
    EdgePerspective,
    /// Exactly the selected rows, by id, each recorded as stored into the
    /// vector: the retroactive sweep ([`sweep_retired_source_bbas`]), whose
    /// undo needs every row it deleted and which must delete nothing its
    /// measurement did not select (a live row on the same edge held by a
    /// RETIRED claim is not selected, so it stays).
    ExactRows(&'a mut Vec<DeletedEdgeBba>),
    /// Every live row keyed on the edge, before the edge is re-derived
    /// ([`cascade_after_widening`]): only where [`probe_rederive`] shows this
    /// session can finish the repair. The rows are the ones handed in.
    Widening(&'a [SourcedEdgeBba]),
}

/// The retroactive sweep's delete: the LIVE rows among `ids` keyed on
/// `edge_id`, each returned as stored (`to_jsonb(row)::text`, so every
/// column, its floats included, comes back exact for the undo). A retracted
/// row is never deleted (rulings R-79, R-103; migration 194 refuses it
/// anyway).
const DELETE_EXACT_EDGE_ROWS_SQL: &str = r#"-- VISIBILITY-EXEMPT: the K10(3) retroactive sweep runs on the privileged maintenance connection only.
DELETE FROM mass_functions mf
 WHERE mf.id = ANY($1) AND mf.slot_kind = 'edge' AND mf.slot_id = $2
   AND mf.retracted_at IS NULL
RETURNING mf.id, mf.claim_id, to_jsonb(mf.*)::text"#;

async fn delete_exact_edge_rows(
    conn: &mut sqlx::PgConnection,
    edge_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<DeletedEdgeBba>, sqlx::Error> {
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(DELETE_EXACT_EDGE_ROWS_SQL)
        .bind(ids)
        .bind(edge_id)
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, holder_id, row)| DeletedEdgeBba {
            id,
            holder_id,
            edge_id,
            row,
        })
        .collect())
}

/// One edge-keyed BBA the retroactive K10(3) sweep deleted, as it was stored.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeletedEdgeBba {
    /// `mass_functions.id`.
    pub id: Uuid,
    /// The current claim that held it.
    pub holder_id: Uuid,
    /// The edge (sourced at a retired claim) it was keyed on.
    pub edge_id: Uuid,
    /// The whole row as `to_jsonb(row)::text`, every column exact: what an
    /// undo re-inserts.
    pub row: String,
}

/// What [`sweep_retired_source_bbas`] did.
#[derive(Debug, Clone, Default)]
pub struct RetiredSourceSweep {
    /// The repair, exactly as the supersede cascade reports one.
    pub report: CascadeReport,
    /// Every row deleted, as stored.
    pub deleted: Vec<DeletedEdgeBba>,
}

/// The retroactive K10(3) sweep (operator decision OD-10; rulings R-178(2),
/// R-179): the K10(2) arm of
/// [`cascade_after_supersede`] run over claims retired BEFORE that arm
/// existed. `rows` is the selection the dry-run delta measures
/// ([`crate::supersede_delta::measure_k10_retro`]): live BBAs keyed on an edge
/// sourced at a retired claim, held by a current claim.
///
/// The same semantics as the cascade's arm, per edge: one savepoint, the
/// delete, and a repair probe of every holder before the savepoint commits;
/// then one recompute pass over the holders, nothing re-wired from the
/// retired source. One difference, so the sweep touches exactly what was
/// measured: it deletes the selected rows BY ID ([`InertDelete::ExactRows`])
/// rather than every live row keyed on the edge, and returns each as stored.
///
/// Best-effort like the cascade: a failure is in `report.errors` (that edge
/// rolled back to its savepoint). A caller that needs all-or-nothing runs it
/// inside its own transaction and rolls back on any error, as the operator
/// binary does.
pub async fn sweep_retired_source_bbas(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    rows: &[crate::supersede_delta::EdgeKeyedBba],
) -> RetiredSourceSweep {
    let mut sweep = RetiredSourceSweep::default();
    if rows.is_empty() {
        return sweep;
    }
    let frame_id = match ensure_binary_frame(&mut *conn, viewer).await {
        Ok(id) => id,
        Err(e) => {
            sweep.report.note_error("ensure_binary_frame", e);
            return sweep;
        }
    };
    let mut visited: HashSet<Uuid> = HashSet::new();
    let holders = invalidate_only(
        &mut *conn,
        viewer,
        frame_id,
        rows,
        InertDelete::ExactRows(&mut sweep.deleted),
        &mut visited,
        &mut sweep.report,
    )
    .await;
    repair_targets(&mut *conn, viewer, frame_id, &holders, &mut sweep.report).await;
    sweep
}

/// PROBE whether this caller can repair `target_id`: run the same writes
/// [`repair_targets`] would (recompute it from its surviving BBAs, or vacate
/// its cache when none survive) inside a nested savepoint that is ALWAYS
/// rolled back. Used inside an edge's savepoint to decide whether the edge's
/// invalidation may commit; see [`invalidate_and_rewire`]. Rolled back rather
/// than kept so that `repair_targets` still makes (and reports) the one final
/// write strictly last, and a vacated cache is still reported as `unbacked`.
///
/// A compound is probed with the same writes ([`refold_on_repair_frames`],
/// past [`refold_repair_target`]'s compound guard) although `repair_targets`
/// leaves its cache alone: the probe asks what the caller may write, and that
/// answer does not depend on the claim's role.
async fn repair_one(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    target_id: Uuid,
) -> Result<(), String> {
    let mut probe = conn
        .begin()
        .await
        .map_err(|e| format!("savepoint for the repair probe: {e}"))?;
    let outcome = match refold_on_repair_frames(&mut probe, viewer, frame_id, target_id).await {
        Ok(true) => Ok(()),
        Ok(false) => match bbas_left_for_cache(&mut probe, viewer, target_id).await {
            Ok(false) => match claim_holds_belief_cache(&mut probe, target_id).await {
                Ok(true) => vacate_unbacked(&mut probe, viewer, target_id)
                    .await
                    .map(|_| ()),
                Ok(false) => Ok(()),
                Err(e) => Err(format!("read the cache of {target_id}: {e}")),
            },
            Ok(true) => Ok(()),
            Err(e) => Err(format!("check surviving BBAs: {e}")),
        },
        Err(e) => Err(format!("recompute: {e}")),
    };
    probe
        .rollback()
        .await
        .map_err(|e| format!("undo the repair probe: {e}"))?;
    outcome
}

/// Lock every claim a walk will repair before its first edge, in id order.
/// Inside the caller's transaction the locks last as long as it does; on a
/// maintenance connection outside one they do not, and each edge's own
/// transaction takes its claims before its edge.
async fn lock_all_holders(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    holders: &[Uuid],
) -> Result<(), epigraph_db::DbError> {
    // A savepoint, so a refused lock leaves the caller's transaction usable;
    // releasing it keeps the locks.
    let mut sp = conn.begin().await?;
    match lock_holders(&mut sp, viewer, holders).await {
        Ok(()) => Ok(sp.commit().await?),
        Err(e) => {
            sp.rollback().await?;
            Err(e)
        }
    }
}

/// Lock `holders`' claim rows, in ascending id order, before BBAs they hold
/// are deleted (the module doc's lock order).
async fn lock_holders(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    holders: &[Uuid],
) -> Result<(), epigraph_db::DbError> {
    let mut ids = holders.to_vec();
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        MassFunctionRepository::lock_claim_for_refold(&mut *conn, viewer, id).await?;
    }
    Ok(())
}

/// Refold `target_id`'s cache for a repair ([`refold_on_repair_frames`]),
/// unless it is a compound: the cascade keeps a compound's cache, so nothing
/// is written (`Ok(false)`; backlog 34ce3bac, the module doc).
///
/// The guard is the compound predicate and not "the handed frame owns the
/// cache": a claim left with only ingest-template rows has no owner frame
/// either, and its cache must still be refolded, or it would keep the retired
/// supporter's influence.
///
/// Returns whether a cache was written.
async fn refold_repair_target(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    target_id: Uuid,
) -> Result<bool, String> {
    if is_compound_target(&mut *conn, target_id).await? {
        return Ok(false);
    }
    refold_on_repair_frames(conn, viewer, frame_id, target_id).await
}

async fn is_compound_target(
    conn: &mut sqlx::PgConnection,
    target_id: Uuid,
) -> Result<bool, String> {
    crate::compound_write_guard::is_compound(conn, target_id)
        .await
        .map_err(|e| format!("compound check of {target_id}: {e}"))
}

/// Refold `target_id`'s cache on the frame its edge BBAs sit on.
///
/// A HYPOTHESIS files its edge BBAs on its status frame (backlog 4146768d,
/// [`crate::promotion::hypothesis_filing_frame`]), so that is the frame its
/// repair refolds first; refolding only the `binary_truth` frame the cascade
/// was handed would answer `Ok(false)` for a hypothesis with no rows there and
/// leave its cache holding a withdrawn input's influence. When that refold
/// writes nothing and the handed frame is another one, the handed frame is
/// refolded next, so a hypothesis whose cache a legacy `binary_truth` row
/// still owns is repaired exactly as before. Every other claim refolds only
/// the handed frame. The probe ([`repair_one`]), the write
/// ([`repair_targets`]) and the dedup pre-refresh all go through here, so they
/// agree on the frame.
///
/// Returns whether a cache was written (as [`recompute_claim_belief_on_frame`]).
async fn refold_on_repair_frames(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    target_id: Uuid,
) -> Result<bool, String> {
    // No status frame to file on (it is missing, or not binary) means the
    // edge wire filed nothing there either: repair the handed frame alone.
    let filing =
        match crate::promotion::hypothesis_filing_frame(&mut *conn, viewer, target_id).await {
            Ok(row) => row,
            Err(
                epigraph_db::DbError::NotFound { .. } | epigraph_db::DbError::InvalidData { .. },
            ) => None,
            Err(e) => return Err(format!("hypothesis filing frame of {target_id}: {e}")),
        };
    if let Some(row) = filing {
        if row.id != frame_id
            && recompute_claim_belief_on_frame(&mut *conn, viewer, target_id, row.id).await?
        {
            return Ok(true);
        }
    }
    recompute_claim_belief_on_frame(&mut *conn, viewer, target_id, frame_id).await
}

/// Recompute each target, or mark it unbacked when nothing survives, recording
/// both in the report.
///
/// A candidate that turns out to have had no derived record at all is **not**
/// reported: `DedupRepair::stale_claims` always contains both dedup endpoints,
/// so an ordinary `mark_duplicate` of two BBA-free claims arrives here with
/// nothing to repair, and listing it under `targets` would assert a repair
/// that did not happen.
///
/// A compound is never written: it is listed under
/// [`CascadeReport::unchanged`] while it holds a BBA or a cache.
///
/// A candidate that keeps BBAs but whose refold wrote nothing
/// (`recompute_claim_belief_on_frame` answers `Ok(false)`, and
/// [`mark_unbacked_if_evidence_free`] finds BBAs left) is listed under
/// [`CascadeReport::unchanged`], not under `targets`: no BBAs on `frame_id`, a
/// fold that admitted none with nothing to vacate, or a write migration 114
/// declined for a session that does not own the claim's cache. Its cache is
/// left as it was. So is a candidate with no BBA left whose cache vacate the
/// database declined ([`UnbackedOutcome::VacateDeclined`]). Before the
/// recompute reported whether it wrote (backlog
/// 8d720490 (2)), the last two were listed under `recomputed`, which claimed a
/// write that did not happen; after that, until backlog 541d7104, they were
/// absent from the report altogether.
async fn repair_targets(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    targets: &[Uuid],
    report: &mut CascadeReport,
) {
    for target_id in targets {
        let target_id = *target_id;
        // One savepoint per target, for the reason `invalidate_and_rewire`
        // gives: a target the stamp cannot write must fail alone.
        let mut sp = match conn.begin().await {
            Ok(sp) => sp,
            Err(e) => {
                report.targets.push(target_id);
                report.note_error(&format!("savepoint for claim {target_id}"), e);
                return;
            }
        };
        if let Err(e) = lock_holders(&mut sp, viewer, &[target_id]).await {
            report.targets.push(target_id);
            report.note_error(&format!("lock claim {target_id}"), e);
            let _ = sp.rollback().await;
            continue;
        }
        let ok = match refold_repair_target(&mut sp, viewer, frame_id, target_id).await {
            Ok(true) => {
                report.targets.push(target_id);
                report.recomputed.push(target_id);
                true
            }
            Ok(false) => {
                match mark_unbacked_if_evidence_free(&mut sp, viewer, target_id, report).await {
                    UnbackedOutcome::Vacated => {
                        report.targets.push(target_id);
                        report.unbacked.push(target_id);
                        true
                    }
                    UnbackedOutcome::Failed => {
                        report.targets.push(target_id);
                        false
                    }
                    UnbackedOutcome::BbasLeft
                    | UnbackedOutcome::VacateDeclined
                    | UnbackedOutcome::KeptCompound => {
                        report.unchanged.push(target_id);
                        true
                    }
                    UnbackedOutcome::NothingToClear => true,
                }
            }
            Err(e) => {
                report.targets.push(target_id);
                report.note_error(&format!("recompute claim {target_id}"), e);
                false
            }
        };
        if ok {
            if let Err(e) = sp.commit().await {
                report.note_error(&format!("release savepoint for claim {target_id}"), e);
            }
        } else {
            let _ = sp.rollback().await;
        }
    }
}

/// `Ok(false)` from the recompute means "no BBAs **on this frame**". Only
/// vacate the cache when the claim has no BBAs on *any* frame: the cached
/// scalars are frame-agnostic, so a claim still backed on another frame must
/// keep the value that frame's recompute wrote.
///
/// Reports [`UnbackedOutcome::Vacated`] only when a cache actually existed and
/// was vacated: the cache is read first ([`claim_holds_belief_cache`]), and a
/// claim with none is left NULL, so "unbacked" keeps its intended meaning
/// (*had* a cache, now has no evidence) instead of degenerating into "never
/// had one".
async fn mark_unbacked_if_evidence_free(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    report: &mut CascadeReport,
) -> UnbackedOutcome {
    match bbas_left_for_cache(&mut *conn, viewer, claim_id).await {
        Ok(true) => UnbackedOutcome::BbasLeft,
        Ok(false) => match claim_holds_belief_cache(&mut *conn, claim_id).await {
            Ok(false) => UnbackedOutcome::NothingToClear,
            Ok(true) => match is_compound_target(&mut *conn, claim_id).await {
                Ok(true) => UnbackedOutcome::KeptCompound,
                Err(e) => {
                    report.note_error(&format!("vacate unbacked belief on {claim_id}"), e);
                    UnbackedOutcome::Failed
                }
                Ok(false) => match vacate_unbacked(&mut *conn, viewer, claim_id).await {
                    Ok(true) => UnbackedOutcome::Vacated,
                    // The database declined the write: migration 114's non-owner
                    // rule (a cache recorded on another frame, or on none, is not
                    // re-pointed to `binary_truth` by a non-owner). Backlog
                    // 541d7104: reported, not silently dropped.
                    Ok(false) => UnbackedOutcome::VacateDeclined,
                    Err(e) => {
                        report.note_error(&format!("vacate unbacked belief on {claim_id}"), e);
                        UnbackedOutcome::Failed
                    }
                },
            },
            Err(e) => {
                report.note_error(&format!("read the cache of {claim_id}"), e);
                UnbackedOutcome::Failed
            }
        },
        Err(e) => {
            report.note_error(&format!("check surviving BBAs for {claim_id}"), e);
            UnbackedOutcome::Failed
        }
    }
}

/// Whether `claim_id` still has BBAs that count against the unbacked arm, as
/// `viewer` reads them: any (non-retracted) BBA, EXCEPT when every one of them
/// is a row the claim's cache must be treated as never having seen
/// ([`crate::derivation_scope::inputs_hidden_from_cache`]: none may enter the
/// cache, and each was first stored after the cache was written). Such rows
/// leave the claim as unbacked as it would be without them, so the cache
/// folded from the input that is now gone is vacated just as it would be had
/// they never been stored; keeping it would both serve the stale fold and,
/// by the difference, tell its readers that a hidden BBA exists.
///
/// # Errors
/// A database read.
async fn bbas_left_for_cache(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<bool, epigraph_db::DbError> {
    let rows = MassFunctionRepository::get_for_claim(&mut *conn, viewer, claim_id).await?;
    if rows.is_empty() {
        return Ok(false);
    }
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    Ok(!crate::derivation_scope::inputs_hidden_from_cache(conn, viewer, claim_id, &ids).await?)
}

/// The unbacked arm's write: the explicit vacuous cache
/// ([`crate::edge_factor::write_vacuous_cache`]), never NULL. The caller has
/// established that the claim has no BBA left and holds a cache. Returns
/// whether the cache took it.
async fn vacate_unbacked(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<bool, String> {
    crate::edge_factor::write_vacuous_cache(conn, viewer, claim_id).await
}

/// Whether `claim_id` still holds a derived belief cache, as this session
/// reads it: `belief`, `plausibility`, `pignistic_prob` or `classification`
/// non-NULL (not `mass_on_empty` / `mass_on_missing`, which default to 0.0 on
/// a claim that never had a cache). A claim the session cannot read at all
/// reads as `false`: its cache is not observable through this session, so it
/// is neither vacated nor reported.
async fn claim_holds_belief_cache(
    conn: &mut sqlx::PgConnection,
    claim_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let held: Option<bool> = sqlx::query_scalar(
        "SELECT (belief IS NOT NULL OR plausibility IS NOT NULL \
                 OR pignistic_prob IS NOT NULL OR classification IS NOT NULL) \
           FROM claims WHERE id = $1",
    )
    .bind(claim_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(held.unwrap_or(false))
}

/// What [`mark_unbacked_if_evidence_free`] did, so the caller can distinguish
/// "the cache was vacated", "BBAs are left, so nothing was written", "the
/// database declined the vacate", "there was no cache to vacate" and "the
/// attempt failed" — states a `bool` would collapse into two.
enum UnbackedOutcome {
    /// A derived cache existed and now holds the explicit vacuous value.
    Vacated,
    /// The claim still has BBAs (on another frame, or ones the refold did not
    /// write from). Nothing was written; reported as
    /// [`CascadeReport::unchanged`].
    BbasLeft,
    /// This session sees no BBA, the claim holds a derived cache, and the
    /// vacate wrote nothing: migration 114's non-owner rule declined it (a
    /// non-owner does not re-point a cache recorded on another frame, or on
    /// none, to `binary_truth`). The cache is left as it was; reported as
    /// [`CascadeReport::unchanged`].
    VacateDeclined,
    /// The claim is a compound with no BBA left and a cache. The cascade keeps
    /// a compound's cache (backlog 34ce3bac), so it is left as it was;
    /// reported as [`CascadeReport::unchanged`].
    KeptCompound,
    /// The claim has no BBA (as this session sees it) and no derived cache
    /// this session can read. Nothing was written and nothing is reported.
    NothingToClear,
    /// The check or the vacate errored; already recorded in
    /// [`CascadeReport::errors`].
    Failed,
}

/// The most claims downstream of the moved ones a widening act repairs itself;
/// the maintenance replay repairs the rest. Small, because the caller waits and
/// the claims stay locked: one took about 0.1 s in a debug build.
pub const MAX_ACT_DOWNSTREAM: usize = 100;

/// The most claims one pass of a widening act's replay locks and refolds,
/// except that a pass always takes at least one claim's edges whole. What is
/// left goes to the next pass
/// ([`crate::admin_cascade::apply_after_widening`]).
pub const MAX_REPLAY_DOWNSTREAM: usize = 2_000;

/// Which run of [`cascade_after_widening`] this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WideningWalk {
    /// Inside the act, as its caller: every BBA the moved claims' edges give
    /// is replaced, and the moved claims are refolded for their new audience.
    Act,
    /// Afterwards, on the maintenance connection ([`replay_widening`]). The
    /// moved claims it is given are those an operator's batch left to refold.
    Replay {
        /// When the act ran.
        acted_at: chrono::DateTime<chrono::Utc>,
    },
}

/// The claims one [`cascade_after_widening`] may touch, all locked.
#[derive(Debug, Clone, Default)]
pub(crate) struct Downstream {
    /// Where the walk starts: the moved claims; in a replay, those of its
    /// starting claims this pass follows.
    roots: Vec<Uuid>,
    /// The claims whose edges the walk derives anew where it has to.
    follow: BTreeSet<Uuid>,
    /// Every claim of the walk: `follow`, what its edges give a BBA, and (a
    /// replay only) `fed`.
    claims: BTreeSet<Uuid>,
    /// A replay only: the other claims a root's edges point at. The act may
    /// have taken a BBA from one without changing its cache (a compound's).
    fed: BTreeSet<Uuid>,
    /// A replay only: the starting claims left to the next pass.
    later: BTreeSet<Uuid>,
    /// A replay only: source and holder of every live edge BBA downstream of
    /// the starting claims, also beyond this pass.
    arcs: BTreeSet<(Uuid, Uuid)>,
    /// Sources of `claims` that another act has yet to follow
    /// (`epigraph_db::repos::admin_cascade::unfollowed_feeders`). The BBAs their
    /// edges give `claims` are derived anew here, from what they show now, so
    /// that no fold counts what they showed other readers. The walk locks no such
    /// source and leaves the rest of its edges to that act. An act fails where it
    /// cannot derive one of them into a claim it moves anew.
    given: BTreeSet<Uuid>,
    /// An operator's batch only: an edge that cannot be derived anew fails it.
    whole: bool,
}

impl Downstream {
    /// `claims`, which the caller has locked, and nothing downstream of them.
    pub(crate) fn only(claims: &[Uuid]) -> Self {
        let all: BTreeSet<Uuid> = claims.iter().copied().collect();
        Self {
            roots: all.iter().copied().collect(),
            follow: all.clone(),
            claims: all,
            ..Self::default()
        }
    }

    /// The claims an operator's batch moved, with the BBAs of `given` derived anew.
    pub(crate) fn of_batch(claims: &[Uuid], given: BTreeSet<Uuid>) -> Self {
        Self {
            given,
            whole: true,
            ..Self::only(claims)
        }
    }

    /// The same, with the BBAs `given` give its claims derived anew.
    pub(crate) fn with_given(&self, given: BTreeSet<Uuid>) -> Self {
        Self {
            given,
            ..self.clone()
        }
    }

    /// Its claims, `moved` among them.
    pub(crate) fn with(&self, moved: &[Uuid]) -> Vec<Uuid> {
        let mut all = self.claims.clone();
        all.extend(moved);
        all.into_iter().collect()
    }

    /// Its claims other than `moved`.
    pub(crate) fn beyond(&self, moved: &[Uuid]) -> Vec<Uuid> {
        let others = self.claims.iter().filter(|c| !moved.contains(c));
        others.copied().collect()
    }
}

/// The share a [`lock_downstream`] is for: its definer's arguments.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShareToLock<'a> {
    pub(crate) claim_ids: &'a [Uuid],
    pub(crate) group_id: Uuid,
    pub(crate) hull: bool,
}

/// Find the claims a widening of `moved` can reach over live edge BBAs, up to
/// [`MAX_ACT_DOWNSTREAM`] of them, and lock them, in id order, then those
/// edges, in id order. An act calls it before its definer, which updates the
/// moved claims' edges.
///
/// The walk takes no lock, so the whole set is known before the first one. A
/// share's definer locks claims this walk does not name (migration 479), so
/// for a `share` both sets are locked together, in one id-ordered statement
/// ([`ClaimRepository::lock_for_share_conn`]); the locks that follow are then
/// held already. A publicize's definer locks its named claims only, which are
/// `moved`.
pub(crate) async fn lock_downstream(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    moved: &[Uuid],
    share: Option<ShareToLock<'_>>,
) -> Result<Downstream, epigraph_db::DbError> {
    let mut found = Downstream::default();
    for id in moved {
        if found.claims.insert(*id) {
            found.roots.push(*id);
        }
    }
    let limit = found.claims.len() + MAX_ACT_DOWNSTREAM;
    let mut edges: BTreeSet<Uuid> = BTreeSet::new();
    let mut frontier = found.roots.clone();
    while !frontier.is_empty() {
        let rows = EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, &frontier).await?;
        frontier.clear();
        for row in rows {
            if !found.claims.contains(&row.holder_id) {
                if found.claims.len() >= limit {
                    // The walk leaves its BBA to the replay.
                    continue;
                }
                found.claims.insert(row.holder_id);
                frontier.push(row.holder_id);
            }
            edges.insert(row.edge_id);
        }
    }
    found.follow.clone_from(&found.claims);
    if let Some(s) = share {
        let claims: Vec<Uuid> = found.claims.iter().copied().collect();
        ClaimRepository::lock_for_share_conn(&mut *conn, s.claim_ids, s.group_id, s.hull, &claims)
            .await?;
    }
    lock_claims_then_edges(&mut *conn, viewer, &found.claims, &edges).await?;
    Ok(found)
}

/// Choose and lock what one pass of a widening act's replay takes, starting
/// from `from` and from the claims downstream whose cache changed since the act
/// at `acted_at`, without following a claim of `walked` again.
///
/// The claims downstream are put in one order, sources before targets
/// ([`sources_first`]), and the pass follows the longest beginning of it that
/// touches at most `limit` claims, at least one claim. So a claim's edges are
/// derived anew only once all its sources are settled, whichever pass that is
/// in, and every pass finishes a starting claim. `also_fed` are claims whose
/// scoped rows the pass brings up to date and nothing else.
async fn lock_replay_pass(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    from: &[Uuid],
    also_fed: BTreeSet<Uuid>,
    walked: &HashSet<Uuid>,
    acted_at: chrono::DateTime<chrono::Utc>,
    limit: usize,
) -> Result<Downstream, epigraph_db::DbError> {
    let mut found = Downstream::default();
    // An act that reached a claim changed its cache, and may have left no BBA
    // behind to show the way (a source with nothing to give).
    let mut roots: HashSet<Uuid> = from.iter().copied().collect();
    let mut frontier: Vec<Uuid> = roots.iter().copied().collect();
    while !frontier.is_empty() {
        let reached =
            EdgeRepository::targets_with_refold_since(&mut *conn, viewer, &frontier, acted_at)
                .await?;
        frontier.clear();
        for (target, relationship, refolded) in reached {
            if refolded
                && carries_belief(&relationship)
                && !walked.contains(&target)
                && roots.insert(target)
            {
                frontier.push(target);
            }
        }
    }

    let mut downstream: BTreeSet<Uuid> = roots.iter().copied().collect();
    let mut edges_from: HashMap<Uuid, Vec<(Uuid, Uuid)>> = HashMap::new();
    let mut frontier: Vec<Uuid> = roots.iter().copied().collect();
    while !frontier.is_empty() {
        let rows = EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, &frontier).await?;
        frontier.clear();
        for row in rows {
            found.arcs.insert((row.source_id, row.holder_id));
            edges_from
                .entry(row.source_id)
                .or_default()
                .push((row.edge_id, row.holder_id));
            if !walked.contains(&row.holder_id) && downstream.insert(row.holder_id) {
                frontier.push(row.holder_id);
            }
        }
    }

    let mut edges: BTreeSet<Uuid> = BTreeSet::new();
    for claim_id in sources_first(&downstream, &roots, &found.arcs) {
        let given = edges_from.remove(&claim_id).unwrap_or_default();
        let more: BTreeSet<Uuid> = given
            .iter()
            .map(|(_, holder)| *holder)
            .chain([claim_id])
            .filter(|c| !found.claims.contains(c))
            .collect();
        if !found.follow.is_empty() && found.claims.len() + more.len() > limit {
            break;
        }
        found.claims.extend(more);
        found.follow.insert(claim_id);
        edges.extend(given.iter().map(|(edge, _)| *edge));
        if roots.remove(&claim_id) {
            found.roots.push(claim_id);
        }
    }
    found.later = roots.into_iter().collect();
    // Compounds an operator's batch named (`also_fed`) are locked whole, not
    // counted into `limit`: their caches stay and only stored rows are rewritten.
    found.fed =
        EdgeRepository::targets_with_refold_since(&mut *conn, viewer, &found.roots, acted_at)
            .await?
            .into_iter()
            .filter(|(target, relationship, refolded)| {
                !refolded && carries_belief(relationship) && !found.follow.contains(target)
            })
            .map(|(target, _, _)| target)
            .chain(also_fed)
            .collect();
    found.claims.extend(&found.fed);
    lock_claims_then_edges(&mut *conn, viewer, &found.claims, &edges).await?;
    // Read once the claims are locked. A move of a source this pass follows
    // itself is no other act's.
    let claims: Vec<Uuid> = found.claims.iter().copied().collect();
    let follow: Vec<Uuid> = found.follow.iter().copied().collect();
    found.given =
        epigraph_db::repos::admin_cascade::unfollowed_feeders_if_defined(conn, &claims, &follow)
            .await?
            .into_iter()
            .map(|(source, _)| source)
            .collect();
    Ok(found)
}

/// Lock `claims` in id order, then `edges` in id order (module doc, "Lock
/// order").
async fn lock_claims_then_edges(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claims: &BTreeSet<Uuid>,
    edges: &BTreeSet<Uuid>,
) -> Result<(), epigraph_db::DbError> {
    let claims: Vec<Uuid> = claims.iter().copied().collect();
    lock_holders(&mut *conn, viewer, &claims).await?;
    for edge_id in edges {
        EdgeRepository::lock_in_force(&mut *conn, *edge_id).await?;
    }
    Ok(())
}

/// Whether an edge of this relationship gives its target a BBA.
fn carries_belief(relationship: &str) -> bool {
    !matches!(
        crate::sheaf::restriction_kind_with_profile(
            relationship,
            &crate::sheaf::RestrictionProfile::scientific()
        ),
        crate::sheaf::RestrictionKind::Neutral
    )
}

/// What [`cascade_after_widening`] did.
#[derive(Debug, Default)]
pub(crate) struct Widened {
    /// The repair, as every cascade reports one.
    pub(crate) report: CascadeReport,
    /// For each moved claim an act refolded: whether `truth_value` takes the
    /// cached value
    /// ([`crate::edge_factor::recompute_widened_claim_cached_belief`]).
    pub(crate) refolded: HashMap<Uuid, bool>,
    /// The claims refolded.
    settled: BTreeSet<Uuid>,
    /// Each claim's interval before this walk changed it.
    before: HashMap<Uuid, Option<EdgeSourceInterval>>,
    /// Deleted BBAs whose edge is not re-derived yet, by source then edge and
    /// holder.
    emptied: BTreeMap<(Uuid, Uuid, Uuid), SourcedEdgeBba>,
    /// Edges this session cannot repair: left as they are.
    refused: HashSet<Uuid>,
    /// A replay only: the compounds whose cache was a fold of what they held
    /// each time a BBA to replace had gone. Where a compound has several
    /// sources, a later one can go when an earlier one's BBA is derived anew
    /// already; the cache that lacks both is then no such fold, and is judged.
    without: HashSet<Uuid>,
    /// The claims whose edges were emptied, to be derived anew.
    drained: BTreeSet<Uuid>,
    /// Sources of a BBA to replace that was left on a claim outside
    /// [`Downstream`].
    left_outside: BTreeSet<Uuid>,
}

/// Replace the BBAs derived from the values `moved` had before a widening act
/// and refold the claims that held them, down the chain (module doc, "After a
/// widening act"). `reach` is what [`lock_downstream`] locked. An act's moved
/// claims are refolded here for their new audience, each once its own sources
/// are.
///
/// # Errors
/// Unlike the other cascades: the text of a failure that would leave a claim
/// without a BBA it should hold, or on an old value. The caller must roll
/// back. It names no claim but a moved one. In an act, an edge the caller
/// cannot repair is no error: it is left whole, for the replay, unless it is one
/// of [`Downstream::given`] into a moved claim.
pub(crate) async fn cascade_after_widening(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    moved: &[Uuid],
    reach: &Downstream,
    walk: WideningWalk,
) -> Result<Widened, String> {
    let mut done = Widened::default();
    let acting: HashSet<Uuid> = moved.iter().copied().collect();
    if matches!(walk, WideningWalk::Replay { .. }) {
        for id in &acting {
            let interval = interval_of(&mut *conn, viewer, *id).await?;
            done.before.insert(*id, interval);
        }
        done.settled.extend(&acting);
    }
    let mut follow = reach.follow.clone();
    follow.extend(&reach.given);
    follow.extend(acting.iter().copied());
    let sources: Vec<Uuid> = follow.iter().copied().collect();
    let graph = EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, &sources)
        .await
        .map_err(|e| downstream_failed("read the edge BBAs", &e.to_string()))?;
    if graph.is_empty() {
        for id in moved {
            refold_moved_claim(&mut *conn, viewer, *id, &mut done).await?;
        }
        done.report.targets = done.settled.iter().copied().collect();
        done.report.recomputed.clone_from(&done.report.targets);
        return Ok(done);
    }
    let frame_id = ensure_binary_frame(&mut *conn, viewer).await?;

    // 1. Every BBA of an old value goes, before anything is derived anew.
    let mut frontier = match walk {
        WideningWalk::Act => moved.to_vec(),
        WideningWalk::Replay { .. } => reach.roots.clone(),
    };
    frontier.extend(&reach.given);
    done.drained.extend(&frontier);
    while !frontier.is_empty() {
        let holders =
            empty_edges_of(&mut *conn, viewer, frame_id, &frontier, reach, &mut done).await?;
        if matches!(walk, WideningWalk::Replay { .. }) {
            note_caches_without(&mut *conn, viewer, &holders, &mut done).await?;
        }
        frontier.clear();
        for holder in holders {
            // The moved claims are refolded in step 2, for the new audience, and
            // their edges are emptied already.
            if acting.contains(&holder) {
                continue;
            }
            settle(&mut *conn, viewer, frame_id, holder, &mut done).await?;
            if follow.contains(&holder)
                && changed(&mut *conn, viewer, holder, &done).await?
                && done.drained.insert(holder)
            {
                frontier.push(holder);
            }
        }
    }

    // 2. Sources before targets: refold a claim, then derive its edges anew.
    let arcs: BTreeSet<(Uuid, Uuid)> = graph.iter().map(|r| (r.source_id, r.holder_id)).collect();
    let first: HashSet<Uuid> = acting.iter().chain(&reach.roots).copied().collect();
    let mut due: BTreeSet<Uuid> = BTreeSet::new();
    for claim_id in sources_first(&follow, &first, &arcs) {
        let refold = if acting.contains(&claim_id) {
            due.remove(&claim_id);
            refold_moved_claim(&mut *conn, viewer, claim_id, &mut done).await?;
            true
        } else if due.remove(&claim_id) {
            settle_rederived(&mut *conn, viewer, frame_id, claim_id, walk, &mut done).await?;
            true
        } else {
            false
        };
        if refold && changed(&mut *conn, viewer, claim_id, &done).await? {
            done.drained.insert(claim_id);
            let holders =
                empty_edges_of(&mut *conn, viewer, frame_id, &[claim_id], reach, &mut done).await?;
            if matches!(walk, WideningWalk::Replay { .. }) {
                note_caches_without(&mut *conn, viewer, &holders, &mut done).await?;
            }
            due.extend(holders);
        }
        due.extend(rederive_edges_of(&mut *conn, viewer, frame_id, claim_id, &mut done).await?);
    }
    // A claim that closes a cycle received its BBA after its turn, and one the
    // walk does not follow has none.
    for claim_id in due {
        if acting.contains(&claim_id) {
            refold_moved_claim(&mut *conn, viewer, claim_id, &mut done).await?;
        } else {
            settle_rederived(&mut *conn, viewer, frame_id, claim_id, walk, &mut done).await?;
        }
    }

    match walk {
        // What is left whole here is the replay's. A deadlock is the act's.
        WideningWalk::Act => {
            if let Some(e) = done.report.errors.iter().find(|e| is_deadlock(e)) {
                return Err(downstream_failed("repair the claims downstream", e));
            }
            let may_not_stay = |edge: &Uuid| {
                reach.whole
                    || graph.iter().any(|r| {
                        r.edge_id == *edge
                            && reach.given.contains(&r.source_id)
                            && acting.contains(&r.holder_id)
                    })
            };
            if done.refused.iter().any(may_not_stay) {
                return Err(downstream_failed(
                    "derive the edges into a moved claim anew",
                    &done.report.errors.join("; "),
                ));
            }
        }
        WideningWalk::Replay { .. } => {
            if !done.report.errors.is_empty() {
                return Err(done.report.errors.join("; "));
            }
        }
    }
    done.report.targets = done.settled.iter().copied().collect();
    done.report.recomputed.clone_from(&done.report.targets);
    Ok(done)
}

/// One pass of [`replay_widening`].
#[derive(Debug, Default)]
pub(crate) struct ReplayPass {
    /// What it repaired.
    pub(crate) report: CascadeReport,
    /// The claims whose edges are still to be derived anew. None: the repair
    /// is finished.
    pub(crate) next: Vec<Uuid>,
    /// The claims `next` leads back to whose edges are derived anew already.
    pub(crate) walked: Vec<Uuid>,
    /// Whether it changed the cached belief of a claim.
    pub(crate) changed: bool,
    /// Those of `next` an operator's batch left to refold.
    pub(crate) refold: Vec<Uuid>,
}

/// Repeat widening act `event_id`'s walk for what it left (module doc, "After
/// a widening act"), in the caller's transaction on the maintenance
/// connection, then bring the scoped rows of the claims it concerns up to
/// date. One pass over at most `limit` claims ([`MAX_REPLAY_DOWNSTREAM`]),
/// from where `so_far` left off.
///
/// An operator's batch leaves the refold of the claims it concerns to this too
/// (`visibility_act`, "The operator commands"); of those, and of the claims
/// downstream, `truth_value` follows where it showed the cache.
///
/// # Errors
/// [`epigraph_db::DbError`], a state refusal when no such act is recorded; the
/// caller rolls back.
pub(crate) async fn replay_widening(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    event_id: Uuid,
    so_far: &epigraph_db::repos::admin_cascade::WideningProgress,
    limit: usize,
) -> Result<ReplayPass, epigraph_db::DbError> {
    let failed = |reason: String| epigraph_db::DbError::InvalidData { reason };
    let Some((mut moved, acted_at)) =
        epigraph_db::repos::admin_cascade::widening_act(&mut *conn, event_id).await?
    else {
        return Err(epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::State,
            message: format!("no widening act {event_id} is recorded"),
        });
    };
    // A plan's revert leaves a claim nobody changed while the plan held it as it
    // is, with what it gives; only scoped rows written while it was held back
    // from a claim of another batch lack it (`visibility_act`, "The revert of a
    // privatization plan").
    let plan = epigraph_db::repos::admin_cascade::reverted_plan(&mut *conn, event_id).await?;
    let mut also_fed = BTreeSet::new();
    if let Some(plan_id) = plan {
        let unchanged =
            epigraph_db::repos::admin_cascade::unchanged_while_held(&mut *conn, plan_id, &moved)
                .await?;
        moved.retain(|c| !unchanged.contains(c));
        if so_far.next.is_empty() {
            let given =
                EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, &unchanged).await?;
            also_fed.extend(given.into_iter().map(|r| r.holder_id));
        }
    }
    let operator =
        epigraph_db::repos::admin_cascade::is_operator_move(&mut *conn, event_id).await?;
    also_fed.extend(&so_far.rescope);
    let from = if so_far.next.is_empty() {
        &moved
    } else {
        &so_far.next
    };
    let walked: HashSet<Uuid> = so_far.walked.iter().copied().collect();
    let reach =
        lock_replay_pass(&mut *conn, viewer, from, also_fed, &walked, acted_at, limit).await?;
    let shown = match plan {
        Some(plan_id) => {
            epigraph_db::repos::admin_cascade::reverted_and_showing_their_cache(
                &mut *conn,
                plan_id,
                &reach.beyond(&[]),
            )
            .await?
        }
        None if operator => epigraph_db::repos::admin_cascade::showing_their_cache(
            &mut *conn,
            &reach.beyond(&[]),
            &so_far.shown,
        )
        .await?
        .into_iter()
        .map(|(id, _)| id)
        .collect(),
        None => Vec::new(),
    };
    let (refold, refold_later): (Vec<Uuid>, Vec<Uuid>) =
        (so_far.refold.iter().copied()).partition(|c| reach.roots.contains(c));
    let walk = WideningWalk::Replay { acted_at };
    let done = cascade_after_widening(&mut *conn, viewer, &refold, &reach, walk)
        .await
        .map_err(failed)?;
    let mut now_other: BTreeSet<Uuid> = BTreeSet::new();
    for claim_id in &done.settled {
        if changed(&mut *conn, viewer, *claim_id, &done)
            .await
            .map_err(failed)?
        {
            now_other.insert(*claim_id);
        }
    }
    for claim_id in shown.into_iter().filter(|c| done.settled.contains(c)) {
        ClaimRepository::mirror_refolded_cache_into_truth_conn(&mut *conn, viewer, claim_id)
            .await?;
    }
    let (next, walked) = left_to_walk(&reach, &done, &now_other, walked);
    // What else is stored from the BBAs of the claims refolded here or since
    // the act, or fed by one of those: it goes, as the act's definer does for a
    // moved claim, and a scoped fold is written again where there is something
    // to fold. (A moved claim not refolded here has the rows the act wrote.)
    let mut concerned = done.settled;
    concerned.extend((reach.roots.iter().chain(&reach.fed)).filter(|id| !moved.contains(id)));
    let mut stored: Vec<(Uuid, Vec<crate::scoped_belief::ScopeKey>)> = Vec::new();
    for claim_id in concerned {
        let keys = ScopedBeliefRepository::list_for_claim(&mut *conn, viewer, claim_id)
            .await?
            .into_iter()
            .map(|r| (r.frame_id, r.scope_type, r.scope_id))
            .collect();
        stored.push((claim_id, keys));
    }
    crate::scoped_belief::lock_community_scopes(
        &mut *conn,
        stored.iter().flat_map(|(_, keys)| keys),
    )
    .await?;
    for (claim_id, keys) in stored {
        ScopedBeliefRepository::delete_folds_of_claim(&mut *conn, claim_id).await?;
        DivergenceRepository::delete_for_claim(&mut *conn, claim_id).await?;
        crate::scoped_belief::refresh_scoped_beliefs(&mut *conn, viewer, claim_id, &keys)
            .await
            .map_err(failed)?;
    }
    Ok(ReplayPass {
        report: done.report,
        next,
        walked,
        changed: !now_other.is_empty(),
        refold: refold_later,
    })
}

/// What a pass leaves to the next one: the claims to start from, and the
/// claims walked already that those lead back to.
///
/// To start from: the starting claims the pass did not get to, the claims it
/// changed (`now_other`) and does not follow, and the sources of a BBA it found on a claim it
/// had not locked (an edge wired meanwhile). A claim walked before is none of
/// the first two, so each claim starts a pass once and the repair ends; what a
/// cycle still gives such a claim is refolded and not followed (module doc,
/// "How it ends").
fn left_to_walk(
    reach: &Downstream,
    done: &Widened,
    now_other: &BTreeSet<Uuid>,
    mut walked: HashSet<Uuid>,
) -> (Vec<Uuid>, Vec<Uuid>) {
    walked.extend(done.drained.iter().filter(|c| !reach.given.contains(c)));
    let mut next = reach.later.clone();
    next.extend(
        now_other
            .iter()
            .filter(|c| !reach.follow.contains(c) && !walked.contains(c)),
    );
    next.extend(&done.left_outside);
    walked.retain(|c| !next.contains(c));
    // Past a walked claim nothing is followed, so the others can go.
    let mut met: BTreeSet<Uuid> = BTreeSet::new();
    let mut seen = next.clone();
    let mut frontier: Vec<Uuid> = next.iter().copied().collect();
    while let Some(source) = frontier.pop() {
        for (_, holder) in reach
            .arcs
            .range((source, Uuid::nil())..=(source, Uuid::max()))
        {
            if walked.contains(holder) {
                met.insert(*holder);
            } else if seen.insert(*holder) {
                frontier.push(*holder);
            }
        }
    }
    (next.into_iter().collect(), met.into_iter().collect())
}

/// The text of a failure downstream of a widening act. The act's caller may
/// not know the claim it happened on, so it names none; a deadlock keeps the
/// words the act turns into a retry, and a lock wait that ran out those the
/// replay turns into a wait for the row's holder.
fn downstream_failed(step: &str, detail: &str) -> String {
    tracing::warn!("widening cascade: {step}: {detail}");
    let why = if is_deadlock(detail) {
        "deadlock detected"
    } else if detail.contains(crate::admin_cascade::LOCK_WAIT_RAN_OUT) {
        crate::admin_cascade::LOCK_WAIT_RAN_OUT
    } else {
        "the detail is in the server log"
    };
    format!("{step}: {why}")
}

fn is_deadlock(message: &str) -> bool {
    message.contains("deadlock detected")
}

/// `claims`, every source before the claims its edge BBAs sit on; `arcs` are
/// the pairs of the two. A cycle comes after what leads into it and before what
/// it leads to, and starts with a claim of `first` where it holds one.
fn sources_first(
    claims: &BTreeSet<Uuid>,
    first: &HashSet<Uuid>,
    arcs: &BTreeSet<(Uuid, Uuid)>,
) -> Vec<Uuid> {
    let fed_by = |source: Uuid| {
        arcs.range((source, Uuid::nil())..=(source, Uuid::max()))
            .map(|(_, holder)| *holder)
            .filter(move |holder| *holder != source && claims.contains(holder))
    };
    let mut waiting: HashMap<Uuid, usize> = HashMap::new();
    for holder in claims.iter().flat_map(|c| fed_by(*c)) {
        *waiting.entry(holder).or_default() += 1;
    }
    let mut left = claims.clone();
    let mut ready: BTreeSet<Uuid> = claims
        .iter()
        .filter(|c| !waiting.contains_key(c))
        .copied()
        .collect();
    let mut order = Vec::with_capacity(claims.len());
    while !left.is_empty() {
        let Some(next) = ready.pop_first().or_else(|| {
            // Everything left is in a cycle or behind one. Of the claims that
            // no earlier one of this loop leads to, the last is in a cycle
            // nothing else left leads into.
            let mut led_to: HashSet<Uuid> = HashSet::new();
            let mut start = None;
            let (preferred, others): (Vec<Uuid>, Vec<Uuid>) =
                left.iter().partition(|c| first.contains(c));
            for claim_id in preferred.into_iter().chain(others) {
                if !led_to.insert(claim_id) {
                    continue;
                }
                start = Some(claim_id);
                let mut frontier = vec![claim_id];
                while let Some(source) = frontier.pop() {
                    frontier
                        .extend(fed_by(source).filter(|h| left.contains(h) && led_to.insert(*h)));
                }
            }
            start
        }) else {
            break;
        };
        left.remove(&next);
        order.push(next);
        for holder in fed_by(next) {
            if let Some(n) = waiting.get_mut(&holder) {
                *n -= 1;
                if *n == 0 && left.contains(&holder) {
                    ready.insert(holder);
                }
            }
        }
    }
    order
}

/// Delete the live BBAs the edges of `sources` give, where this session can
/// finish the repair. Returns the holders, in id order.
async fn empty_edges_of(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    sources: &[Uuid],
    reach: &Downstream,
    done: &mut Widened,
) -> Result<BTreeSet<Uuid>, String> {
    let read_failed =
        |e: epigraph_db::DbError| downstream_failed("read the edge BBAs", &e.to_string());
    let mut rows = EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, sources)
        .await
        .map_err(read_failed)?;
    // An edge's rows go together, so it is taken whole or left whole.
    let outside: HashSet<Uuid> = rows
        .iter()
        .filter(|r| !reach.claims.contains(&r.holder_id))
        .map(|r| r.edge_id)
        .collect();
    done.left_outside.extend(
        rows.iter()
            .filter(|r| outside.contains(&r.edge_id) && !reach.given.contains(&r.source_id))
            .map(|r| r.source_id),
    );
    rows.retain(|r| !outside.contains(&r.edge_id) && !done.refused.contains(&r.edge_id));
    let mut holders = BTreeSet::new();
    if rows.is_empty() {
        return Ok(holders);
    }
    rows.sort_by_key(|r| (r.edge_id, r.holder_id));
    for row in &rows {
        if let Entry::Vacant(unread) = done.before.entry(row.holder_id) {
            unread.insert(interval_of(&mut *conn, viewer, row.holder_id).await?);
        }
    }
    let keyed: Vec<crate::supersede_delta::EdgeKeyedBba> = rows
        .iter()
        .map(|r| crate::supersede_delta::EdgeKeyedBba {
            mass_function_id: r.mass_function_id,
            holder_id: r.holder_id,
            edge_id: r.edge_id,
            source_id: r.source_id,
            relationship: r.relationship.clone(),
            edge_in_force: true,
        })
        .collect();
    invalidate_only(
        &mut *conn,
        viewer,
        frame_id,
        &keyed,
        InertDelete::Widening(&rows),
        &mut HashSet::new(),
        &mut done.report,
    )
    .await;
    let left: HashSet<Uuid> =
        EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, sources)
            .await
            .map_err(read_failed)?
            .into_iter()
            .map(|r| r.mass_function_id)
            .collect();
    for row in rows {
        if left.contains(&row.mass_function_id) {
            done.refused.insert(row.edge_id);
        } else {
            holders.insert(row.holder_id);
            done.emptied
                .insert((row.source_id, row.edge_id, row.holder_id), row);
        }
    }
    Ok(holders)
}

/// Note which compounds among `holders`, whose BBAs to replace have just been
/// deleted, have a cache that is a fold of what is left ([`Widened::without`]).
/// A compound that loses another one is asked again: the last answer counts.
async fn note_caches_without(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    holders: &BTreeSet<Uuid>,
    done: &mut Widened,
) -> Result<(), String> {
    for holder in holders {
        if is_compound_target(&mut *conn, *holder).await?
            && crate::edge_factor::cache_is_a_fold(&mut *conn, viewer, *holder)
                .await
                .map_err(|e| downstream_failed("compare a compound's cache", &e))?
        {
            done.without.insert(*holder);
        } else {
            done.without.remove(holder);
        }
    }
    Ok(())
}

/// Derive the emptied edges of `source_id` from its value now. A retired
/// source gives nothing, as in every cascade here. Returns the holders.
async fn rederive_edges_of(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    source_id: Uuid,
    done: &mut Widened,
) -> Result<Vec<Uuid>, String> {
    let keys: Vec<(Uuid, Uuid, Uuid)> = done
        .emptied
        .range((source_id, Uuid::nil(), Uuid::nil())..=(source_id, Uuid::max(), Uuid::max()))
        .map(|(key, _)| *key)
        .collect();
    let mut holders = Vec::with_capacity(keys.len());
    let mut edges = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(row) = done.emptied.remove(&key) {
            holders.push(row.holder_id);
            if row.source_current {
                edges.push((row.edge_id, row.holder_id, row.relationship));
            }
        }
    }
    if edges.is_empty() {
        return Ok(holders);
    }
    // A compound with no cache of its own gives the fold of its BBAs.
    let uncached = !matches!(
        interval_of(&mut *conn, viewer, source_id).await?,
        Some((Some(_), Some(_), _))
    );
    let interval = if uncached && is_compound_target(&mut *conn, source_id).await? {
        compound_source_interval(&mut *conn, viewer, frame_id, source_id)
            .await
            .map_err(|e| downstream_failed("fold a source's BBAs", &e))?
    } else {
        None
    };
    let failures = done.report.errors.len();
    invalidate_and_rewire(
        &mut *conn,
        viewer,
        frame_id,
        source_id,
        interval,
        EdgeRows::Emptied,
        &edges,
        &mut HashSet::new(),
        &mut done.report,
    )
    .await;
    match done.report.errors.get(failures) {
        Some(e) => Err(downstream_failed("derive an edge's BBA anew", e)),
        None => Ok(holders),
    }
}

/// Refold moved claim `claim_id` for its new audience.
async fn refold_moved_claim(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    done: &mut Widened,
) -> Result<(), String> {
    let admissible =
        crate::edge_factor::recompute_widened_claim_cached_belief(&mut *conn, viewer, claim_id)
            .await?;
    *done.refolded.entry(claim_id).or_default() |= admissible;
    Ok(())
}

/// Refold downstream claim `claim_id` ([`settle_target`]).
async fn settle(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    claim_id: Uuid,
    done: &mut Widened,
) -> Result<(), String> {
    settle_target(&mut *conn, viewer, frame_id, claim_id)
        .await
        .map_err(|e| downstream_failed("refold a claim downstream", &e))?;
    done.settled.insert(claim_id);
    Ok(())
}

/// [`settle`] a claim whose incoming edges have their BBAs again. The replay
/// also judges a compound's cache then, as an act does for a compound that
/// moved: evidence added since the act can have folded in a BBA that is
/// replaced now. One that is no fold of what the compound holds is vacated.
/// Only a cache that may have been written since, or for another audience than
/// the compound has now, is judged
/// (`DerivationScopeRepository::cache_may_be_written_since`): any other one
/// holds nothing the act replaces, and stays, as it does in the other cascades.
///
/// Where a recorded move is the only reason to judge, a cache that was a fold
/// of what the compound held without the BBAs replaced here
/// ([`Widened::without`]) stays too: it is one its readers may be served, and it
/// lacks only what an edge gives now, as every compound's cache does until
/// evidence is added. One that may have been written since the act is judged
/// all the same: evidence between two acts can have folded in the BBA of one,
/// and equal the fold that still has the other's.
async fn settle_rederived(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    claim_id: Uuid,
    walk: WideningWalk,
    done: &mut Widened,
) -> Result<(), String> {
    use epigraph_db::repos::derivation_scope::DerivationScopeRepository;
    settle(&mut *conn, viewer, frame_id, claim_id, done).await?;
    let WideningWalk::Replay { acted_at } = walk else {
        return Ok(());
    };
    if !is_compound_target(&mut *conn, claim_id).await? {
        return Ok(());
    }
    let judged = if done.without.contains(&claim_id) {
        DerivationScopeRepository::cache_age_may_be_since(&mut *conn, viewer, claim_id, acted_at)
            .await
    } else {
        DerivationScopeRepository::cache_may_be_written_since(
            &mut *conn, viewer, claim_id, acted_at,
        )
        .await
    }
    .map_err(|e| downstream_failed("read when a compound's cache was written", &e.to_string()))?;
    if judged {
        crate::edge_factor::settle_unrefolded_cache(&mut *conn, viewer, claim_id)
            .await
            .map_err(|e| downstream_failed("settle a compound's cache", &e))?;
    }
    Ok(())
}

/// Refold `claim_id` from the BBAs it holds: on the frame its edge BBAs sit on,
/// else on its cache's owner frame; with nothing to fold, its cache is judged,
/// and vacated unless it is a fold its readers may be served. A compound's
/// cache is kept.
///
/// # Errors
/// A database error, and a cache the database would not let this session bring
/// up to date.
async fn settle_target(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    claim_id: Uuid,
) -> Result<(), String> {
    if is_compound_target(&mut *conn, claim_id).await?
        || refold_on_repair_frames(&mut *conn, viewer, frame_id, claim_id).await?
        || crate::edge_factor::recompute_claim_cached_belief(&mut *conn, viewer, claim_id).await?
    {
        return Ok(());
    }
    crate::edge_factor::settle_unrefolded_cache(&mut *conn, viewer, claim_id)
        .await
        .map(|_| ())
}

/// PROBE whether this session can finish what emptying an edge starts: refold
/// `holder` without the BBA, store one on `row`'s edge again, and refold with
/// it, in a savepoint that is always rolled back.
async fn probe_rederive(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    frame_id: Uuid,
    holder: Uuid,
    row: Option<&SourcedEdgeBba>,
) -> Result<(), String> {
    let mut probe = conn
        .begin()
        .await
        .map_err(|e| format!("savepoint for the re-derive probe: {e}"))?;
    let outcome = async {
        settle_target(&mut probe, viewer, frame_id, holder).await?;
        let Some(row) = row.filter(|r| r.source_current) else {
            return Ok(());
        };
        let signer = ClaimRepository::get_agent_id(&mut *probe, viewer, row.source_id)
            .await
            .map_err(|e| format!("source agent: {e}"))?
            .ok_or("the source has no readable agent")?;
        // Any interval that gives a BBA: whether it can be stored is asked.
        let certain = Some((Some(1.0), Some(1.0), Some(0.0)));
        auto_wire_edge_if_epistemic_with(
            &mut probe,
            viewer,
            /* was_created */ true,
            row.edge_id,
            row.source_id,
            "claim",
            holder,
            "claim",
            &row.relationship,
            signer,
            TargetRefold::Immediate,
            certain,
        )
        .await
        .ok_or("the edge's BBA cannot be stored again")?;
        settle_target(&mut probe, viewer, frame_id, holder).await
    }
    .await;
    probe
        .rollback()
        .await
        .map_err(|e| format!("undo the re-derive probe: {e}"))?;
    outcome
}

async fn interval_of(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<Option<EdgeSourceInterval>, String> {
    ClaimRepository::edge_source_interval(&mut *conn, viewer, claim_id)
        .await
        .map_err(|e| downstream_failed("read a claim's interval", &e.to_string()))
}

/// Whether `claim_id` gives its edges another interval than before this walk.
async fn changed(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    done: &Widened,
) -> Result<bool, String> {
    let Some(before) = done.before.get(&claim_id) else {
        return Ok(false);
    };
    let now = interval_of(&mut *conn, viewer, claim_id).await?;
    let same = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(a), Some(b)) => (a - b).abs() <= 1e-9,
        (a, b) => a.is_none() && b.is_none(),
    };
    Ok(match (before, now) {
        (Some(b), Some(n)) => !(same(b.0, n.0) && same(b.1, n.1) && same(b.2, n.2)),
        (b, n) => b.is_some() != n.is_some(),
    })
}

/// Convenience wrapper: run [`ClaimRepository::mark_duplicate_with_repair`]
/// and its cascade in one call, since every production call site wants both.
///
/// # Errors
/// Propagates only the dedup's own error. Cascade failures are reported inside
/// [`CascadeReport::errors`], never as `Err`.
pub async fn mark_duplicate_with_cascade(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    dup_id: Uuid,
    canonical_id: Uuid,
) -> Result<CascadeReport, epigraph_db::DbError> {
    use epigraph_core::ClaimId;

    let repair = ClaimRepository::mark_duplicate_with_repair_conn(
        &mut *conn,
        ClaimId::from_uuid(dup_id),
        ClaimId::from_uuid(canonical_id),
    )
    .await?;
    Ok(cascade_after_dedup(&mut *conn, viewer, canonical_id, &repair).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two failures that the caller answers by trying again keep their
    /// words; every other detail stays in the log.
    #[test]
    fn a_failure_downstream_keeps_the_words_its_caller_acts_on() {
        for (detail, kept) in [
            ("Query failed: deadlock detected", "deadlock detected"),
            (
                "claim 1: canceling statement due to lock timeout",
                "due to lock timeout",
            ),
            ("claim 1: a value", "the detail is in the server log"),
        ] {
            assert_eq!(
                downstream_failed("refold", detail),
                format!("refold: {kept}")
            );
        }
    }

    /// A cycle whose claims have the lowest ids still comes after the cycle
    /// that leads into it, and starts with its claim of `first`.
    #[test]
    fn a_cycle_comes_after_the_one_that_leads_into_it() {
        let [a, b, c, d] = [3, 4, 1, 2].map(Uuid::from_u128);
        let arcs = BTreeSet::from([(a, b), (b, a), (b, c), (c, d), (d, c)]);
        let claims = BTreeSet::from([a, b, c, d]);
        assert_eq!(sources_first(&claims, &HashSet::new(), &arcs), [a, b, c, d]);
        let first = HashSet::from([b, d]);
        assert_eq!(sources_first(&claims, &first, &arcs), [b, a, d, c]);
    }
}
