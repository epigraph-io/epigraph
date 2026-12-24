//! The semantic-duplicate sweep (backlog e3732d16 / design F4): one page of
//! the corpus, clustered, with the exact restatements collapsed and audited.
//!
//! Moved here from the MCP crate (backlog ac09c8d7, a step of 93e01896) so the
//! operator CLI runs it without depending on the MCP server. The MCP tool of
//! the same name keeps a thin wrapper that converts its parameters into a
//! [`SweepInput`].
//!
//! Retroactive counterpart to the write-side novelty gate (PR #324). The gate
//! stops NEW near-duplicates; this sweeps the corpus that accumulated before
//! it, measured at a 68.4% duplicate rate across 20+ agents.
//!
//! Why that matters for retrieval: when `recall()` returns 10 claims and ~7
//! are restatements of each other, the apparent evidence mass for a handful of
//! underlying facts is inflated — the memory-induced sycophancy failure mode
//! MemSyco-Bench traces 61-62% of post-retrieval errors to.
//!
//! # Dry run is the default
//!
//! The sweep mutates lineage across agents, so `dry_run` defaults to `true`
//! and must be turned off explicitly. Sweeping ~450k claims is many bounded
//! calls by design, each resuming where the last one stopped, which keeps
//! each call's blast radius reviewable: pass [`SweepResponse::next_cursor`]
//! back as [`SweepInput::after`] until it is absent. A sweep that collapses
//! claims takes them out of the listing it pages through. The cursor names the
//! last claim scanned and skips none, whoever retired what in between;
//! [`SweepResponse::next_offset`] is reduced by the claims its own page took
//! out, and can still skip one if another writer retires claims meanwhile.
//!
//! # Where it runs (operator decision D9, batch W12a)
//!
//! The collapse is an administrative act across every writer's rows, so it
//! runs on a maintenance connection, which no request-serving process holds.
//! The MCP tool answers MOVED on a real server; the operator runs the
//! `sweep_semantic_duplicates` CLI (epigraph-cli), which calls [`sweep`].
//! Both callers hand it the [`MaintenanceSession`](epigraph_db::MaintenanceSession)
//! the work runs on; it takes no `Ctx`, because it reaches no server state.
//!
//! # Every collapse is audited as D1 requires
//!
//! Each pair goes through the same two halves as the single-shot
//! `mark_duplicate`: the act (`ClaimRepository::mark_duplicate_act_conn`), then
//! the administrative cascade (`admin_cascade::apply_after_dedup`), which
//! commits its repair together with ONE `cascade.admin_applied` row naming the
//! acting agent (`--acting-agent`) and cause `dedup`. Before W12a the sweep
//! called `retraction_cascade::mark_duplicate_with_cascade` inline and wrote no
//! audit row at all.
//!
//! # No window between the act and its audit trail
//!
//! The act commits BEFORE the cascade runs (they are two transactions: the
//! repair re-verifies the committed act). So the act's transaction also records
//! the pair's pending cascade (`cascade.deferred`, cause `dedup`, the acting
//! agent as trigger) through the same 117 definer the request paths use
//! ([`collapse_pair_act`]). If the process dies between the two halves, the
//! collapsed pair is not lost: the replay timer finds it pending and applies it.
//! The sweep's own apply then answers that row (`replay_of` names it), so a
//! finished pair leaves nothing pending.
//!
//! The replay timer could otherwise pick the fresh row up between the act and
//! the sweep's apply and apply the same pair twice (idempotent, but two applied
//! rows). The sweep therefore applies a pair only while it holds the REPLAY's
//! advisory lock; when a replay run holds it, the pair is left to that timer
//! and reported in [`SweepResponse::left_to_replay`].
//!
//! # An un-mark sticks (backlog 9e9fdef8)
//!
//! An un-mark (`unmark_duplicate`) makes the duplicate current again and
//! retracts the dedup's identity edge; once the claim is re-embedded, the
//! sweep finds the same pair again. A pair joined, in either direction, by a
//! retracted dedup identity edge is one an operator ruled distinct, so the
//! sweep reads those pairs for the page
//! (`ClaimRepository::unmarked_duplicate_pairs_conn`) and:
//!
//! * does not join the pair into one cluster (only that union is skipped;
//!   each claim still clusters with its other neighbours), and
//! * does not forward one of them at the other when a third claim close to
//!   both brings them into one cluster anyway: the un-marked claim is left out
//!   of that cluster, and stays current.
//!
//! Each such pair is counted once in [`SweepResponse::skipped_unmarked`].
//!
//! The sweep remembers only the pair the retracted edge joins directly. A
//! claim that no identity edge joins to the restored claim can still collapse
//! with it:
//!
//! * a third identical claim that is the cluster's survivor: both halves of
//!   the pair are forwarded at IT (no identity edge joins the two, but both
//!   are retired);
//! * the claim the old canonical was later marked onto: nothing links the
//!   restored claim to it, so the two collapse;
//! * the far end of a chain whose every link was un-marked: each un-marked
//!   link is skipped, but the chain's two ends are joined by no edge.
//!
//! Closing these means refusing a whole cluster rather than one pair, which
//! would also leave real restatements uncollapsed; that is left to an operator
//! decision.
//!
//! # Held: a cluster across owner groups or visibilities
//!
//! A collapse moves the duplicate's derived rows into the survivor's tenancy,
//! and which copy's readers keep it is not the sweep's decision. So an exact
//! cluster is held whole, as `epigraph-operator reconcile-hash-agent-duplicates`
//! holds its groups, unless every duplicate has the survivor's owner group and
//! a visibility `collapses_within_tenancy` accepts. It is listed in
//! [`SweepResponse::held_cross_group`], in a dry run too, and never written.
//!
//! The act's transaction checks the pair again ([`PairGuard`], with both
//! claims locked), so a claim shared, narrowed or re-owned after the page was
//! read is not carried across either.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use uuid::Uuid;

use epigraph_core::ClaimId;
use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::repos::maintenance_lock;
use epigraph_db::{ClaimRepository, DuplicateProvenance};
use epigraph_engine::admin_cascade::{
    apply_after_dedup, record_deferral, CascadeCause, CascadeState, CascadeTrigger, ReplayOrigin,
};

/// What one sweep page is asked to do. Every field is optional, with the
/// default [`sweep`] documents; the MCP tool and the CLI each build one from
/// their own parameters.
#[derive(Debug, Clone, Default)]
pub struct SweepInput {
    /// Cosine distance below which two claims pair. Default 0.10, clamped to
    /// `[0, 2]`.
    pub similarity_threshold: Option<f64>,
    /// Restrict the page to claims by these agents. Default: every agent.
    pub agent_scope: Option<Vec<Uuid>>,
    /// Restrict the page to claims carrying ALL these labels.
    pub labels_scope: Option<Vec<String>>,
    /// Report without writing. Anything but `Some(false)` is a dry run.
    pub dry_run: Option<bool>,
    /// Page size. Default 500, clamped to `[1, 2000]`.
    pub limit: Option<i64>,
    /// Resume strictly past this claim: a previous page's
    /// [`SweepResponse::next_cursor`], decoded. Default: from the start.
    pub after: Option<KeysetPosition>,
    /// Page offset. Default 0; a negative offset is 0. Positional, so an
    /// executing sweep should prefer `after` (see the module doc); not to be
    /// combined with it.
    pub offset: Option<i64>,
}

/// The reason on the `cascade.deferred` row the sweep records with each act.
/// It names no row.
pub const SWEEP_DEFERRAL_REASON: &str =
    "recorded by the semantic-duplicate sweep with its act; the sweep applies the \
     administrative cascade next, and the maintenance replay applies it if the sweep did not";

/// The `replay_of.replayed_by` of the applied row with which the sweep answers
/// its own deferral.
pub const SWEEP_REPLAYED_BY: &str = "sweep_semantic_duplicates";

/// Who performs a collapse, for its audit trail: the provenance `tool` its
/// identity edge records, the reason on its `cascade.deferred` row, and the
/// `replay_of.replayed_by` of the applied row that answers that deferral. The
/// sweep's is [`CollapseSpec::SWEEP`]; the operator's id-list verbs name
/// their own (backlog cfc7ee0a, 5ff7a0c9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollapseSpec<'a> {
    /// `DuplicateProvenance::tool` on the identity edge.
    pub tool: &'a str,
    /// The `cascade.deferred` row's reason. It names no row.
    pub deferral_reason: &'a str,
    /// The applied row's `replay_of.replayed_by`.
    pub replayed_by: &'a str,
}

impl CollapseSpec<'static> {
    /// The semantic-duplicate sweep's own spec.
    pub const SWEEP: CollapseSpec<'static> = CollapseSpec {
        tool: "sweep_semantic_duplicates",
        deferral_reason: SWEEP_DEFERRAL_REASON,
        replayed_by: SWEEP_REPLAYED_BY,
    };
}

/// What a caller that chose a pair from an EARLIER read re-checks inside the
/// act's transaction, before the act ([`collapse_pair_act_guarded`]).
///
/// The guard first takes the `(content_hash, agent_id)` dedup lock of both
/// claims (`ClaimRepository::lock_content_hash_agents`, one statement in key
/// order, before any row lock, as every multi-pair writer does), so no
/// writer that takes that lock adds or resolves a row of either pair while
/// the act runs. It then re-reads the pair and skips it, writing nothing,
/// unless: both claims are current; the duplicate has no `supersedes`; the
/// two have the same content hash, the same owner group and the same
/// visibility (a collapse moves the duplicate's derived rows into the
/// survivor's tenancy, which an id-list verb never decides); with
/// [`Self::same_agent`], the same agent; and no retracted dedup identity edge
/// joins them in either direction (an un-mark ruled them distinct, and an
/// un-mark sticks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PairGuard {
    /// Also require the two claims to have the same `agent_id`.
    pub same_agent: bool,
    /// Accept a public duplicate of a non-public survivor of the same owner
    /// group, which the visibility check would otherwise skip.
    pub public_onto_non_public: bool,
}

/// Whether a duplicate may be collapsed onto a survivor by the sweep, from
/// each one's `(visibility, owner group)`: the same owner group, and the same
/// visibility or a public duplicate (module doc, "Held"). The act's
/// [`PairGuard`] asks the same in SQL.
fn collapses_within_tenancy(dup: &(String, Uuid), survivor: &(String, Uuid)) -> bool {
    dup.1 == survivor.1 && (dup.0 == survivor.0 || dup.0 == "public")
}

/// The act half of one collapse, in ONE transaction on `conn`: retire `dup` and
/// forward it at `survivor` (`ClaimRepository::mark_duplicate_act_conn`), and
/// record the pair's pending administrative cascade (`cascade.deferred`, cause
/// `dedup`, trigger `acting_agent`) through 117's deferral definer. Both commit
/// or neither does, so a collapse can never exist without a pending or applied
/// cascade row to answer for it.
///
/// Returns the trigger and the deferral row's id; the caller's
/// [`apply_after_dedup`] answers that row by naming it in `replay_of`.
///
/// `conn` must be privileged (the maintenance connection): the definer then
/// records the named acting agent, after checking that the act is committed
/// state.
///
/// # Errors
/// The act's refusal or failure, or the definer's; nothing commits.
pub async fn collapse_pair_act(
    conn: &mut sqlx::PgConnection,
    acting_agent: Uuid,
    dup: Uuid,
    survivor: Uuid,
) -> Result<(CascadeTrigger, Uuid), epigraph_db::DbError> {
    match collapse_pair_act_guarded(
        conn,
        acting_agent,
        dup,
        survivor,
        &CollapseSpec::SWEEP,
        None,
    )
    .await?
    {
        ActOutcome::Acted(trigger, deferral) => Ok((trigger, deferral)),
        // Unreachable without a guard; reported as the refusal it would be.
        ActOutcome::Skipped(why) => Err(epigraph_db::DbError::InvalidData { reason: why }),
    }
}

/// What [`collapse_pair_act_guarded`] did.
#[derive(Debug)]
pub enum ActOutcome {
    /// The act and its deferral committed: the trigger and the deferral id.
    Acted(CascadeTrigger, Uuid),
    /// The [`PairGuard`] found the pair changed since the caller read it;
    /// nothing was written. The reason names only the two claims.
    Skipped(String),
}

/// [`collapse_pair_act`] with the caller's [`CollapseSpec`] and, for a pair
/// chosen from an earlier read, a [`PairGuard`] checked inside the act's
/// transaction (`None`: no re-check).
///
/// # Errors
/// As [`collapse_pair_act`]; a guard's read failing is an error too.
pub async fn collapse_pair_act_guarded(
    conn: &mut sqlx::PgConnection,
    acting_agent: Uuid,
    dup: Uuid,
    survivor: Uuid,
    spec: &CollapseSpec<'_>,
    guard: Option<PairGuard>,
) -> Result<ActOutcome, epigraph_db::DbError> {
    use sqlx::Acquire;
    let mut tx = conn.begin().await?;
    if let Some(guard) = guard {
        if let Some(why) = check_pair_guard(&mut tx, dup, survivor, guard).await? {
            tx.rollback().await?;
            return Ok(ActOutcome::Skipped(why));
        }
    }
    // Its own transaction nests as a savepoint inside this one. Every caller
    // collapses exact restatements only (same content hash), so that is the
    // rule its identity edge records.
    let provenance =
        DuplicateProvenance::new(spec.tool, DuplicateProvenance::RULE_EXACT_RESTATEMENT)
            .marked_by(Some(acting_agent));
    // Unsigned (`None`): every caller runs on the maintenance DSN from an
    // operator CLI (a request-serving server refuses it), which holds no
    // entity signer (backlog dae795f8; an open ruling).
    ClaimRepository::mark_duplicate_act_attributed_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(survivor),
        &provenance,
    )
    .await?;
    let trigger = CascadeTrigger::new(
        CascadeCause::Dedup,
        Some(acting_agent),
        None,
        dup,
        Some(survivor),
    );
    let status = record_deferral(&mut *tx, &trigger, spec.deferral_reason).await?;
    let deferral = status
        .audit_event_id
        .ok_or_else(|| epigraph_db::DbError::InvalidData {
            reason: "the deferral definer returned no row id".to_string(),
        })?;
    tx.commit().await?;
    Ok(ActOutcome::Acted(trigger, deferral))
}

/// The [`PairGuard`] re-check, on the act's transaction: `Some(reason)` when
/// the pair must be skipped.
async fn check_pair_guard(
    tx: &mut sqlx::PgConnection,
    dup: Uuid,
    survivor: Uuid,
    guard: PairGuard,
) -> Result<Option<String>, epigraph_db::DbError> {
    // VISIBILITY-EXEMPT: the maintenance connection (every caller's), which
    // bypasses row security; the read decides only whether to act.
    let pairs: Vec<(Vec<u8>, Uuid)> = sqlx::query_as(
        "SELECT content_hash, agent_id FROM claims WHERE id = ANY($1) AND content_hash IS NOT NULL",
    )
    .bind([dup, survivor].as_slice())
    .fetch_all(&mut *tx)
    .await?;
    ClaimRepository::lock_content_hash_agents(&mut *tx, &pairs).await?;
    // Both rows, in id order, until the act commits: the dedup key does not
    // stop a re-own, privatize or share of either claim, and one committing
    // between the read below and the act's own row lock would let the
    // collapse move the duplicate's rows across owner groups. `FOR NO KEY
    // UPDATE` is the dedup source lock's mode
    // (`ClaimRepository::lock_dedup_sources_conn`); the act's later `FOR
    // UPDATE` on the duplicate upgrades this transaction's own lock. The read
    // below is a new statement, so it sees what a waited-for writer committed.
    // Key before rows, as the act already took them.
    // VISIBILITY-EXEMPT: the maintenance connection (asserted privileged by
    // every caller); the lock returns nothing to a caller.
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind([dup, survivor].as_slice())
        .execute(&mut *tx)
        .await?;
    let row: Option<(bool, bool, bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT COALESCE(d.is_current, true) AND COALESCE(s.is_current, true), \
                d.supersedes IS NULL, \
                d.content_hash IS NOT DISTINCT FROM s.content_hash, \
                d.owner_group_id IS NOT DISTINCT FROM s.owner_group_id \
                  AND (d.visibility::text IS NOT DISTINCT FROM s.visibility::text \
                       OR ($5 AND d.visibility::text = 'public')), \
                d.agent_id IS NOT DISTINCT FROM s.agent_id, \
                EXISTS (SELECT 1 FROM edges e \
                         WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
                           AND ((e.source_id = d.id AND e.target_id = s.id) \
                             OR (e.source_id = s.id AND e.target_id = d.id)) \
                           AND e.relationship = $3 AND e.valid_to IS NOT NULL \
                           AND e.properties ? $4) \
           FROM claims d, claims s WHERE d.id = $1 AND s.id = $2",
    )
    .bind(dup)
    .bind(survivor)
    .bind(epigraph_db::DUPLICATE_IDENTITY_RELATIONSHIP)
    .bind(epigraph_db::DUPLICATE_IDENTITY_PROPERTY)
    .bind(guard.public_onto_non_public)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((current, unsuperseded, same_hash, same_tenancy, same_agent, unmarked)) = row else {
        return Ok(Some(format!(
            "{dup} -> {survivor}: a claim no longer exists"
        )));
    };
    let why = if !current {
        "a claim is no longer current"
    } else if !unsuperseded {
        "the duplicate now supersedes another claim"
    } else if !same_hash {
        "the two no longer have the same content hash"
    } else if !same_tenancy {
        "the two are in different owner groups or visibilities"
    } else if guard.same_agent && !same_agent {
        "the two no longer have the same agent"
    } else if unmarked {
        "an un-mark ruled the two distinct (a retracted dedup identity edge joins them)"
    } else {
        return Ok(None);
    };
    Ok(Some(format!("{dup} -> {survivor}: {why}")))
}

/// What [`collapse_pair`] did with one pair. The strings are the sweep's own
/// report lines, each naming the pair as `{dup} -> {survivor}`.
#[derive(Debug, Default)]
pub struct PairCollapse {
    /// The act (and its deferral) committed: the duplicate is retired.
    pub acted: bool,
    /// The `cascade.deferred` row the act recorded.
    pub deferral: Option<Uuid>,
    /// The `cascade.admin_applied` row that answered it, when the cascade
    /// applied.
    pub applied_event: Option<Uuid>,
    /// A replay run held the replay lock, so the pending cascade is left to
    /// that timer (the act stands).
    pub left_to_replay: bool,
    /// The [`PairGuard`] skipped the pair; nothing was written.
    pub skipped: Option<String>,
    /// Every failure, of the act or of the cascade after it.
    pub failures: Vec<String>,
}

/// One whole collapse: the act ([`collapse_pair_act_guarded`]), then, while
/// holding the REPLAY's advisory lock, the administrative cascade
/// ([`apply_after_dedup`]) answering the act's deferral. A pair whose replay
/// lock is held elsewhere is left to the replay timer.
///
/// `viewer` is the maintenance session's bypass viewer (the cascade's admin
/// and caller viewer alike). Never an `Err`: every failure is in
/// [`PairCollapse::failures`].
pub async fn collapse_pair(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    acting_agent: Uuid,
    dup: Uuid,
    survivor: Uuid,
    spec: &CollapseSpec<'_>,
    guard: Option<PairGuard>,
) -> PairCollapse {
    let mut out = PairCollapse::default();
    // The act and its pending cascade row, in one transaction.
    let (mut trigger, deferral) =
        match collapse_pair_act_guarded(&mut *conn, acting_agent, dup, survivor, spec, guard).await
        {
            Ok(ActOutcome::Acted(trigger, deferral)) => (trigger, deferral),
            Ok(ActOutcome::Skipped(why)) => {
                out.skipped = Some(why);
                return out;
            }
            Err(e) => {
                out.failures.push(format!("{dup} -> {survivor}: {e}"));
                return out;
            }
        };
    out.acted = true;
    out.deferral = Some(deferral);
    // Apply only while holding the replay's lock, so a replay run cannot apply
    // the same fresh deferral concurrently.
    match maintenance_lock::try_take(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY).await {
        Ok(true) => {}
        Ok(false) => {
            out.left_to_replay = true;
            return out;
        }
        Err(e) => {
            out.failures.push(format!(
                "{dup} -> {survivor} (cascade): the replay lock could not be \
                 taken ({e}); the pair is pending for the replay"
            ));
            return out;
        }
    }
    // The administrative cascade (D1): repair the edge and derived layers with
    // its audit row, atomically, then re-derive belief. The acting operator is
    // the trigger; the applied row answers the deferral just recorded. The
    // "caller" whose view the report is filtered to is the session's own
    // bypass viewer.
    trigger.replay_of = Some(ReplayOrigin {
        deferred_event_id: deferral,
        replayed_by: spec.replayed_by.to_string(),
    });
    let (status, report) =
        apply_after_dedup(&mut *conn, viewer, viewer, &trigger, dup, survivor).await;
    if let Err(e) = maintenance_lock::release(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY).await {
        // The lock is session-level: it is released when the connection
        // closes, at the latest.
        out.failures.push(format!(
            "{dup} -> {survivor} (cascade): the replay lock was not released ({e})"
        ));
    }
    match status.status {
        CascadeState::Applied => out.applied_event = status.audit_event_id,
        CascadeState::Failed | CascadeState::Deferred | CascadeState::Obsolete => {
            out.failures.push(format!(
                "{dup} -> {survivor} (cascade): {}",
                status.reason.unwrap_or_default()
            ))
        }
    }
    for err in report.errors {
        out.failures
            .push(format!("{dup} -> {survivor} (belief cascade): {err}"));
    }
    out
}

/// The order-free key of the pair `a`, `b`: `(least, greatest)`, the shape
/// `ClaimRepository::unmarked_duplicate_pairs_conn` returns.
fn pair_key(a: Uuid, b: Uuid) -> (Uuid, Uuid) {
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Disjoint-set over claim ids, so A~B and B~C land in one cluster even when
/// A and C were never directly compared.
struct UnionFind {
    parent: HashMap<Uuid, Uuid>,
}

impl UnionFind {
    fn new() -> Self {
        Self {
            parent: HashMap::new(),
        }
    }
    fn find(&mut self, x: Uuid) -> Uuid {
        let p = *self.parent.entry(x).or_insert(x);
        if p == x {
            return x;
        }
        let root = self.find(p);
        self.parent.insert(x, root);
        root
    }
    fn union(&mut self, a: Uuid, b: Uuid) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent.insert(ra, rb);
        }
    }
}

/// One exact-restatement cluster or merge candidate the sweep found.
#[derive(Debug, Serialize)]
pub struct ClusterOut {
    /// The claim every duplicate is forwarded at.
    pub survivor: String,
    /// The claims collapsed onto the survivor (or proposed for consolidation).
    pub duplicates: Vec<String>,
    /// The largest embedding distance between the survivor and a duplicate.
    pub max_distance: f64,
    /// `true` when every member shares the survivor's content hash — an exact
    /// restatement set, safe to collapse with `mark_duplicate`. `false` means
    /// the members differ in wording, so collapsing would DISCARD text: those
    /// are surfaced as merge candidates for `consolidate_claims` instead.
    pub exact: bool,
}

/// What one sweep page found and did.
#[derive(Debug, Serialize)]
pub struct SweepResponse {
    /// Whether this was a dry run (nothing written).
    pub dry_run: bool,
    /// Claims enumerated on this page.
    pub scanned: usize,
    /// Exact-restatement clusters — acted on when `dry_run=false`.
    pub clusters: Vec<ClusterOut>,
    /// Exact-restatement clusters across owner groups or visibilities: held,
    /// never written (module doc, "Held"). An operator decides which copy
    /// stays.
    pub held_cross_group: Vec<ClusterOut>,
    /// Near-but-not-identical clusters. Never auto-collapsed: an agent should
    /// synthesize these through `consolidate_claims` so no wording is lost.
    pub merge_candidates: Vec<ClusterOut>,
    /// Pairs whose collapse (the act) committed.
    pub pairs_marked: u64,
    /// Distinct pairs the sweep found but did not collapse one onto the
    /// other, because an un-mark ruled them distinct (a retracted dedup
    /// identity edge joins them). Counted in a dry run too.
    pub skipped_unmarked: u64,
    /// The `cascade.admin_applied` rows written, one per pair whose
    /// administrative cascade committed.
    pub audit_event_ids: Vec<Uuid>,
    /// Pairs whose act committed (with its `cascade.deferred` row) while a
    /// replay run held the replay lock: the sweep did not apply their cascade,
    /// and that timer applies it. Counted in `pairs_marked`; not failures.
    pub left_to_replay: Vec<String>,
    /// Per-pair problems, in three classes that are **not** complementary with
    /// `pairs_marked`:
    ///
    /// * `"<dup> -> <survivor>: <err>"` — the act itself failed, or found the
    ///   pair changed since the page was read (and wrote nothing, its deferral
    ///   row included). The pair is not counted in
    ///   `pairs_marked`.
    /// * `"<dup> -> <survivor> (cascade): <reason>"` — the act committed and
    ///   **is** counted, but the administrative repair failed and rolled back
    ///   (its `cascade.deferred` and `cascade.admin_failed` rows make it
    ///   replayable).
    /// * `"<dup> -> <survivor> (belief cascade): <err>"` — the repair
    ///   committed, but the downstream belief re-derivation hit a non-fatal
    ///   error for one claim.
    pub failures: Vec<String>,
    /// The cursor to pass as `after` on the next call to continue the sweep.
    /// `None` when the page was not full: the listing ends here.
    pub next_cursor: Option<String>,
    /// Offset to pass on the next call to continue a sweep that pages by
    /// `offset`: `offset` plus the claims scanned, less those this page retired
    /// at or before its last claim (they left the enumeration, so every later
    /// claim moved up by one for each). It accounts for this page's own
    /// collapses only; the cursor also holds against another writer's. `None`
    /// when the run resumed from a cursor.
    pub next_offset: Option<i64>,
}

/// One page of the sweep, on `session`'s connection: find clusters, and when
/// `input.dry_run` is `Some(false)`, collapse the exact-restatement pairs,
/// each through the act and the audited administrative cascade, attributed to
/// `acting_agent` with cause `dedup`.
///
/// Every statement, reads and the collapse alike, runs on `session`'s
/// connection, which must bypass RLS: only a connection that sees every tenant
/// finds every pair, the ones it holds included. No
/// server pool is named here (the MCP crate's
/// `tests/maintenance_tools_spend_only_the_session.rs` holds that).
///
/// # Errors
/// `DbError::InvalidData` when both `after` and a positive `offset` are given;
/// otherwise a read failure before the first collapse (enumeration,
/// neighbours, hashes). Per-pair write failures, and a failed count of the
/// claims the page retired (`next_offset` then takes every one as passed, so
/// the next page may re-read some claims and skips none), are reported in
/// [`SweepResponse::failures`], never as an `Err`.
pub async fn sweep(
    session: &mut epigraph_db::MaintenanceSession<'_>,
    input: &SweepInput,
    acting_agent: Uuid,
) -> Result<SweepResponse, epigraph_db::DbError> {
    let (conn, viewer) = session.split();
    let threshold = input.similarity_threshold.unwrap_or(0.10).clamp(0.0, 2.0);
    let limit = input.limit.unwrap_or(500).clamp(1, 2000);
    let offset = input.offset.unwrap_or(0).max(0);
    let dry_run = input.dry_run.unwrap_or(true);
    if input.after.is_some() && offset > 0 {
        return Err(epigraph_db::DbError::InvalidData {
            reason: "pass either a cursor (`after`) or an `offset`, not both".to_string(),
        });
    }

    let candidates = ClaimRepository::enumerate_current_embedded(
        &mut *conn,
        viewer,
        input.agent_scope.as_deref(),
        input.labels_scope.as_deref(),
        input.after,
        offset,
        limit,
    )
    .await?;
    let next_cursor = candidates
        .last()
        .filter(|_| candidates.len() as i64 >= limit)
        .map(|c| {
            KeysetPosition {
                created_at: c.created_at,
                id: c.id,
            }
            .encode()
        });

    // Pair discovery: per-claim ANN top-5, keeping pairs under the threshold.
    let mut meta: HashMap<Uuid, (f64, chrono::DateTime<chrono::Utc>)> = HashMap::new();
    let mut pair_distance: HashMap<(Uuid, Uuid), f64> = HashMap::new();

    for c in &candidates {
        meta.insert(c.id, (c.truth_value, c.created_at));
        let neighbors =
            ClaimRepository::nearest_neighbors_of_claim(&mut *conn, viewer, c.id, 5).await?;
        for n in neighbors {
            if n.distance >= threshold {
                continue;
            }
            meta.entry(n.claim_id)
                .or_insert((n.truth_value, n.created_at));
            pair_distance.insert(pair_key(c.id, n.claim_id), n.distance);
        }
    }

    // The pairs an un-mark ruled distinct, among every claim the page
    // reached (its own and their neighbours), in one read.
    let all_ids: Vec<Uuid> = meta.keys().copied().collect();
    let unmarked =
        ClaimRepository::unmarked_duplicate_pairs_conn(&mut *conn, viewer, &all_ids).await?;
    let mut skipped: HashSet<(Uuid, Uuid)> = HashSet::new();

    // Cluster: union every pair but the un-marked ones, so neither side of
    // such a pair is joined to the other through it.
    let mut uf = UnionFind::new();
    for &(a, b) in pair_distance.keys() {
        if unmarked.contains(&(a, b)) {
            skipped.insert((a, b));
            continue;
        }
        uf.union(a, b);
    }

    // Group by root.
    let members: Vec<Uuid> = meta.keys().copied().collect();
    let mut clusters: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for m in members {
        let root = uf.find(m);
        clusters.entry(root).or_default().push(m);
    }

    let hashes = ClaimRepository::content_hashes_for(&mut *conn, viewer, &all_ids).await?;
    let tenancies: HashMap<Uuid, (String, Uuid)> =
        ClaimRepository::tenancy_of_conn(&mut *conn, viewer, &all_ids)
            .await?
            .into_iter()
            .map(|(id, visibility, owner)| (id, (visibility, owner)))
            .collect();

    let mut exact_clusters: Vec<(Uuid, Vec<Uuid>, f64)> = Vec::new();
    let mut held_clusters: Vec<(Uuid, Vec<Uuid>, f64)> = Vec::new();
    let mut near_clusters: Vec<(Uuid, Vec<Uuid>, f64)> = Vec::new();

    for (_root, mut group) in clusters {
        if group.len() < 2 {
            continue;
        }
        // Survivor: highest truth_value, ties broken by earliest created_at
        // (the original statement outlives its restatements).
        group.sort_by(|a, b| {
            let (ta, ca) = meta[a];
            let (tb, cb) = meta[b];
            tb.total_cmp(&ta).then(ca.cmp(&cb)).then(a.cmp(b))
        });
        let survivor = group[0];
        // A claim un-marked from the survivor is not forwarded at it, even
        // when a third claim brought the two into one cluster: it stays out
        // of this cluster, and current.
        let duplicates: Vec<Uuid> = group[1..]
            .iter()
            .copied()
            .filter(|d| {
                let key = pair_key(survivor, *d);
                if unmarked.contains(&key) {
                    skipped.insert(key);
                    false
                } else {
                    true
                }
            })
            .collect();
        if duplicates.is_empty() {
            continue;
        }

        let max_distance = duplicates
            .iter()
            .filter_map(|d| pair_distance.get(&pair_key(survivor, *d)).copied())
            .fold(0.0_f64, f64::max);

        let survivor_hash = hashes.get(&survivor);
        let all_exact = duplicates
            .iter()
            .all(|d| hashes.contains_key(d) && hashes.get(d) == survivor_hash);

        if !all_exact {
            near_clusters.push((survivor, duplicates, max_distance));
            continue;
        }
        let one_tenancy = tenancies.get(&survivor).is_some_and(|s| {
            duplicates.iter().all(|d| {
                tenancies
                    .get(d)
                    .is_some_and(|d| collapses_within_tenancy(d, s))
            })
        });
        if one_tenancy {
            exact_clusters.push((survivor, duplicates, max_distance));
        } else {
            held_clusters.push((survivor, duplicates, max_distance));
        }
    }

    // Execute: only exact-restatement clusters within one tenancy are
    // collapsed automatically.
    // Each pair is its own act and its own administrative transaction, so one
    // edge collision cannot roll back the whole sweep; failures are collected
    // and returned, never fatal.
    let mut pairs_marked = 0_u64;
    let mut audit_event_ids: Vec<Uuid> = Vec::new();
    let mut left_to_replay: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut retired: Vec<Uuid> = Vec::new();
    if !dry_run {
        for (survivor, duplicates, _) in &exact_clusters {
            for dup in duplicates {
                // The act, then the administrative cascade under the replay's
                // lock (`collapse_pair`), with the sweep's own audit strings.
                let r = collapse_pair(
                    &mut *conn,
                    viewer,
                    acting_agent,
                    *dup,
                    *survivor,
                    &CollapseSpec::SWEEP,
                    Some(PairGuard {
                        same_agent: false,
                        public_onto_non_public: true,
                    }),
                )
                .await;
                failures.extend(r.skipped);
                if r.acted {
                    pairs_marked += 1;
                    retired.push(*dup);
                }
                if r.left_to_replay {
                    left_to_replay.push(format!("{dup} -> {survivor}"));
                }
                audit_event_ids.extend(r.applied_event);
                failures.extend(r.failures);
            }
        }
    }

    // A retired claim leaves the enumeration `next_offset` indexes, so each one
    // the walk had already passed moves the next page's start back by one.
    let mut next_offset = offset + candidates.len() as i64;
    // A page that resumed from a cursor offers no offset, so it counts nothing.
    let counted = input.after.is_none() && !retired.is_empty();
    if let (true, Some(last)) = (counted, candidates.last()) {
        match ClaimRepository::count_retired_through(
            &mut *conn,
            viewer,
            input.agent_scope.as_deref(),
            input.labels_scope.as_deref(),
            &retired,
            last,
        )
        .await
        {
            Ok(n) => next_offset -= n,
            Err(e) => {
                next_offset -= retired.len() as i64;
                failures.push(format!(
                    "next_offset: the claims this page retired could not be counted ({e}); \
                     every one is taken as passed, so the next page may re-read some claims"
                ));
            }
        }
    }

    let to_out = |v: Vec<(Uuid, Vec<Uuid>, f64)>, exact: bool| -> Vec<ClusterOut> {
        v.into_iter()
            .map(|(s, d, dist)| ClusterOut {
                survivor: s.to_string(),
                duplicates: d.iter().map(ToString::to_string).collect(),
                max_distance: dist,
                exact,
            })
            .collect()
    };

    Ok(SweepResponse {
        dry_run,
        scanned: candidates.len(),
        clusters: to_out(exact_clusters, true),
        held_cross_group: to_out(held_clusters, true),
        merge_candidates: to_out(near_clusters, false),
        pairs_marked,
        skipped_unmarked: skipped.len() as u64,
        audit_event_ids,
        left_to_replay,
        failures,
        next_cursor,
        next_offset: input.after.is_none().then_some(next_offset.max(0)),
    })
}
