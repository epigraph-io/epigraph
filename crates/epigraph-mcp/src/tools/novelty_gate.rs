//! Write-side semantic novelty gate for `submit_claim` / `memorize`
//! (backlog `1bcaed94`, Task 6.4).
//!
//! Runs AFTER the existing content-hash dedup (`create_claim_idempotent` /
//! `ClaimRepository::create_or_get`) short-circuits an EXACT-content
//! resubmit, and only on genuinely new content: the incoming claim's
//! embedding is generated up front, the nearest `is_current` claims are
//! looked up via [`epigraph_db::ClaimRepository::nearest_by_embedding`]
//! (cosine distance, `<=>` — see that function's doc comment for why not
//! the backlog plan's literal `<->`), and the closest neighbor's distance
//! decides:
//!
//! - `dist < novelty_threshold` (default `0.05`) — semantic duplicate. No new
//!   claim row: the submission's evidence CORROBORATES the existing claim
//!   ([`corroborate`], backlog 4f4c6175) and its id is returned. When the
//!   caller may not attach to that claim, or it sits in a different audience
//!   than the caller asked to write to, the caller's own claim is inserted
//!   instead (backlogs 5578f693, fef24216), flagged `near-duplicate` like the
//!   next band when its readers may read the match ([`neighbour_covers_write`]).
//! - `dist < 0.15` — near-duplicate. Insert normally, but flag it with a
//!   `near-duplicate` label so it is discoverable/reviewable. The 0.15 band
//!   is fixed, NOT the tunable `novelty_threshold`.
//! - otherwise — insert normally, no flag.
//!
//! # Two escape hatches
//!
//! 1. **`novelty_threshold = 0.0`**: a distance is never `< 0.0`, so the
//!    semantic-duplicate branch never fires and every submission inserts
//!    (still subject to the fixed 0.15 near-duplicate soft-flag). This is a
//!    per-CALL opt-out: the caller has to remember it on every submission.
//!
//! 2. **Status labels** ([`STATUS_CLAIM_LABELS`]): a STRUCTURAL opt-out that
//!    travels with the claim's own labels rather than with the caller's
//!    argument list (operator ruling R-35). A recurring report ("run
//!    2026-07-12: 41 sources, 4 new" then "run 2026-07-19: 42 sources, 7 new")
//!    is templated by construction: only numbers and dates change, so its
//!    embedding sits well inside the 0.05 band and each run silently collapsed
//!    into the PRIOR run's claim, destroying the time series the report exists
//!    to build (backlog `a3e63a12` weekly backfill report, `0a97ba24`
//!    weekly generator status). Hatch 1 was the documented workaround and
//!    it did not hold: it has to be re-asserted at every call site.
//!
//!    A labelled status claim gets the SAME semantics as
//!    `novelty_threshold = 0.0`: deduplication off, 0.15 soft-flag still on.
//!    Deduplication is what loses the series (a run that only corroborates
//!    the prior run's claim is not a claim of its own); the flag is only
//!    discoverability.
//!
//! The bypass sits in [`decide`], the one function every gated write path
//! (`submit_claim`, `batch_submit_claims` through it, `memorize`) calls, and
//! `labels` is a required argument there.
//!
//! # The gate is MCP policy (backlog 9cd904df)
//!
//! `POST /api/v1/claims` is a deliberate raw write surface, by the decision
//! recorded under backlog 9cd904df (the "Transport contract" on the API
//! crate's `routes::claims::create_claim`): it runs no novelty gate and
//! no calibrated truth seeding, and deduplicates only on the exact
//! `(content_hash, agent_id)`. The gate is MCP policy; a client that wants it
//! over HTTP applies it itself. So there is nothing to bypass on that
//! transport, and an HTTP insert of a paraphrase is the documented contract,
//! not a gap in this module.
//!
//! # Outcomes: the corroboration contract
//!
//! A submission the exact-resubmit probe did not answer ends in one of these:
//!
//! - **corroborate**: `dist < novelty_threshold` and the caller may attach to
//!   the match in the audience it asked for. No claim row is written; the
//!   submission's evidence row, its BBA and a `CORROBORATED` edge marked
//!   `corroboration: true` land on the existing claim ([`corroborate`]), and
//!   the response carries `deduplicated.by = "novelty_gate"` and
//!   `corroboration {claim_id, evidence_id}`. The matched claim's
//!   `truth_value`, labels and content stay its owner's.
//! - **flagged insert**: `novelty_threshold <= dist < 0.15` inserts the claim
//!   with a `near-duplicate` label. A match within `novelty_threshold` the
//!   caller may not attach to (`corroboration.refused` says why) inserts the
//!   caller's own claim too, labelled only when its readers can read the match
//!   ([`neighbour_covers_write`]).
//! - **insert with `gate_skipped`**: the embedder or the neighbour read
//!   failed, so the gate failed open and the response reports
//!   `gate_skipped {reason}` ([`GateSkip`]).
//!
//! Anything else is a plain insert. Corroborate is the answer to the
//! cross-agent loss backlog 1d462f08 recorded: the gate used to drop a second
//! agent's paraphrase with nothing written, losing the independent
//! corroboration a Dempster-Shafer belief is built to count; that evidence now
//! counts on the existing claim.

use epigraph_db::{ClaimRepository, EvidenceRepository, NearestClaimHit};
use uuid::Uuid;

use crate::errors::{internal_error, McpError};
use crate::server::EpiGraphMcpFull;

/// Number of ANN neighbors fetched per the backlog plan's SQL sketch
/// (`... ORDER BY dist LIMIT 5`). Only the closest is used for the gate
/// decision; the rest is headroom for future soft-dup review tooling.
pub const NEAREST_K: i64 = 5;

/// Fixed near-duplicate soft-flag band. NOT the tunable `novelty_threshold`
/// — see module docs.
pub const NEAR_DUPLICATE_BAND: f64 = 0.15;

/// Default `novelty_threshold` when the caller omits it — backward
/// compatible: existing callers that don't know about this param get this
/// value, not 0.0 (which would disable the gate entirely).
pub const DEFAULT_NOVELTY_THRESHOLD: f64 = 0.05;

/// Labels that mark a claim as a templated per-run status or telemetry report,
/// exempt from novelty suppression (see the module docs' escape hatch 2).
/// Defined in `epigraph-core`, which documents both entries, so the CLI's
/// `cross_source_sweep --recent` drain shares the list without naming this
/// crate (crate layering, backlog 93e01896).
pub use epigraph_core::labels::STATUS_CLAIM_LABELS;

/// `true` when any of `labels` is in [`STATUS_CLAIM_LABELS`].
#[must_use]
pub fn is_status_claim(labels: &[String]) -> bool {
    labels
        .iter()
        .any(|l| STATUS_CLAIM_LABELS.contains(&l.as_str()))
}

/// The threshold actually applied to a submission: `0.0` (never suppress) for
/// a status claim, otherwise the caller's `novelty_threshold`.
#[must_use]
pub fn effective_threshold(novelty_threshold: f64, labels: &[String]) -> f64 {
    if is_status_claim(labels) {
        0.0
    } else {
        novelty_threshold
    }
}

/// Outcome of the gate decision, independent of I/O — see [`classify`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GateDecision {
    /// `dist < novelty_threshold`: no new claim; the submission corroborates
    /// the existing claim ([`corroborate`]), or is inserted flagged when it may
    /// not.
    ReturnExisting(Uuid),
    /// `novelty_threshold <= dist < NEAR_DUPLICATE_BAND`: insert normally,
    /// but append the `near-duplicate` label.
    InsertFlagged,
    /// `dist >= NEAR_DUPLICATE_BAND` (or no neighbors at all): insert
    /// normally, no flag.
    Insert,
}

/// Pure decision function — no I/O, directly testable.
///
/// `nearest` is the ANN result ordered closest-first (as returned by
/// `ClaimRepository::nearest_by_embedding`); only `nearest.first()` is
/// consulted since Step 2 of the backlog task is defined purely in terms of
/// the single nearest neighbor's distance.
#[must_use]
pub fn classify(nearest: &[NearestClaimHit], novelty_threshold: f64) -> GateDecision {
    match nearest.first() {
        Some(hit) if hit.distance < novelty_threshold => GateDecision::ReturnExisting(hit.claim_id),
        Some(hit) if hit.distance < NEAR_DUPLICATE_BAND => GateDecision::InsertFlagged,
        _ => GateDecision::Insert,
    }
}

/// Why [`decide`] could not run the gate (backlog 8482b8fc).
///
/// The gate fails OPEN: the caller inserts exactly as if the gate did not
/// exist, so an embedder or database outage never blocks a write. It used to
/// fail open SILENTLY, so a caller could not tell a novel claim from one that
/// was never checked. Every caller now reports this cause on its response as
/// `gate_skipped: {reason}` ([`crate::types::GateSkipped`]), and [`decide`]
/// logs it with the stable `novelty gate skipped` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GateSkip {
    /// The embedder could not produce a vector for the content (no provider
    /// configured, or the provider failed).
    EmbedderUnavailable,
    /// The caller's stamped read for the neighbour lookup could not be opened.
    ReadUnavailable,
    /// The nearest-neighbour query failed.
    NearestQueryFailed,
}

/// How the write path classified one submission, as its verb-edge records it
/// under `properties.novelty_band` (backlog c9e81bb0). `memory_health_stats`
/// aggregates these per agent and window, so no table of its own is needed:
/// every `submit_claim` / `memorize` submission already writes exactly one
/// edge, `AUTHORED` for an insertion and `CORROBORATED` for a corroboration or
/// an exact resubmit.
///
/// The three gated insert bands are measured against the nearest claim the
/// EDGE'S READERS can read, not the caller's nearest
/// ([`GateTelemetry::of_verdict`]): the edge has the inserted claim's
/// audience, and a band or distance taken from a claim outside it would tell
/// that audience a claim they may not read lies near this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoveltyBand {
    /// The gate ran, and the nearest claim the edge's readers can read is at
    /// least [`NEAR_DUPLICATE_BAND`] away, or the gate found none: inserted.
    Fresh,
    /// The gate ran, and the nearest claim the edge's readers can read is
    /// inside the near-duplicate band (at or above the threshold, below
    /// [`NEAR_DUPLICATE_BAND`]): inserted.
    NearDuplicate,
    /// The gate ran, and the nearest claim the edge's readers can read is a
    /// semantic duplicate (below the threshold), yet the caller's own claim was
    /// inserted: its corroboration was refused
    /// ([`CorroborationOutcome::Refused`]).
    DuplicateInserted,
    /// The gate matched a semantic duplicate and the submission corroborated
    /// it: no claim was inserted. Written on the corroboration's
    /// `CORROBORATED` edge by [`corroborate`].
    Corroborated,
    /// The content-hash probe found the caller's own claim with this exact
    /// content, so the gate did not run. Written on the dedup hit's
    /// `CORROBORATED` edge.
    ExactResubmit,
    /// The gate could not run ([`GateSkip`]): inserted unchecked.
    Skipped,
}

impl NoveltyBand {
    /// The stored spelling, as `properties.novelty_band` carries it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::NearDuplicate => "near_duplicate",
            Self::DuplicateInserted => "duplicate_inserted",
            Self::Corroborated => "corroborated",
            Self::ExactResubmit => "exact_resubmit",
            Self::Skipped => "skipped",
        }
    }
}

/// One submission's gate outcome, recorded on its verb-edge
/// ([`Self::properties`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GateTelemetry {
    /// How the submission was classified.
    pub band: NoveltyBand,
    /// The cosine distance to the nearest claim the edge's readers can read,
    /// when the gate ran and found one ([`Self::of_verdict`]).
    pub nearest_distance: Option<f64>,
    /// Why the gate did not run, for [`NoveltyBand::Skipped`].
    pub gate_skipped: Option<GateSkip>,
}

impl GateTelemetry {
    /// The content-hash probe hit: no gate.
    #[must_use]
    pub const fn exact_resubmit() -> Self {
        Self {
            band: NoveltyBand::ExactResubmit,
            nearest_distance: None,
            gate_skipped: None,
        }
    }

    /// The gate could not run.
    #[must_use]
    pub const fn skipped(skip: GateSkip) -> Self {
        Self {
            band: NoveltyBand::Skipped,
            nearest_distance: None,
            gate_skipped: Some(skip),
        }
    }

    /// The gate ran ([`decide`]), and the claim is written into `tenancy`.
    ///
    /// The band and the distance are those of the nearest of the gate's
    /// neighbours that `tenancy`'s readers can read too
    /// ([`neighbour_covers_write`], the rule the `near-duplicate` label
    /// follows), classified at the threshold the gate used. They are written on
    /// the AUTHORED edge, which has the claim's audience: taken from the
    /// caller's own nearest, which may be a private or another team's claim,
    /// they would tell that audience how close a claim it may not read lies to
    /// this one. A write whose nearest neighbour the audience can read is
    /// classified exactly as the gate decided.
    ///
    /// A readable duplicate is recorded as [`NoveltyBand::DuplicateInserted`]:
    /// this telemetry is only written on an insert, and a semantic duplicate is
    /// inserted only when its corroboration was refused (a corroboration's own
    /// edge is written by [`corroborate`], and only into the claim's own
    /// audience).
    ///
    /// When none of the gate's [`NEAREST_K`] neighbours is readable by the
    /// audience, the submission is recorded [`NoveltyBand::Fresh`] with no
    /// distance: the nearest readable claim lies beyond the gate's view.
    #[must_use]
    pub fn of_verdict(verdict: &GateVerdict, tenancy: &epigraph_db::ResolvedWriteDecl) -> Self {
        let readable: Vec<NearestClaimHit> = verdict
            .neighbours
            .iter()
            .filter(|n| {
                neighbour_covers_write(
                    tenancy,
                    n.tenancy
                        .as_ref()
                        .map(|(vis, owner)| (vis.as_str(), *owner)),
                )
            })
            .map(|n| n.hit.clone())
            .collect();
        Self {
            band: match classify(&readable, verdict.threshold) {
                GateDecision::ReturnExisting(_) => NoveltyBand::DuplicateInserted,
                GateDecision::InsertFlagged => NoveltyBand::NearDuplicate,
                GateDecision::Insert => NoveltyBand::Fresh,
            },
            nearest_distance: readable.first().map(|hit| hit.distance),
            gate_skipped: None,
        }
    }

    /// The verb-edge properties that carry this outcome: `novelty_band`,
    /// `nearest_distance` (`null` when there is none) and, for a skip,
    /// `gate_skipped`.
    #[must_use]
    pub fn properties(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut m = serde_json::Map::new();
        m.insert("novelty_band".into(), self.band.as_str().into());
        m.insert(
            "nearest_distance".into(),
            self.nearest_distance
                .map_or(serde_json::Value::Null, Into::into),
        );
        if let Some(skip) = self.gate_skipped {
            m.insert(
                "gate_skipped".into(),
                serde_json::to_value(skip).unwrap_or(serde_json::Value::Null),
            );
        }
        m
    }
}

/// One of the claims [`decide`] found nearest, with its audience as the
/// caller reads it.
#[derive(Debug, Clone)]
pub struct GateNeighbour {
    /// The claim and its cosine distance.
    pub hit: NearestClaimHit,
    /// Its `(visibility, owner_group_id)`, `None` when it could not be read
    /// (treated as outside every audience but a private write's).
    pub tenancy: Option<(String, Uuid)>,
}

/// What [`decide`] answers when the gate ran.
#[derive(Debug, Clone)]
pub struct GateVerdict {
    /// The decision.
    pub decision: GateDecision,
    /// The ALREADY-GENERATED embedding, pgvector-formatted (see [`decide`]).
    pub embedding: String,
    /// The cosine distance to the nearest readable neighbour, `None` when there
    /// is none.
    pub nearest_distance: Option<f64>,
    /// The neighbours the decision was taken over, closest first (at most
    /// [`NEAREST_K`]), for [`GateTelemetry::of_verdict`].
    pub neighbours: Vec<GateNeighbour>,
    /// The threshold the decision used ([`effective_threshold`]).
    pub threshold: f64,
}

/// I/O wrapper: embed `content`, look up its nearest `is_current` claims,
/// and classify. Returns `Err(GateSkip)` (never gates) if embedding
/// generation or the neighbour read fails — the gate is best-effort and must
/// never block a write the way post-insert embedding is best-effort today
/// (see CLAUDE.md embedding policy). Callers that get `Err` fall back to the
/// pre-gate embed-after-insert behavior (there is no vector to reuse) and
/// report the [`GateSkip`] on their response.
///
/// On `Ok`, [`GateVerdict::embedding`] is the ALREADY-GENERATED embedding,
/// pgvector-formatted, so the caller can hand it straight to
/// `claim_helper::embed_claim_author_stamped`'s `pending_embedding` parameter
/// instead of paying for a second embedding call. (Storing it "directly" through
/// `ClaimRepository::store_embedding` — which this sentence used to recommend —
/// is the unstamped write that `claims_tenancy` refuses; the stamped store is the
/// only one that lands.) (Only the formatted string
/// is returned, not the raw `Vec<f32>` — no caller needs the unformatted
/// vector, and carrying a dead 1536-element `Vec<f32>` through every
/// caller's match arm would be pure waste.)
///
/// Takes `&dyn EmbeddingService` (not the concrete `McpEmbedder`) purely so
/// this function is unit-testable against `epigraph_embeddings::MockProvider`
/// — `EpiGraphMcpFull` itself still only ever constructs this with its one
/// concrete `McpEmbedder` (hardcoded to the OpenAI endpoint); this is not a
/// server-wide trait-object refactor.
///
/// `labels` are the labels the CALLER attaches to this submission
/// (`submit_claim`'s `labels`, `memorize`'s `tags`); a status label lifts
/// suppression ([`effective_threshold`]). They are a required argument so that
/// a new gated write path has to pass its real labels: never `&[]` as a
/// placeholder.
///
/// # The neighbour lookup runs as the CALLER
///
/// It runs on a read stamped from `viewer` (`EpiGraphMcpFull::read_as`),
/// opened AFTER the embedding round trip so no pooled connection is held
/// across it. It used to
/// run on `server.pool`, an unstamped application session in production,
/// where FORCEd row security admits public rows only: a caller's own
/// group-private near-duplicate was invisible, so the gate inserted a second
/// copy of it, while another agent's PUBLIC paraphrase stayed visible and
/// could still suppress the submission. The in-query predicate already named
/// the caller's groups; the session's policy dropped them.
///
/// A server with no `ScopedPool` has its read refused, and the gate then
/// answers [`GateSkip::ReadUnavailable`] (no gate), as on any other read
/// failure. A deployed server always has one, and `exact_resubmit_probe`,
/// which runs first, refuses loudly on a server without it.
///
/// # Errors
/// The [`GateSkip`] naming why the gate did not run.
pub async fn decide(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    embedder: &dyn epigraph_embeddings::EmbeddingService,
    content: &str,
    novelty_threshold: f64,
    labels: &[String],
) -> Result<GateVerdict, GateSkip> {
    let vector = match embedder.generate(content).await {
        Ok(vector) => vector,
        Err(e) => {
            tracing::warn!(
                reason = "embedder_unavailable",
                "novelty gate skipped: the embedder produced no vector; inserting unchecked: {e}"
            );
            return Err(GateSkip::EmbedderUnavailable);
        }
    };
    let pgvec = epigraph_db::pgvector_literal(&vector);
    let mut read = match server.read_as(viewer, "novelty_gate").await {
        Ok(read) => read,
        Err(e) => {
            tracing::warn!(
                reason = "read_unavailable",
                "novelty gate skipped: could not open the caller's read; inserting unchecked: \
                 {e:?}"
            );
            return Err(GateSkip::ReadUnavailable);
        }
    };
    let nearest =
        match ClaimRepository::nearest_by_embedding(&mut read, viewer, &pgvec, NEAREST_K).await {
            Ok(hits) => hits,
            Err(e) => {
                tracing::warn!(
                    reason = "nearest_query_failed",
                    "novelty gate skipped: nearest_by_embedding failed; inserting unchecked: {e}"
                );
                return Err(GateSkip::NearestQueryFailed);
            }
        };
    // Each neighbour's audience, on the same read, so the telemetry recorded on
    // the write's AUTHORED edge can be kept to neighbours that edge's readers
    // can read (`GateTelemetry::of_verdict`). Best-effort: the decision does
    // not depend on it, and a neighbour whose audience is unknown is treated
    // as unreadable by a team or public write.
    let ids: Vec<Uuid> = nearest.iter().map(|hit| hit.claim_id).collect();
    let tenancies = match ClaimRepository::tenancy_of_conn(&mut read, viewer, &ids).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("novelty gate: reading the neighbours' audience failed: {e}");
            Vec::new()
        }
    };
    if let Err(e) = read.commit().await {
        tracing::warn!("novelty gate: closing the caller's read failed: {e}");
    }
    let threshold = effective_threshold(novelty_threshold, labels);
    let neighbours = nearest
        .iter()
        .map(|hit| GateNeighbour {
            hit: hit.clone(),
            tenancy: tenancies
                .iter()
                .find(|(id, _, _)| *id == hit.claim_id)
                .map(|(_, vis, owner)| (vis.clone(), *owner)),
        })
        .collect();
    Ok(GateVerdict {
        decision: classify(&nearest, threshold),
        embedding: pgvec,
        nearest_distance: nearest.first().map(|hit| hit.distance),
        neighbours,
        threshold,
    })
}

/// `true` when `agent_id` already authored a claim with `content_hash` that
/// `viewer` can read: the exact-resubmit probe `submit_claim` and `memorize`
/// run before the novelty gate, so an exact resubmit takes
/// `create_claim_idempotent`'s dedup path without an embedding call.
///
/// On a read stamped from `viewer`. It used to run on `server.pool`, where
/// row security admits public rows only, so a resubmit of the caller's own
/// GROUP-PRIVATE claim missed the probe: the submission paid for an embedding,
/// and the gate could then answer with a different claim (a public
/// paraphrase) instead of the caller's own row.
///
/// # Errors
/// An internal error when the read cannot be opened or the query fails.
pub async fn exact_resubmit_probe(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    content_hash: &[u8],
    agent_id: Uuid,
) -> Result<bool, McpError> {
    let mut read = server.read_as(viewer, "exact_resubmit_probe").await?;
    let found =
        ClaimRepository::find_by_content_hash_and_agent(&mut read, viewer, content_hash, agent_id)
            .await
            .map_err(internal_error)?
            .is_some();
    read.commit().await.map_err(internal_error)?;
    Ok(found)
}

/// Read back the claim a [`GateDecision::ReturnExisting`] named, as the
/// caller, for the dedup response.
///
/// On the caller's stamped read for the same reason as [`decide`]: the gate
/// now finds the caller's group-private neighbours, and a read-back on the
/// unstamped pool would report such a neighbour as vanished.
///
/// # Errors
/// An internal error when the read fails or the claim is not readable.
pub async fn read_back_existing(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    existing_id: Uuid,
) -> Result<epigraph_core::Claim, McpError> {
    let mut read = server.read_as(viewer, "novelty_gate_read_back").await?;
    let existing = ClaimRepository::get_by_id(
        &mut *read,
        viewer,
        epigraph_core::ClaimId::from_uuid(existing_id),
    )
    .await
    .map_err(internal_error)?
    .ok_or_else(|| {
        crate::errors::internal_error_text(format!(
            "novelty gate: nearest claim {existing_id} vanished before read-back"
        ))
    })?;
    read.commit().await.map_err(internal_error)?;
    Ok(existing)
}

/// [`read_back_existing`] for a claim [`corroborate`] has just attached this
/// submission's evidence to. That write is COMMITTED, so a failed read must not
/// turn the call into an error (the caller would be told nothing was written):
/// it is logged and answered `None`, and the response leaves the claim's own
/// fields null.
pub async fn read_back_after_attach(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    existing_id: Uuid,
) -> Option<epigraph_core::Claim> {
    match read_back_existing(server, viewer, existing_id).await {
        Ok(claim) => Some(claim),
        Err(e) => {
            tracing::warn!(
                claim_id = %existing_id,
                error = %e.message,
                "evidence was attached to the existing claim, but reading the claim back failed"
            );
            None
        }
    }
}

/// [`crate::types::Corroboration::Refused`]'s reason when the caller cannot
/// write the matched claim's group and the claim is not one it may attach to
/// as a non-owner (a public claim, migration 114).
pub const REFUSED_NOT_WRITABLE: &str = "claim not writable by caller";

/// [`crate::types::Corroboration::Refused`]'s reason when the matched claim's
/// audience is not the one this write asked for (backlog fef24216).
pub const REFUSED_OTHER_SCOPE: &str = "claim visibility differs from this write's";

/// [`crate::types::Corroboration::Refused`]'s reason when the matched claim is
/// a hypothesis whose status frame (`hypothesis_assessment`, or
/// `research_validity` once promoted) is missing or not binary, so no evidence
/// can be filed on it
/// (`epigraph_engine::promotion::hypothesis_filing_frame`).
pub const REFUSED_NO_FILING_FRAME: &str =
    "claim cannot take this evidence: its evidence frame is missing or not binary";

/// The note on a corroboration whose evidence body this caller's group had
/// already attached to the claim.
pub const ALREADY_ATTACHED_NOTE: &str =
    "this evidence was already attached to the claim by your group; nothing new was written";

/// One submission's evidence, built for the existing claim
/// [`GateDecision::ReturnExisting`] named.
pub struct CorroboratingEvidence<'a> {
    /// The signed evidence row, its `claim_id` the existing claim.
    pub evidence: &'a epigraph_core::Evidence,
    /// The source identity stored in `evidence.source_url`.
    pub source_url: Option<&'a str>,
    /// The submission's confidence (the BBA's strength). Wired as an agent
    /// assessment (backlog 331f7e57): the declared evidence type is on
    /// `evidence`, and does not weight this number.
    pub strength: f64,
    /// Where the submission asked to be written.
    pub tenancy: &'a epigraph_db::ResolvedWriteDecl,
    /// The cosine distance the gate measured, recorded on the `CORROBORATED`
    /// edge.
    pub distance: Option<f64>,
    /// The tool, for the `CORROBORATED` edge and the logs.
    pub tool: &'static str,
}

/// What [`corroborate`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorroborationOutcome {
    /// The evidence row `evidence_id` was attached, its BBA combined, and the
    /// `CORROBORATED` edge written. `None`: the caller's group had already attached
    /// the same evidence body to this claim, and nothing was written.
    Attached { evidence_id: Option<Uuid> },
    /// Nothing was written; the caller inserts its own claim. `reason` is
    /// [`REFUSED_NOT_WRITABLE`], [`REFUSED_OTHER_SCOPE`] or
    /// [`REFUSED_NO_FILING_FRAME`].
    /// `flag_near_duplicate` is whether that claim
    /// may carry the `near-duplicate` label ([`neighbour_covers_write`]).
    Refused {
        reason: &'static str,
        flag_near_duplicate: bool,
    },
}

impl CorroborationOutcome {
    /// The response block for this outcome on `existing_id`.
    #[must_use]
    pub fn report(self, existing_id: Uuid) -> crate::types::Corroboration {
        match self {
            Self::Attached { evidence_id } => crate::types::Corroboration::Attached {
                claim_id: existing_id.to_string(),
                evidence_id: evidence_id.map(|e| e.to_string()),
                note: evidence_id.is_none().then_some(ALREADY_ATTACHED_NOTE),
            },
            Self::Refused { reason, .. } => crate::types::Corroboration::Refused {
                refused: reason,
                nearest_claim_id: existing_id.to_string(),
            },
        }
    }

    /// Whether the caller's own claim, inserted after a refusal, is labelled
    /// `near-duplicate`. Always false for an attachment (nothing is inserted).
    #[must_use]
    pub fn flags_near_duplicate(self) -> bool {
        matches!(
            self,
            Self::Refused {
                flag_near_duplicate: true,
                ..
            }
        )
    }
}

/// Whether every reader of the claim this write inserts can also read the
/// matched claim, so that a `near-duplicate` label on the inserted claim tells
/// its readers nothing they could not see for themselves.
///
/// The label is persisted on the caller's claim, so it is read by that claim's
/// whole audience. When the write is wider than the claim the gate matched (a
/// PUBLIC write next to a team or private claim, or a team write next to
/// another group's claim), the label would tell that audience that some claim
/// they may not read lies within the novelty threshold of this one, which the
/// gate used to keep to itself (it suppressed the write). A PRIVATE write is
/// read only within the author's home group and stays labelled, as backlog
/// 5578f693 requires of a reader's own claim. `claim` is the matched claim's
/// `(visibility, owner_group_id)` as the caller reads it, `None` when it could
/// not be read.
#[must_use]
pub fn neighbour_covers_write(
    tenancy: &epigraph_db::ResolvedWriteDecl,
    claim: Option<(&str, Uuid)>,
) -> bool {
    if tenancy.resolved == "private" {
        return true;
    }
    match claim {
        Some(("public", _)) => true,
        Some((_, owner)) => {
            tenancy.resolved != "public" && tenancy.decl.owner_group_bind() == Some(owner)
        }
        None => false,
    }
}

/// Attach a duplicate submission's evidence to the existing claim the gate
/// matched, instead of dropping it (backlog 4f4c6175).
///
/// A second agent asserting what a first already asserted is independent
/// corroboration, the signal a Dempster-Shafer belief is built to count. The
/// gate used to suppress the submission entirely: the caller got the existing
/// id and nothing of its own was recorded. Now, on ONE transaction stamped
/// from `author`:
///
/// 1. the caller's evidence row is written on the existing claim (as the
///    caller's group's row when the claim is a public claim it does not own,
///    migration 114);
/// 2. its BBA is combined into the claim's cached belief exactly as
///    `update_with_evidence` combines one
///    (`tools::claims::wire_attached_evidence_in_tx`), WITHOUT seeding the
///    claim's authored `truth_value` as a BBA: the caller is not its author;
/// 3. a `CORROBORATED` edge from the caller to the claim records the event
///    (`was_created: false`, `corroboration: true`, the measured `distance`).
///    Not `AUTHORED`: the caller re-asserted the claim, it did not write or
///    restate it (ownership spec P4), and the edge carries no belief mass of
///    its own (the evidence row's BBA is what counts).
///
/// The claim ROW (`truth_value`, `labels`, `content`) is never written.
///
/// # When nothing is written ([`CorroborationOutcome::Refused`])
///
/// * The caller can READ the claim but may not attach to it: its group is not
///   one the caller writes, and it is not public (backlog 5578f693). Decided
///   before any write; a row-security refusal of the evidence INSERT (a public
///   claim, but no writable home group to own the attachment) is caught as
///   the same refusal. The caller then inserts its own claim.
/// * The claim's audience differs from the one the caller asked to write to
///   (backlog fef24216). An attachment takes the CLAIM's audience: a non-owner's
///   evidence on a public claim is public (migration 114), and a BBA on a public
///   claim folds into the public cache when its evidence is public
///   (`epigraph_engine::derivation_scope`). A private or team submission
///   attached to a public claim would therefore publish its evidence body and
///   move the public belief from a source its writer had kept narrow; a public
///   one attached to a team claim would vanish from everyone outside the team.
///   So a corroboration is written only into the audience the caller asked for
///   (both public, or the same owning group); otherwise the caller's own claim
///   is inserted where it asked. This is a rule about where a write lands, not
///   a second belief filter: what the cache folds stays the derivation-scope
///   filter's decision.
/// * The claim is a promoted hypothesis whose evidence frame is missing or not
///   binary, so it can take no evidence from anyone. Checked before any write.
///
/// The caller's own claim is labelled `near-duplicate` only when its readers
/// can read the matched claim too ([`neighbour_covers_write`]); otherwise the
/// label would disclose a claim they may not see.
///
/// # Errors
/// An internal error for a failed read or write other than those refusals, or
/// the designed DS-wiring failure text; the transaction is dropped, so nothing
/// is written.
pub async fn corroborate(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    author: crate::write_identity::WriteIdentity,
    existing_id: Uuid,
    ev: CorroboratingEvidence<'_>,
) -> Result<CorroborationOutcome, McpError> {
    let mut tx = crate::claim_helper::begin_author_stamped_tx_for(
        server,
        author,
        ev.tool,
        ev.tenancy.operator_grant.as_ref(),
    )
    .await?;
    let granted =
        crate::claim_helper::write_viewer(server, viewer, author.agent_id(), ev.tenancy).await?;
    let viewer = granted.as_ref().unwrap_or(viewer);

    // The claim's audience, as the caller reads it on THIS stamped transaction.
    let Some((_, claim_visibility, claim_owner)) =
        ClaimRepository::tenancy_of_conn(&mut tx, viewer, &[existing_id])
            .await
            .map_err(internal_error)?
            .into_iter()
            .next()
    else {
        // Vanished (or narrowed) since the gate read it: there is nothing the
        // caller may attach to.
        return Ok(CorroborationOutcome::Refused {
            reason: REFUSED_NOT_WRITABLE,
            flag_near_duplicate: neighbour_covers_write(ev.tenancy, None),
        });
    };
    // Should the caller's own claim, if it is inserted instead, carry the
    // `near-duplicate` label? Only when its readers can read this claim too.
    let flag_near_duplicate =
        neighbour_covers_write(ev.tenancy, Some((claim_visibility.as_str(), claim_owner)));

    // May the caller attach at all? A writer of the claim's group, a non-owner
    // of a PUBLIC claim (migration 114), or an operated agent on a public claim
    // of a team its operator writes (392). Asked of the session itself.
    let writes_claim_group =
        epigraph_db::ClaimRepository::claims_not_writable_on_session(&mut tx, &[existing_id])
            .await
            .map_err(internal_error)?
            .is_empty();
    let foreign_public =
        epigraph_db::repos::foreign_attach::is_foreign_public_claim(&mut tx, existing_id)
            .await
            .map_err(internal_error)?;
    let operator_team =
        epigraph_db::repos::foreign_attach::is_operator_team_public_claim(&mut tx, existing_id)
            .await
            .map_err(internal_error)?;
    if !writes_claim_group && !foreign_public && !operator_team {
        return Ok(CorroborationOutcome::Refused {
            reason: REFUSED_NOT_WRITABLE,
            flag_near_duplicate,
        });
    }

    // Into the audience the caller asked for, and no other.
    let same_scope = match ev.tenancy.decl.visibility_bind() {
        Some("public") => claim_visibility == "public",
        Some(_) => {
            claim_visibility != "public" && ev.tenancy.decl.owner_group_bind() == Some(claim_owner)
        }
        None => false,
    };
    if !same_scope {
        return Ok(CorroborationOutcome::Refused {
            reason: REFUSED_OTHER_SCOPE,
            flag_near_duplicate,
        });
    }

    // Can the matched claim take evidence at all? A hypothesis files it on
    // its status frame, and a missing or non-binary frame refuses
    // every attachment (`tools::claims::wire_attached_evidence_in_tx`). That
    // refusal is a fact about the MATCHED claim, which the caller never named:
    // failing the caller's submission on it would lose a write that was a
    // successful dedup before corroboration existed. So it is decided here,
    // before any write, and the caller's own claim is inserted instead. Any
    // other failure (a read or write error) still propagates: a retry may
    // corroborate, and a transient error must not leave a duplicate behind.
    match epigraph_engine::promotion::hypothesis_filing_frame(&mut tx, viewer, existing_id).await {
        Ok(_) => {}
        Err(
            e @ (epigraph_db::DbError::NotFound { .. } | epigraph_db::DbError::InvalidData { .. }),
        ) => {
            tracing::warn!(
                claim_id = %existing_id,
                tool = ev.tool,
                "novelty gate corroboration refused: the matched claim cannot take this \
                 evidence; inserting the caller's own claim instead: {e}"
            );
            return Ok(CorroborationOutcome::Refused {
                reason: REFUSED_NO_FILING_FRAME,
                flag_near_duplicate,
            });
        }
        Err(e) => return Err(internal_error(e)),
    }

    let edge_key = server.edge_signing_key().await?;
    // Before the first write, as `update_with_evidence` takes it.
    epigraph_db::MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, existing_id)
        .await
        .map_err(internal_error)?;
    match EvidenceRepository::create_with_source_url(
        &mut *tx,
        ev.evidence,
        ev.source_url,
        epigraph_db::EvidenceEdge::supports(Some(edge_key)),
    )
    .await
    {
        Ok(_) => {}
        // A public claim, but no writable home group to own the attachment.
        Err(e) if crate::tools::claims::refused_by_row_security_on(&e, "evidence") => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                claim_id = %existing_id,
                tool = ev.tool,
                "novelty gate corroboration refused by row security; inserting the caller's \
                 own claim instead: {e}"
            );
            return Ok(CorroborationOutcome::Refused {
                reason: REFUSED_NOT_WRITABLE,
                flag_near_duplicate,
            });
        }
        // The caller's group already attached this body to this claim (the
        // per-owner evidence de-duplication, migration 171). Nothing is new:
        // no BBA, no edge.
        Err(epigraph_db::DbError::DuplicateKey { .. }) => {
            return Ok(CorroborationOutcome::Attached { evidence_id: None });
        }
        Err(e) => return Err(internal_error(e)),
    }
    let evidence_id = ev.evidence.id.as_uuid();
    crate::tools::claims::wire_attached_evidence_in_tx(
        &mut tx,
        viewer,
        existing_id,
        author.agent_id(),
        crate::tools::ds_auto::EvidenceSource::Row(evidence_id),
        ev.strength,
        true,
        /* seed_truth */ false,
        ev.tool,
    )
    .await?;
    crate::claim_helper::emit_verb_edge_best_effort(
        &mut tx,
        author.agent_id(),
        "agent",
        existing_id,
        "claim",
        epigraph_db::CORROBORATED_RELATIONSHIP,
        // `novelty_band` / `nearest_distance` are the write telemetry every
        // gated submission's verb-edge carries ([`GateTelemetry`]);
        // `distance` is kept for readers of the older spelling, and
        // `was_created` / `corroboration` classify it as the pre-P4
        // `AUTHORED` corroborations are classified (`memory_health_stats`).
        Some(serde_json::json!({
            "tool": ev.tool,
            "was_created": false,
            "corroboration": true,
            "distance": ev.distance,
            "novelty_band": NoveltyBand::Corroborated.as_str(),
            "nearest_distance": ev.distance,
        })),
        ev.tool,
        Some(edge_key),
    )
    .await
    .map_err(crate::errors::from_service)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(CorroborationOutcome::Attached {
        evidence_id: Some(evidence_id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(distance: f64) -> NearestClaimHit {
        NearestClaimHit {
            claim_id: Uuid::new_v4(),
            distance,
        }
    }

    #[test]
    fn empty_neighbors_inserts_unflagged() {
        assert_eq!(
            classify(&[], DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::Insert
        );
    }

    #[test]
    fn distance_below_default_threshold_returns_existing() {
        let h = hit(0.01);
        let expected_id = h.claim_id;
        let nearest = [h];
        assert_eq!(
            classify(&nearest, DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::ReturnExisting(expected_id)
        );
    }

    #[test]
    fn distance_in_near_duplicate_band_inserts_flagged() {
        let nearest = [hit(0.10)];
        assert_eq!(
            classify(&nearest, DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::InsertFlagged
        );
    }

    #[test]
    fn distance_at_near_duplicate_band_boundary_is_exclusive() {
        // dist == 0.15 is NOT < 0.15, so it must NOT be flagged.
        let nearest = [hit(NEAR_DUPLICATE_BAND)];
        assert_eq!(
            classify(&nearest, DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::Insert
        );
    }

    #[test]
    fn distance_at_novelty_threshold_boundary_is_exclusive() {
        // dist == threshold is NOT < threshold, so it must NOT be suppressed;
        // it falls through to the near-duplicate band check instead.
        let nearest = [hit(DEFAULT_NOVELTY_THRESHOLD)];
        assert_eq!(
            classify(&nearest, DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::InsertFlagged
        );
    }

    #[test]
    fn distance_far_above_band_inserts_unflagged() {
        let nearest = [hit(0.9)];
        assert_eq!(
            classify(&nearest, DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::Insert
        );
    }

    /// `novelty_threshold = 0.0` is the escape hatch: distance is never
    /// negative, so `dist < 0.0` never holds and ReturnExisting can never
    /// fire, even for a near-identical (dist ~ 0) neighbor. The fixed 0.15
    /// near-duplicate band still applies — the escape hatch disables
    /// suppression, not the soft flag.
    #[test]
    fn zero_threshold_never_suppresses_even_near_zero_distance() {
        let nearest = [hit(0.0001)];
        assert_eq!(classify(&nearest, 0.0), GateDecision::InsertFlagged);
    }

    #[test]
    fn zero_threshold_still_flags_within_near_duplicate_band() {
        let nearest = [hit(0.12)];
        assert_eq!(classify(&nearest, 0.0), GateDecision::InsertFlagged);
    }

    #[test]
    fn zero_threshold_still_inserts_unflagged_beyond_band() {
        let nearest = [hit(0.5)];
        assert_eq!(classify(&nearest, 0.0), GateDecision::Insert);
    }

    /// Only the closest neighbor matters — a very-close second neighbor
    /// behind a not-close first neighbor must not affect the decision.
    #[test]
    fn only_nearest_neighbor_is_consulted() {
        let nearest = [hit(0.5), hit(0.001)];
        assert_eq!(
            classify(&nearest, DEFAULT_NOVELTY_THRESHOLD),
            GateDecision::Insert
        );
    }

    // ── decide() end-to-end: real embed -> ANN -> classify, real DB ──
    //
    // `EpiGraphMcpFull` only ever constructs `decide()`'s caller with a
    // concrete `McpEmbedder` pointed at the (hardcoded) OpenAI endpoint, so
    // there is no live-embedder path through submit_claim/memorize in this
    // test process (see novelty_gate_test.rs in tests/ for that documented
    // boundary). But `decide()` itself takes `&dyn EmbeddingService`
    // specifically so ITS embed -> nearest_by_embedding -> classify pipeline
    // can be exercised here with `epigraph_embeddings::MockProvider`, which
    // generates a REAL (deterministic, hash-derived, non-mocked-away)
    // 1536-dim vector from text — no network call, but not a stub of
    // `classify` either: distances are computed genuinely by Postgres/pgvector.

    use epigraph_embeddings::{config::EmbeddingConfig, EmbeddingService, MockProvider};

    async fn seed_agent(pool: &sqlx::PgPool) -> Uuid {
        let agent = epigraph_core::Agent::new([0x42u8; 32], Some("novelty-gate-test".to_string()));
        epigraph_db::AgentRepository::create(pool, &agent)
            .await
            .expect("create agent")
            .id
            .into()
    }

    /// A server over the test pool with a lazily connected `ScopedPool` on the
    /// pool's own options (a superuser, so row security filters nothing):
    /// `decide`'s caller read is `read_as`, which refuses on a server with no
    /// `ScopedPool`. The application-role behaviour is
    /// `tests/dedup_probes_app_role.rs`'s.
    fn server_over(pool: &sqlx::PgPool) -> EpiGraphMcpFull {
        let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x42u8; 32]).expect("signer");
        let embedder = crate::embed::McpEmbedder::new(pool.clone(), None);
        let scoped = epigraph_db::ScopedPool::connect_lazy_for_tests(
            (*pool.connect_options()).clone(),
            epigraph_db::SessionGucMode::Session,
        );
        EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped)
    }

    fn distinct_hash(tag: u8) -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0] = tag;
        h
    }

    /// A neighbor claim seeded with the vector for the EXACT SAME text as
    /// the query must be returned as a semantic duplicate (distance ~0 <
    /// default 0.05 threshold) — `decide` must classify it `ReturnExisting`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn decide_returns_existing_for_identical_text_embedding(pool: sqlx::PgPool) {
        let agent = seed_agent(&pool).await;
        let embedder = MockProvider::new(EmbeddingConfig::openai(1536));

        let text = "The mitochondria is the powerhouse of the cell";
        let vector = EmbeddingService::generate(&embedder, text)
            .await
            .expect("mock generate");
        let pgvec = epigraph_db::pgvector_literal(&vector);

        let neighbor_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, embedding, is_current) \
             VALUES ($1, $2, $3, $4, 0.5, $5::vector, true)",
        )
        .bind(neighbor_id)
        .bind("existing neighbor claim")
        .bind(distinct_hash(1).as_slice())
        .bind(agent)
        .bind(&pgvec)
        .execute(&pool)
        .await
        .expect("seed neighbor claim");

        let decision = decide(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &embedder,
            text,
            DEFAULT_NOVELTY_THRESHOLD,
            &[],
        )
        .await
        .expect("decide must succeed with a working mock embedder")
        .decision;

        assert_eq!(
            decision,
            GateDecision::ReturnExisting(neighbor_id),
            "identical-text embedding must be classified as a semantic duplicate of the seeded neighbor"
        );
    }

    /// Same fixture as above, but `novelty_threshold = 0.0` (the escape
    /// hatch): even though the embedding is identical (distance ~0), the
    /// decision must NOT be `ReturnExisting` — it must insert (flagged,
    /// since ~0 is still within the fixed 0.15 near-duplicate band).
    #[sqlx::test(migrations = "../../migrations")]
    async fn decide_zero_threshold_never_returns_existing_even_for_identical_text(
        pool: sqlx::PgPool,
    ) {
        let agent = seed_agent(&pool).await;
        let embedder = MockProvider::new(EmbeddingConfig::openai(1536));

        let text = "Water boils at 100C at standard atmospheric pressure";
        let vector = EmbeddingService::generate(&embedder, text)
            .await
            .expect("mock generate");
        let pgvec = epigraph_db::pgvector_literal(&vector);

        let neighbor_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, embedding, is_current) \
             VALUES ($1, $2, $3, $4, 0.5, $5::vector, true)",
        )
        .bind(neighbor_id)
        .bind("existing neighbor claim 2")
        .bind(distinct_hash(2).as_slice())
        .bind(agent)
        .bind(&pgvec)
        .execute(&pool)
        .await
        .expect("seed neighbor claim");

        let decision = decide(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &embedder,
            text,
            0.0,
            &[],
        )
        .await
        .expect("decide must succeed with a working mock embedder")
        .decision;

        assert_eq!(
            decision,
            GateDecision::InsertFlagged,
            "novelty_threshold=0.0 must never suppress an insert, even for an identical-text embedding; \
             the fixed 0.15 near-duplicate band still applies"
        );
    }

    /// Unrelated text (no seeded neighbor at all) must classify `Insert`
    /// (no flag) — proves `decide` doesn't spuriously suppress/flag when
    /// the corpus has nothing close.
    #[sqlx::test(migrations = "../../migrations")]
    async fn decide_inserts_unflagged_when_no_neighbors_exist(pool: sqlx::PgPool) {
        let embedder = MockProvider::new(EmbeddingConfig::openai(1536));

        let decision = decide(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &embedder,
            "an utterly unrelated claim with no corpus neighbors",
            DEFAULT_NOVELTY_THRESHOLD,
            &[],
        )
        .await
        .expect("decide must succeed with a working mock embedder")
        .decision;

        assert_eq!(decision, GateDecision::Insert);
    }

    /// Each [`GateSkip`] serializes to the stable snake_case `reason` the
    /// responses carry (backlog 8482b8fc): callers match on these strings.
    #[test]
    fn every_gate_skip_serializes_to_its_stable_reason() {
        for (skip, reason) in [
            (GateSkip::EmbedderUnavailable, "embedder_unavailable"),
            (GateSkip::ReadUnavailable, "read_unavailable"),
            (GateSkip::NearestQueryFailed, "nearest_query_failed"),
        ] {
            assert_eq!(
                serde_json::to_value(crate::types::GateSkipped { reason: skip })
                    .expect("serializes"),
                serde_json::json!({ "reason": reason }),
                "{skip:?}"
            );
        }
    }

    // ── status-claim bypass (ruling R-35) ────────────────────────────────

    #[test]
    fn is_status_claim_matches_only_the_listed_labels_exactly() {
        for label in STATUS_CLAIM_LABELS {
            assert!(
                is_status_claim(&["2026-07-19".to_string(), label.to_string()]),
                "`{label}` is in STATUS_CLAIM_LABELS and must be recognized"
            );
        }
        assert!(!is_status_claim(&[]));
        assert!(!is_status_claim(&[
            "graph-integrity".to_string(),
            "maintenance".to_string(),
            "rfp".to_string(),
            "backlog".to_string(),
        ]));
        // Exact, not substring / prefix / suffix / case-insensitive: a claim
        // ABOUT telemetry, or a lookalike, is not a status report.
        for lookalike in [
            "telemetry-design",
            "Telemetry",
            "status-v2",
            // A reporter's own `*-status` label exempts nothing: the reporter
            // adds `status` (backlog f90ae7fe).
            "per-exit-status",
            "daily-journal",
        ] {
            assert!(
                !is_status_claim(&[lookalike.to_string()]),
                "`{lookalike}` must not bypass the gate"
            );
        }
    }

    /// The caller-facing tool schemas of `submit_claim` and `memorize` list the
    /// exempt labels in their `novelty_threshold` descriptions. Those strings
    /// are hand-written, so this pins them to [`STATUS_CLAIM_LABELS`]: adding a
    /// label to the constant without updating both descriptions fails here.
    /// Whole-token match, not substring, so a longer word containing a label
    /// does not hide the label going missing. The descriptions name no other
    /// label: the text between `labelled` and the parenthesis is the list.
    #[test]
    fn tool_schema_descriptions_list_every_status_label() {
        fn novelty_threshold_description(schema: schemars::Schema, tool: &str) -> String {
            let value = serde_json::to_value(schema).expect("schema serializes");
            value["properties"]["novelty_threshold"]["description"]
                .as_str()
                .unwrap_or_else(|| panic!("{tool}: novelty_threshold has a description: {value}"))
                .to_string()
        }
        for (tool, description) in [
            (
                "submit_claim",
                novelty_threshold_description(
                    schemars::schema_for!(crate::types::SubmitClaimParams),
                    "submit_claim",
                ),
            ),
            (
                "memorize",
                novelty_threshold_description(
                    schemars::schema_for!(crate::types::MemorizeParams),
                    "memorize",
                ),
            ),
        ] {
            let tokens: Vec<&str> = description
                .split(|c: char| c == ',' || c.is_whitespace())
                .map(|t| t.trim_matches(|c: char| c == '.' || c == '(' || c == ')'))
                .filter(|t| !t.is_empty())
                .collect();
            for label in STATUS_CLAIM_LABELS {
                assert!(
                    tokens.contains(&label),
                    "{tool}'s novelty_threshold description must list the exempt label \
                     `{label}` (STATUS_CLAIM_LABELS changed?): {description}"
                );
            }
            // `status` is also an ordinary word of the text ("recurring status
            // reports"), so the token check cannot see the label go missing
            // from the list. Pin the whole list instead, which also fails on a
            // label the constant does not hold (backlog f90ae7fe).
            let (_, list) = description
                .split_once(" labelled ")
                .unwrap_or_else(|| panic!("{tool}: the label list opens with `labelled`"));
            let (list, _) = list
                .split_once(" (")
                .unwrap_or_else(|| panic!("{tool}: the label list ends at a parenthesis"));
            assert_eq!(
                list,
                STATUS_CLAIM_LABELS.join(" or "),
                "{tool}'s novelty_threshold description names exactly the exempt labels: \
                 {description}"
            );
        }
    }

    /// A status label pins the effective threshold to 0.0 whatever the caller
    /// passed, including a deliberately raised one; any other label set passes
    /// the caller's value through untouched.
    #[test]
    fn status_label_overrides_any_caller_supplied_threshold() {
        let status = vec!["status".to_string()];
        assert!(effective_threshold(DEFAULT_NOVELTY_THRESHOLD, &status).abs() < f64::EPSILON);
        assert!(effective_threshold(0.9, &status).abs() < f64::EPSILON);
        let plain = vec!["backlog".to_string()];
        assert!((effective_threshold(0.9, &plain) - 0.9).abs() < f64::EPSILON);
        assert!(
            (effective_threshold(DEFAULT_NOVELTY_THRESHOLD, &plain) - DEFAULT_NOVELTY_THRESHOLD)
                .abs()
                < f64::EPSILON
        );
    }
}
