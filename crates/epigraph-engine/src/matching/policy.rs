//! Policy layer: turn a scored/verified pair into rows + edges.
//!
//! See `docs/superpowers/specs/2026-05-21-cross-source-matching-design.md` §6
//! (state machine) and §7 (CORROBORATES edges). The pipeline classifies each
//! pair into [`PolicyAction`] and hands it off here; this module is the
//! single point where match_candidate rows and edge inserts happen so the
//! state machine stays auditable.

use crate::matching::scorer::MatchFeatures;
use crate::matching::verifier::{
    map_relationship, Verdict, CONTRADICTS_RELATIONSHIP, CORROBORATES_RELATIONSHIP,
};
use epigraph_db::repos::match_candidate::{MatchCandidateRepo, UpsertOutcome, VERDICT_BASIS_KEY};
use epigraph_db::EdgeRepository;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;

#[derive(Debug, Clone, Copy)]
pub enum PolicyAction {
    AutoPromote,
    WriteContradicts,
    Reject,
}

/// What [`Policy::act`] did with the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActOutcome {
    /// The action was recorded, with its edge where it writes one.
    Recorded,
    /// The candidate had already been decided (`decided_at` set): its status
    /// and verdict stand, and no edge was written.
    AlreadyDecided,
}

/// What a stored verdict was given on, and the model's own words for it, kept
/// with the candidate so that a later run can act on the verdict again without
/// asking again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerdictBasis {
    /// Digest of the verifier ([`VerifierClient::verifier_id`]) and of the text
    /// of both claims.
    ///
    /// [`VerifierClient::verifier_id`]: crate::matching::verifier::VerifierClient::verifier_id
    pub digest: String,
    /// [`Verdict::relationship`].
    pub relationship: String,
    /// [`Verdict::strength`].
    pub strength: f32,
}

pub struct Policy {
    pool: PgPool,
    run_id: Uuid,
    auto_promote: bool,
    /// Count of verdict writes the `decided_at` gate refused. See
    /// [`Policy::verdict_writes_suppressed`].
    suppressed: AtomicUsize,
}

impl Policy {
    pub fn new(pool: PgPool, run_id: Uuid, auto_promote: bool) -> Self {
        Self {
            pool,
            run_id,
            auto_promote,
            suppressed: AtomicUsize::new(0),
        }
    }

    /// How many times this run tried to rewrite the verdict of an
    /// already-decided candidate and was refused.
    ///
    /// This is deliberately surfaced rather than silently dropped. Before the
    /// gate, every such overwrite left a trace in `verifier_rationale` — which
    /// is how the 123 corrupted prod rows were found at all. Gating the
    /// rationale destroys that detector, so this counter is its replacement,
    /// not a nicety: a nonzero value means the verifier re-scored a pair a
    /// human has ruled on. `run_pipeline` holds decided pairs back from the
    /// verifier, so there it means the ruling landed during the run.
    pub fn verdict_writes_suppressed(&self) -> usize {
        self.suppressed.load(Ordering::Relaxed)
    }

    /// Upsert the candidate row, recording a suppressed verdict write.
    #[allow(clippy::too_many_arguments)]
    async fn upsert_candidate(
        &self,
        conn: &mut PgConnection,
        lo: Uuid,
        hi: Uuid,
        f: &MatchFeatures,
        status: &str,
        verdict: Option<&Verdict>,
        basis: Option<&VerdictBasis>,
    ) -> anyhow::Result<UpsertOutcome> {
        // Persist the matcher-level vocabulary (`same|paraphrase|overlapping|
        // contradicts|distinct`) per spec §5, NOT the raw reranker relationship
        // string. The raw string is preserved in edge properties for debug.
        let column_verdict =
            verdict.map(|v| map_relationship(&v.relationship, v.strength).as_column_str());
        let mut features = serde_json::to_value(f)?;
        if let Some(basis) = basis {
            features[VERDICT_BASIS_KEY] = serde_json::to_value(basis)?;
        }
        let outcome = MatchCandidateRepo::upsert_conn(
            conn,
            lo,
            hi,
            f.score,
            features,
            status,
            Some(self.run_id),
            column_verdict,
            verdict.map(|v| v.rationale.as_str()),
        )
        .await?;
        if outcome.verdict_write_suppressed(column_verdict) {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                candidate_id = %outcome.id,
                run_id = %self.run_id,
                attempted = column_verdict.unwrap_or("-"),
                retained = outcome.verifier_verdict.as_deref().unwrap_or("-"),
                "verdict write suppressed: candidate already decided",
            );
        }
        Ok(outcome)
    }

    /// Record `action` on the pair's candidate row and, when `auto_promote` is
    /// set, write the edge the action calls for.
    ///
    /// A candidate that is already decided gets no edge, whatever its status:
    /// a rejection or a retirement says there is none to write, and a
    /// promotion wrote its own on the decide path.
    ///
    /// The row and the edge are one transaction, so a `promoted` row always has
    /// its edge.
    ///
    /// # Errors
    /// The upsert or the edge insert failing; neither is stored then.
    pub async fn act(
        &self,
        action: PolicyAction,
        a: Uuid,
        b: Uuid,
        f: &MatchFeatures,
        verdict: Option<Verdict>,
    ) -> anyhow::Result<ActOutcome> {
        self.act_on(action, a, b, f, verdict, None).await
    }

    /// [`Self::act`], keeping `basis` with the verdict.
    ///
    /// # Errors
    /// Those of [`Self::act`].
    pub async fn act_on(
        &self,
        action: PolicyAction,
        a: Uuid,
        b: Uuid,
        f: &MatchFeatures,
        verdict: Option<Verdict>,
        basis: Option<&VerdictBasis>,
    ) -> anyhow::Result<ActOutcome> {
        // Canonicalize: match_candidates has a CHECK (claim_a < claim_b).
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };

        // Verifier verdict + rationale are persisted on the row: the decide
        // paths read them, and once the pair is decided `run_pipeline` does not
        // ask the LLM about it again (spec §4). They go through
        // `MatchCandidateRepo::upsert` in the SAME statement as `status`, so
        // the `decided_at` guard covers the decision as a whole. Do not
        // reintroduce a follow-up UPDATE here: an out-of-band verdict write is
        // exactly the defect this replaced.

        // `auto_promote` gates BOTH the edge write (below) AND whether the
        // candidate is committed (`promoted`) or staged for human review
        // (`pending`). Before this, `auto_promote=false` left the row as
        // `promoted` with no edge — a half-state — and the `pending` review
        // queue (`decide_match_candidate`, `MatchCandidateRepo::list_pending`,
        // the API `pending[]` array) had no producer at all, so the whole
        // human-review surface was dead in normal operation.
        let promote_status = if self.auto_promote {
            "promoted"
        } else {
            "pending"
        };

        let (status, relationship) = match action {
            PolicyAction::AutoPromote => (promote_status, Some(CORROBORATES_RELATIONSHIP)),
            // Lowercase 'contradicts' — the directional factor graph
            // maps it to mutual_exclusion with strength 0. Shared with
            // the human-decide path (`decide_candidate` /
            // `decide_match_candidate`) via the constant so the two
            // producers of this edge cannot drift on casing; edge dedup
            // compares the relationship string exactly.
            PolicyAction::WriteContradicts => (promote_status, Some(CONTRADICTS_RELATIONSHIP)),
            PolicyAction::Reject => ("rejected", None),
        };
        let mut tx = self.pool.begin().await?;
        let candidate = self
            .upsert_candidate(&mut tx, lo, hi, f, status, verdict.as_ref(), basis)
            .await?;
        if let (false, true, Some(relationship)) =
            (candidate.decided, self.auto_promote, relationship)
        {
            let v = verdict.as_ref();
            self.write_edge(&mut tx, a, b, relationship, f, &candidate, v)
                .await?;
        }
        tx.commit().await?;
        Ok(if candidate.decided {
            ActOutcome::AlreadyDecided
        } else {
            ActOutcome::Recorded
        })
    }

    /// Insert a claim→claim edge, skipping if the same relationship already
    /// connects the two claims in either direction. Delegates the dedup SQL to
    /// [`EdgeRepository::create_symmetric_if_absent_conn`] so the bidirectional
    /// `WHERE NOT EXISTS` form lives in one place. The explicit existence check
    /// is the FAST PATH, not the guarantee: migrations 017/018 dropped the
    /// unique triple index, and migration 090's
    /// `edges_symmetric_relationship_uniq` is what replaces it. That index is
    /// keyed on the `"source": "cross_source_matcher"` marker this function's
    /// `properties` payload stamps, so a duplicate this guard cannot see — a
    /// concurrent re-run, or an edge whose ownership no longer follows its
    /// endpoints' — is refused by the constraint and resolved to "already
    /// linked" by the `ON CONFLICT DO NOTHING` behind the guard.
    #[allow(clippy::too_many_arguments)]
    async fn write_edge(
        &self,
        conn: &mut PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        f: &MatchFeatures,
        candidate: &UpsertOutcome,
        v: Option<&Verdict>,
    ) -> anyhow::Result<()> {
        // The words as the row holds them, not as the verifier gave them: the row
        // holds none about a sealed claim.
        let rationale = v.and(candidate.verifier_rationale.as_deref());
        let props = serde_json::json!({
            "matcher_run_id":     self.run_id,
            "score":              f.score,
            "features":           f,
            "candidate_id":       candidate.id,
            "verifier_verdict":   v.map(|x| &x.relationship),
            "verifier_rationale": rationale,
            "source":             "cross_source_matcher",
        });
        EdgeRepository::create_symmetric_if_absent_conn(conn, a, b, relationship, props).await?;
        Ok(())
    }
}
