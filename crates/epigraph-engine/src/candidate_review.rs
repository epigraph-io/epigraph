//! Committing and rejecting candidate claims and edges (migration 417,
//! backlog d24e7189).
//!
//! A candidate row is stored but moves no belief: the edge factor mint and
//! the recompute enqueue skip it in the database, and
//! [`auto_wire_ds_for_edge_with`](crate::edge_factor::auto_wire_ds_for_edge_with)
//! stores no edge-slot BBA for a candidate edge or for an edge out of a
//! candidate claim. The verbs here are the way a candidate should join the
//! graph, because only they also wire it (the database does not enforce
//! that: a writer that sets `candidate_state = 'committed'` with a plain
//! UPDATE gets the factor and the recompute from 417's triggers but no
//! edge-slot BBA. No factor backfill adds one to such a link; asserting the
//! link again does):
//!
//! * [`commit_edges`]: the edges' state goes to `committed` (stamped with who
//!   and when by the database), their factors are minted by 417's commit
//!   trigger, and each is wired as the normal write would have wired it: an
//!   edge-slot BBA from its source's belief, attributed to the source's
//!   author, then one refold per target;
//! * [`commit_claims`]: the claims go to `committed`, and every committed
//!   in-force edge OUT of each (skipped while it was a candidate) is wired the
//!   same way;
//! * [`reject_edges`] / [`reject_claims`]: the rows go to `rejected` with the
//!   reason, and stay; nothing is wired, ever.
//!
//! A commit first takes the locks under which a link and its source claim,
//! committed at the same time, are wired once whichever comes first
//! ([`CandidateStateRepository::lock_claims_for_commit`],
//! [`CandidateStateRepository::lock_edges_for_commit`]). A writer that takes no
//! link lock before its INSERT (the document ingest's walks) is outside that:
//! its link gets the BBA, but no factor when the claim is committed while the
//! writer's transaction is open.
//!
//! Every verb is bulk and runs on the caller's connection: in one transaction
//! the decision and its wiring land together or not at all. A commit whose
//! wire fails is an error ([`ReviewError::Wire`]), so the caller rolls back and
//! the rows still wait. Only rows the
//! viewer may WRITE are decided (the repo spends the write marker); an id that
//! is not a candidate the viewer can write is left alone and not reported.
//! [`commit_claims`] wires only the out-edges the reviewer can READ: an
//! out-edge in a group the reviewer cannot see is committed with its claim
//! (it gets its factor) but is not wired, and no factor backfill wires it
//! later; asserting the link again does.

use std::collections::BTreeSet;

use epigraph_db::{
    CandidateDecision, CandidateKind, CandidateStateRepository, DbError, DecidedEdge, LiveTwin,
};
use uuid::Uuid;

use crate::edge_factor::{
    refold_target_after_edge_wires, wire_edge_if_epistemic, EdgeFactorOutcome, TargetRefold,
};

/// What a review verb did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReviewOutcome {
    /// The rows the decision moved out of `candidate`.
    pub decided: Vec<Uuid>,
    /// The edges a commit wired (an edge-slot BBA stored).
    pub wired_edges: Vec<Uuid>,
    /// The targets whose cache was refolded after the wires.
    pub refolded_targets: Vec<Uuid>,
}

/// Why a review verb failed. Nothing of it committed if the caller rolls
/// back.
#[derive(Debug)]
pub enum ReviewError {
    /// The decision was refused or failed in the database (a 417 guard code,
    /// `CND04` / `CND05`, or a query failure).
    Db(DbError),
    /// An edge could not be wired: the decision would have stood without the
    /// edge's belief entry. `cause` is for the server's log; what the caller
    /// reads is [`unwired_link_message`].
    Wire { edge: Uuid, cause: String },
    /// A target's refold failed after the wires.
    Refold(String),
}

impl std::fmt::Display for ReviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "{e}"),
            Self::Wire { edge, cause } => write!(f, "wire after commit: edge {edge}: {cause}"),
            Self::Refold(e) => write!(f, "refold after commit: {e}"),
        }
    }
}

impl std::error::Error for ReviewError {}

/// What a caller is told when a commit cannot wire the link `edge`: which one,
/// so that the rest of the batch can be decided without it.
#[must_use]
pub fn unwired_link_message(edge: Uuid) -> String {
    format!("link {edge} could not be wired, so nothing was written; decide the others without it")
}

impl From<DbError> for ReviewError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

/// Commit the candidate edges among `ids` the viewer may write, and wire each.
///
/// # Errors
/// [`ReviewError::Db`] if the decision is refused; [`ReviewError::Wire`] if an
/// edge cannot be wired; [`ReviewError::Refold`] if a refold fails. The caller
/// rolls back, and the rows wait as before.
pub async fn commit_edges(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    reason: Option<&str>,
) -> Result<ReviewOutcome, ReviewError> {
    CandidateStateRepository::lock_edges_for_commit(&mut *conn, viewer, ids).await?;
    let decided = CandidateStateRepository::decide_edges(
        &mut *conn,
        viewer,
        ids,
        CandidateDecision::Commit,
        reason,
    )
    .await?;
    let mut out = ReviewOutcome {
        decided: decided.iter().map(|e| e.id).collect(),
        ..ReviewOutcome::default()
    };
    wire_and_refold(conn, viewer, &decided, &mut out).await?;
    Ok(out)
}

/// Commit the candidate claims among `ids` the viewer may write, and wire the
/// committed edges out of each.
///
/// # Errors
/// As [`commit_edges`].
pub async fn commit_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    reason: Option<&str>,
) -> Result<ReviewOutcome, ReviewError> {
    CandidateStateRepository::lock_claims_for_commit(&mut *conn, viewer, ids).await?;
    let decided = CandidateStateRepository::decide_claims(
        &mut *conn,
        viewer,
        ids,
        CandidateDecision::Commit,
        reason,
    )
    .await?;
    let mut edges = Vec::new();
    for claim_id in &decided {
        edges.extend(
            CandidateStateRepository::committed_out_edges(&mut *conn, viewer, *claim_id).await?,
        );
    }
    let mut out = ReviewOutcome {
        decided,
        ..ReviewOutcome::default()
    };
    wire_and_refold(conn, viewer, &edges, &mut out).await?;
    Ok(out)
}

/// Reject the candidate edges among `ids` the viewer may write, with
/// `reason` (required; the database refuses a blank one, `CND05`).
///
/// # Errors
/// [`ReviewError::Db`] if the decision is refused.
pub async fn reject_edges(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    reason: &str,
) -> Result<ReviewOutcome, ReviewError> {
    let decided = CandidateStateRepository::decide_edges(
        &mut *conn,
        viewer,
        ids,
        CandidateDecision::Reject,
        Some(reason),
    )
    .await?;
    Ok(ReviewOutcome {
        decided: decided.iter().map(|e| e.id).collect(),
        ..ReviewOutcome::default()
    })
}

/// Reject the candidate claims among `ids` the viewer may write, with
/// `reason` (required, `CND05`).
///
/// # Errors
/// [`ReviewError::Db`] if the decision is refused.
pub async fn reject_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    reason: &str,
) -> Result<ReviewOutcome, ReviewError> {
    let decided = CandidateStateRepository::decide_claims(
        &mut *conn,
        viewer,
        ids,
        CandidateDecision::Reject,
        Some(reason),
    )
    .await?;
    Ok(ReviewOutcome {
        decided,
        ..ReviewOutcome::default()
    })
}

/// Wire each edge as the normal write does (`was_created = false`: an edge
/// that already carries a BBA is not re-wired), deferring the refolds, then
/// refold each target that is owed one, once. Unlike that write it does not
/// drop a failed wire: a row is decided once, so the decision would stand with
/// no belief entry and could not be sent again.
async fn wire_and_refold(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    edges: &[DecidedEdge],
    out: &mut ReviewOutcome,
) -> Result<(), ReviewError> {
    let mut due = BTreeSet::new();
    for edge in edges {
        // The BBA's `source_agent_id` is the source claim's author, as the
        // edge routes attribute it; an unreadable or non-claim source wires
        // nothing.
        let Some(agent_id) = edge.source_agent_id else {
            continue;
        };
        let wire = wire_edge_if_epistemic(
            &mut *conn,
            viewer,
            false,
            edge.id,
            edge.source_id,
            &edge.source_type,
            edge.target_id,
            &edge.target_type,
            &edge.relationship,
            agent_id,
            TargetRefold::Deferred,
            None,
        )
        .await
        .map_err(|cause| ReviewError::Wire {
            edge: edge.id,
            cause: cause.to_string(),
        })?;
        if let Some(w) = wire {
            if w.outcome == EdgeFactorOutcome::Wired {
                out.wired_edges.push(edge.id);
            }
            if w.refold_due {
                due.insert(edge.target_id);
            }
        }
    }
    for target in due {
        if refold_target_after_edge_wires(&mut *conn, viewer, target)
            .await
            .map_err(ReviewError::Refold)?
        {
            out.refolded_targets.push(target);
        }
    }
    Ok(())
}

/// The most rows one review request decides.
pub const REVIEW_BATCH_MAX: usize = 500;

/// The longest reason a review request stores, in characters.
pub const REVIEW_REASON_MAX_CHARS: usize = 2000;

/// The relationships an edge can be staged with: the links between two claims
/// whose only effect waits for the commit. A structural relationship (a
/// decomposition, an alternative) changes how its endpoints read as soon as
/// the row exists, so it is not staged. Nor is `shifted_to`: the database
/// holds one per pair in force, so a waiting one would refuse the live link of
/// a writer who cannot see it.
pub const STAGEABLE_RELATIONSHIPS: &[&str] = &[
    "supports",
    "corroborates",
    "elaborates",
    "generalizes",
    "specializes",
    "contradicts",
    "refutes",
    "cites",
    "qualifies",
    "SAME_MEANING_AS",
];

/// Why a link with this canonical `relationship` and these `properties`
/// cannot be staged, or `None` when it can. A cross-source match is decided on
/// its own candidate (`decide_match_candidate`), and the database holds one
/// matcher link per pair, as it does for `shifted_to`.
#[must_use]
pub fn stage_refusal(relationship: &str, properties: Option<&serde_json::Value>) -> Option<String> {
    if !STAGEABLE_RELATIONSHIPS.contains(&relationship) {
        return Some(format!(
            "'{relationship}' cannot be staged for review; use one of: {}",
            STAGEABLE_RELATIONSHIPS.join(", ")
        ));
    }
    let source = properties
        .and_then(|p| p.get("source"))
        .and_then(|s| s.as_str());
    (source == Some("cross_source_matcher")).then(|| {
        "a cross-source match is reviewed on its match candidate, not staged as a link".to_string()
    })
}

/// A checked bulk decision on candidates of one kind, as the HTTP routes and
/// the MCP tools take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewRequest {
    kind: CandidateKind,
    decision: CandidateDecision,
    ids: Vec<Uuid>,
    reason: Option<String>,
}

/// A bulk decision applied: what [`ReviewOutcome`] reports, and the ids it
/// left alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewReport {
    pub outcome: ReviewOutcome,
    /// The requested ids that were not decided, in request order: not a
    /// candidate, not writable by the reviewer, or not there. Which of the
    /// three is not told, so an id the reviewer cannot read is not confirmed.
    pub not_decided: Vec<Uuid>,
    /// The rows a commit made live although another live row the reviewer can
    /// read already said the same. Both stand; the reviewer is told so one of
    /// them can be retired.
    pub live_twins: Vec<LiveTwin>,
}

impl ReviewRequest {
    /// Check a request: `decision` is `commit` or `reject`, `ids` holds 1 to
    /// [`REVIEW_BATCH_MAX`] ids (a repeated id counts once), a rejection gives
    /// a reason, and a reason is not blank or longer than
    /// [`REVIEW_REASON_MAX_CHARS`].
    ///
    /// # Errors
    /// The field at fault and why, before anything is read or written.
    pub fn new(
        kind: CandidateKind,
        decision: &str,
        ids: &[Uuid],
        reason: Option<&str>,
    ) -> Result<Self, (&'static str, String)> {
        let decision = match decision {
            "commit" => CandidateDecision::Commit,
            "reject" => CandidateDecision::Reject,
            _ => return Err(("decision", "must be 'commit' or 'reject'".to_string())),
        };
        if ids.is_empty() || ids.len() > REVIEW_BATCH_MAX {
            return Err(("ids", format!("must hold 1 to {REVIEW_BATCH_MAX} ids")));
        }
        let reason = reason.map(str::trim);
        if reason.is_some_and(str::is_empty)
            || (reason.is_none() && decision == CandidateDecision::Reject)
        {
            return Err((
                "reason",
                "a rejection needs a reason, and a reason must not be blank".to_string(),
            ));
        }
        if reason.is_some_and(|r| r.chars().count() > REVIEW_REASON_MAX_CHARS) {
            return Err((
                "reason",
                format!("must be at most {REVIEW_REASON_MAX_CHARS} characters"),
            ));
        }
        let mut seen = BTreeSet::new();
        Ok(Self {
            kind,
            decision,
            ids: ids.iter().copied().filter(|id| seen.insert(*id)).collect(),
            reason: reason.map(str::to_string),
        })
    }

    /// Apply the decision on `conn`, which the caller commits, or rolls back
    /// on an error: every row it decides, and its wiring, or none.
    ///
    /// # Errors
    /// As [`commit_edges`].
    pub async fn apply(
        &self,
        conn: &mut sqlx::PgConnection,
        viewer: &epigraph_db::visibility::Viewer,
    ) -> Result<ReviewReport, ReviewError> {
        let reason = self.reason.as_deref();
        let outcome = match (self.kind, self.decision) {
            (CandidateKind::Claim, CandidateDecision::Commit) => {
                commit_claims(conn, viewer, &self.ids, reason).await?
            }
            (CandidateKind::Edge, CandidateDecision::Commit) => {
                commit_edges(conn, viewer, &self.ids, reason).await?
            }
            // `new` refuses a rejection without a reason, and the database
            // refuses a blank one (CND05).
            (CandidateKind::Claim, CandidateDecision::Reject) => {
                reject_claims(conn, viewer, &self.ids, reason.unwrap_or_default()).await?
            }
            (CandidateKind::Edge, CandidateDecision::Reject) => {
                reject_edges(conn, viewer, &self.ids, reason.unwrap_or_default()).await?
            }
        };
        let decided: BTreeSet<Uuid> = outcome.decided.iter().copied().collect();
        let live_twins = if self.decision == CandidateDecision::Commit {
            CandidateStateRepository::live_twins(conn, viewer, self.kind, &outcome.decided).await?
        } else {
            Vec::new()
        };
        Ok(ReviewReport {
            live_twins,
            not_decided: self
                .ids
                .iter()
                .copied()
                .filter(|id| !decided.contains(id))
                .collect(),
            outcome,
        })
    }
}
