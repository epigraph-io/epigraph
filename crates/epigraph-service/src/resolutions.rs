//! Resolving a challenge or a conflict writes a claim (backlog 915dc064).
//!
//! [`resolve`] is the one act behind `POST /api/v1/challenges/:id/resolve`,
//! `POST /api/v1/conflicts/:a/:b/resolve` and the MCP `resolve_challenge`
//! tool. On the caller's stamped transaction it writes one resolution claim and
//! one pending challenge on each earlier resolution of the same subject that is
//! in force or still undecided. It writes nothing in answer to either, so it
//! does not recurse. Migration 471 decides who may resolve, where
//! the claim belongs and what is in force; see
//! `docs/architecture/resolutions-are-claims.md`.

use chrono::Utc;
use epigraph_core::{
    AgentId, Claim, Evidence, EvidenceType, Methodology, ReasoningTrace, TenancyDecl, TraceInput,
    TruthValue,
};
use epigraph_crypto::ContentHasher;
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AgentRepository, ChallengeRepository, ClaimRepository, DbError, EdgeRepository, EvidenceEdge,
    EvidenceRepository, ReasoningTraceRepository, ResolutionRepository, ResolutionSubject,
};
use sqlx::PgConnection;
use uuid::Uuid;

/// The label that says a claim is a resolution.
pub const RESOLUTION_LABEL: &str = "resolution";
/// What a claim that lost a conflict is told, on its challenge and wherever the
/// other claim may be unknown to the reader.
const NOT_UPHELD: &str = "This claim was not upheld when it was reviewed.";
/// What each earlier resolution is told by the challenge filed on it.
const COMPETES: &str = "A later resolution of the same subject disagrees with, or restates, this \
     one. Filed automatically; the later resolution claim is its ground.";
/// The label that keeps it out of embeddings, semantic recall and the novelty
/// gate, as every operational claim.
const OPERATIONAL_LABEL: &str = "telemetry";
/// A resolution claim's truth value: nobody has weighed it yet.
const RESOLUTION_TRUTH: f64 = 0.5;

/// What the resolver said, from the request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Decision<'a> {
    /// `accepted` or `rejected`. A conflict is always `accepted`: it accepts
    /// the challenge on the claim that lost.
    pub verdict: &'a str,
    /// The decision and its reasons, in words.
    pub reasoning: Option<&'a str>,
    /// What the resolver relied on. Absent: the challenge, by its id, or the
    /// words of the decision.
    pub evidence: Option<&'a str>,
    /// The request's free JSON, kept on the record and the challenge row.
    pub details: Option<&'a serde_json::Value>,
}

/// What a resolution wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub resolution_claim_id: Uuid,
    /// The challenge whose state shows the answer.
    pub decided_challenge_id: Uuid,
    /// The earlier resolutions this one challenges: the one in force first,
    /// then every undecided one. Empty when this one is in force at once.
    pub challenges_resolution_ids: Vec<Uuid>,
    /// The challenge filed on each, in the same order.
    pub filed_challenge_ids: Vec<Uuid>,
}

/// Resolve `subject` as `resolver`, on `conn`: a transaction stamped with
/// `resolver`'s viewer, which the caller commits.
///
/// # Errors
/// As `ClaimRepository::lock_claim_author`, before anything else;
/// as `ResolutionRepository::begin`, and whatever a claim, evidence, trace or
/// challenge write is refused with. The caller must then roll back.
pub async fn resolve(
    conn: &mut PgConnection,
    viewer: &Viewer,
    signer: Option<EdgeSigningKey<'_>>,
    resolver: Uuid,
    subject: ResolutionSubject,
    decision: Decision<'_>,
) -> Result<Resolved, DbError> {
    // Before `begin` locks the claims concerned: an ingest that holds this lock
    // may update one of them. The claim's text is its own (the act id below), so
    // its create has nothing else to wait for.
    ClaimRepository::lock_claim_author(&mut *conn, resolver).await?;
    let plan = ResolutionRepository::begin(&mut *conn, subject, decision.verdict).await?;

    let challenged = match subject {
        ResolutionSubject::Challenge(id) => {
            ChallengeRepository::get(&mut *conn, viewer, id).await?
        }
        ResolutionSubject::Conflict { .. } => None,
    };
    let words = words_of(&decision);
    let answer = match subject {
        ResolutionSubject::Challenge(_) => format!(
            "Resolution: a {} challenge was {}.",
            challenged
                .as_ref()
                .map_or("claim", |c| c.challenge_type.as_str())
                .replace('_', " "),
            decision.verdict
        ),
        // Its readers may not be able to read the other claim, or know of it.
        ResolutionSubject::Conflict { .. } if plan.own_home => {
            format!("Resolution: {NOT_UPHELD}")
        }
        ResolutionSubject::Conflict { .. } => {
            "Resolution: of two claims in conflict, one was upheld over the other.".to_string()
        }
    };
    let basis = decision
        .evidence
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
        // Its id, not its words: they are the challenger's, and stay where the
        // challenger's row is.
        .or_else(|| {
            challenged
                .as_ref()
                .map(|c| format!("The challenge weighed: {}.", c.id))
        })
        .unwrap_or_else(|| words.clone());
    // The act id makes two resolutions in the same words two claims: the
    // claim insert answers a repeat of the same text by the same author with
    // the claim it already has.
    let content = format!("{answer} {words} [resolution act {}]", Uuid::new_v4());
    let claim = write_claim(
        &mut *conn,
        viewer,
        signer,
        resolver,
        &plan.visibility,
        plan.owner_group_id,
        content,
        &words,
        basis,
    )
    .await?;

    // One challenge on each resolution it competes with, then, for a side of a
    // conflict that loses for the first time, the one that shows the answer.
    // Neither repeats the resolver's words, which only a reader of every claim
    // the resolution names may read.
    let losing = plan
        .decided_challenge_id
        .is_none()
        .then_some((plan.settled_claim_id, NOT_UPHELD));
    let mut filed = Vec::with_capacity(plan.challenges.len() + 1);
    for (on, why) in plan.challenges.iter().map(|r| (*r, COMPETES)).chain(losing) {
        filed.push(
            ChallengeRepository::create(
                &mut *conn,
                on,
                Some(resolver),
                "contradicting_evidence",
                why,
            )
            .await?,
        );
    }
    ResolutionRepository::record(
        &mut *conn,
        claim,
        subject,
        decision.verdict,
        &filed,
        decision.details,
    )
    .await?;

    let decided = match plan.decided_challenge_id {
        Some(id) => id,
        // The last one filed, above.
        None => filed.pop().ok_or_else(|| DbError::InvalidData {
            reason: "the resolution settled no challenge".to_string(),
        })?,
    };
    Ok(Resolved {
        resolution_claim_id: claim,
        decided_challenge_id: decided,
        challenges_resolution_ids: plan.challenges,
        filed_challenge_ids: filed,
    })
}

/// Mark a challenge `under_review`. Not a decision, so it writes no claim; it
/// is refused (`RSV04`) once the challenge has a resolution claim, because it
/// would put that answer aside with nothing to say who did so or why.
///
/// # Errors
/// As `ResolutionRepository::begin`.
pub async fn mark_under_review(
    conn: &mut PgConnection,
    challenge_id: Uuid,
    details: Option<&serde_json::Value>,
) -> Result<(), DbError> {
    const UNDER_REVIEW: &str = "under_review";
    ResolutionRepository::begin(
        &mut *conn,
        ResolutionSubject::Challenge(challenge_id),
        UNDER_REVIEW,
    )
    .await?;
    ChallengeRepository::resolve_as_claim_owner(&mut *conn, challenge_id, UNDER_REVIEW, details)
        .await
}

/// Set a challenge's status as the resolve routes of both transports take it:
/// [`mark_under_review`] for `under_review`, else [`resolve`].
///
/// # Errors
/// As those two.
pub async fn set_challenge_status(
    conn: &mut PgConnection,
    viewer: &Viewer,
    signer: Option<EdgeSigningKey<'_>>,
    resolver: Uuid,
    challenge_id: Uuid,
    decision: Decision<'_>,
) -> Result<Option<Resolved>, DbError> {
    if decision.verdict == "under_review" {
        mark_under_review(conn, challenge_id, decision.details).await?;
        return Ok(None);
    }
    resolve(
        conn,
        viewer,
        signer,
        resolver,
        ResolutionSubject::Challenge(challenge_id),
        decision,
    )
    .await
    .map(Some)
}

/// The decision in words: the reasoning, else a `reason` in the free JSON.
fn words_of(decision: &Decision<'_>) -> String {
    decision
        .reasoning
        .or_else(|| decision.details.and_then(|d| d["reason"].as_str()))
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .unwrap_or("The resolver gave no reasons.")
        .to_string()
}

/// Write the resolution claim with its labels, author edge, evidence and
/// trace, through the claim repository's shared insert.
///
/// The one place that inserts it: when `create_claim_idempotent` lives in
/// [`crate::claims`], only the insert and the `AUTHORED` edge below change.
/// No mass function is wired: a resolution is not evidence for or against
/// anything until someone says so.
#[allow(clippy::too_many_arguments)]
async fn write_claim(
    conn: &mut PgConnection,
    viewer: &Viewer,
    signer: Option<EdgeSigningKey<'_>>,
    resolver: Uuid,
    visibility: &str,
    owner_group: Uuid,
    content: String,
    words: &str,
    basis: String,
) -> Result<Uuid, DbError> {
    let agent = AgentId::from_uuid(resolver);
    let own_key = AgentRepository::get_by_id(&mut *conn, agent)
        .await?
        .ok_or_else(|| DbError::NotFound {
            entity: "Agent".to_string(),
            id: resolver,
        })?
        .public_key;
    let digest = ContentHasher::hash(content.as_bytes());
    let mut claim = Claim::new(
        content,
        agent,
        signer.map_or(own_key, |k| k.signer.public_key()),
        TruthValue::clamped(RESOLUTION_TRUTH),
    );
    claim.content_hash = digest;
    if let Some(k) = signer {
        claim.signature = Some(
            k.signer
                .sign_entity(epigraph_crypto::SignedEntity::Claim, &digest),
        );
    }
    let decl = if visibility == "public" {
        TenancyDecl::public(owner_group)
    } else {
        TenancyDecl::group(owner_group)
    };
    let (row, created) = ClaimRepository::create_or_get_signed(
        &mut *conn,
        viewer,
        &claim,
        decl,
        signer.map(|k| k.signer_id),
    )
    .await?;
    if !created {
        return Err(DbError::InvalidData {
            reason: "a resolution writes a new claim; this text is already one".to_string(),
        });
    }
    let id = row.id.as_uuid();
    ClaimRepository::update_labels_conn(
        &mut *conn,
        id,
        &[RESOLUTION_LABEL.to_string(), OPERATIONAL_LABEL.to_string()],
        &[],
    )
    .await?;
    EdgeRepository::create_if_not_exists_signed_conn(
        &mut *conn, signer, resolver, "agent", id, "claim", "AUTHORED", None, None, None,
    )
    .await?;
    let evidence = Evidence::new(
        agent,
        own_key,
        ContentHasher::hash(basis.as_bytes()),
        EvidenceType::Observation {
            observed_at: Utc::now(),
            method: "resolution".to_string(),
            location: None,
        },
        Some(basis),
        row.id,
    );
    EvidenceRepository::create(&mut *conn, &evidence, EvidenceEdge::supports(signer)).await?;
    let trace = ReasoningTrace::new(
        agent,
        own_key,
        Methodology::Heuristic,
        vec![TraceInput::Evidence { id: evidence.id }],
        RESOLUTION_TRUTH,
        words.to_string(),
    );
    ReasoningTraceRepository::create(&mut *conn, &trace, row.id).await?;
    ClaimRepository::update_trace_id_conn(&mut *conn, row.id, trace.id).await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_come_from_the_reasoning_then_the_reason_then_say_there_are_none() {
        let details = serde_json::json!({"reason": "the source was retracted"});
        let mut d = Decision {
            verdict: "accepted",
            reasoning: Some(" measured twice "),
            evidence: None,
            details: Some(&details),
        };
        assert_eq!(words_of(&d), "measured twice");
        d.reasoning = None;
        assert_eq!(words_of(&d), "the source was retracted");
        d.details = None;
        assert_eq!(words_of(&d), "The resolver gave no reasons.");
    }
}
