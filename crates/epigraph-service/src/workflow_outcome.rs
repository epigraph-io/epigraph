//! What an outcome report says about the step rows it could not attribute to
//! a step, shared by both transports of `report_hierarchical_outcome` (the
//! MCP tool and the HTTP route) so they say, and log, the same thing.
//!
//! Moved from `epigraph-mcp`'s `tools::workflow_hierarchical`, which
//! re-exports both items, so the HTTP route reaches them without depending on
//! the MCP crate (backlog c30363a8).
//!
//! It also builds and writes the outcome companion claim both transports of
//! `report_workflow_outcome` write on `index_outcome` (backlog c276b834).

use crate::errors::ServiceError;

/// The disclosure a report carries when some of its rows could not be
/// attributed to a step: which `step_index` values were recorded with a NULL
/// `step_claim_id`, and a warning saying why. `None` when every row resolved.
///
/// The warning names all THREE causes and never says which applied, and never
/// how many steps the plan has: telling "out of range" apart from "not visible
/// to you", or from a readable step whose plan position the caller cannot
/// prove (`WorkflowRepository::plan_step_claim_ids` returns only the provable
/// prefix; backlog 0f35c13b), would disclose that a step the caller cannot
/// read exists. Shared with
/// the HTTP route (`epigraph-api` `routes/workflows.rs`) so both transports
/// say the same thing.
#[must_use]
pub fn unresolved_steps_warning(unresolved: &[usize]) -> Option<String> {
    if unresolved.is_empty() {
        return None;
    }
    Some(format!(
        "{} step row(s) were recorded with a null step_claim_id: step_index {:?} did not match \
         a step of this workflow that you can read (the index is out of range, the step is not \
         visible to you, or its position in the plan cannot be established from the steps you \
         can read). The run and its counters were recorded.",
        unresolved.len(),
        unresolved
    ))
}

/// The message both transports log (`tracing::warn!`) when an outcome report
/// recorded step rows with a NULL `step_claim_id`. Like
/// [`unresolved_steps_warning`] it lists every cause and never says which
/// applied. Shared with the HTTP route (`epigraph-api` `routes/workflows.rs`).
pub const UNRESOLVED_STEPS_LOG: &str =
    "outcome report: behavioral_executions rows recorded with a NULL step_claim_id \
     (step_index out of range, the step is not visible to the reporter, or its position in the \
     plan cannot be established from the steps the reporter can read)";

// ── The outcome companion claim (`index_outcome`, backlog c276b834) ─────────
//
// Ruling (c31db63d, option b): a reported outcome becomes something `recall()`
// can find only when the reporter asks (`index_outcome: true`), as an ordinary
// claim OWNED BY THE REPORTER at the reporter's default visibility (the
// resolver `submit_claim` uses), built only from what the reporter supplied,
// and written in the report's own transaction. Shared by the MCP tool's two
// branches and the HTTP route, so all three write the same claim.

/// The most bytes of content a companion carries; the text is cut on a char
/// boundary below it.
pub const OUTCOME_COMPANION_MAX_BYTES: usize = 2048;

/// The label every companion carries beside `status` (the novelty gate's
/// generic status exemption, so successive near-identical reports are each
/// written).
pub const WORKFLOW_OUTCOME_LABEL: &str = "workflow-outcome";

/// The truth value a companion is written with: it records that a run was
/// reported, and says nothing for or against any claim, so it is
/// belief-neutral (no evidence, no mass function, no truth update).
pub const OUTCOME_COMPANION_TRUTH: f64 = 0.5;

/// The refusal `index_outcome: true` answers, with nothing written, when the
/// reporter's default team is one it writes only through its operator (owner
/// decision D-V3): the report's transaction is stamped for the reporter alone,
/// so the companion's insert would be refused there and roll the whole report
/// back. Both transports answer it.
pub const OUTCOME_COMPANION_VIA_OPERATOR: &str = "`index_outcome` writes the outcome claim at \
    your default visibility, and your default team is one you write only through your operator, \
    which this report's transaction cannot write. Report with index_outcome=false, or set a \
    default team you write yourself (set_default_group). Nothing was written";

/// One step of a report as its companion quotes it: the reporter's own account
/// of what happened. Deliberately no `planned` field: reporters copy the plan's
/// step text there, and a companion never quotes the plan.
#[derive(Debug, Clone, Copy)]
pub struct CompanionStep<'a> {
    pub step_index: usize,
    pub actual: &'a str,
    pub deviated: bool,
    pub deviation_reason: Option<&'a str>,
}

/// The companion's content: `Workflow outcome (<success|failure>, <date>):
/// <outcome_details>`, then one line per step the reporter described, capped
/// at [`OUTCOME_COMPANION_MAX_BYTES`]. Nothing of the plan (its goal, title or
/// step text) is in it: the companion's readers need not read the plan.
#[must_use]
pub fn companion_content(
    success: bool,
    date: chrono::NaiveDate,
    outcome_details: &str,
    steps: &[CompanionStep<'_>],
) -> String {
    use std::fmt::Write as _;
    let verdict = if success { "success" } else { "failure" };
    let mut text = format!(
        "Workflow outcome ({verdict}, {date}): {}",
        outcome_details.trim()
    );
    for step in steps {
        let _ = write!(text, "\nStep {}: {}", step.step_index, step.actual.trim());
        if step.deviated {
            match step
                .deviation_reason
                .map(str::trim)
                .filter(|r| !r.is_empty())
            {
                Some(reason) => {
                    let _ = write!(text, " (deviated: {reason})");
                }
                None => text.push_str(" (deviated)"),
            }
        }
        if text.len() > OUTCOME_COMPANION_MAX_BYTES {
            break;
        }
    }
    if text.len() > OUTCOME_COMPANION_MAX_BYTES {
        let mut cut = OUTCOME_COMPANION_MAX_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

/// The companion's labels: `status`, [`WORKFLOW_OUTCOME_LABEL`], and
/// `workflow:<id>` only when the plan is public (on a private plan the id would
/// tell the companion's readers that the plan exists).
#[must_use]
pub fn companion_labels(workflow_id: uuid::Uuid, plan_public: bool) -> Vec<String> {
    let mut labels = vec!["status".to_string(), WORKFLOW_OUTCOME_LABEL.to_string()];
    if plan_public {
        labels.push(format!("workflow:{workflow_id}"));
    }
    labels
}

/// The companion as a signed [`epigraph_core::Claim`] authored by `author`:
/// signed by `signer` (the transport's key) when there is one, whose public key
/// is then the row's key; else unsigned under `author_key`.
#[must_use]
pub fn companion_claim(
    content: String,
    author: uuid::Uuid,
    author_key: [u8; 32],
    signer: Option<&epigraph_crypto::AgentSigner>,
) -> epigraph_core::Claim {
    let key = signer.map_or(author_key, epigraph_crypto::AgentSigner::public_key);
    let mut claim = epigraph_core::Claim::new(
        content,
        epigraph_core::AgentId::from_uuid(author),
        key,
        epigraph_core::TruthValue::clamped(OUTCOME_COMPANION_TRUTH),
    );
    if let Some(signer) = signer {
        let digest = epigraph_crypto::ContentHasher::hash(claim.content.as_bytes());
        claim.content_hash = digest;
        claim.signature = Some(signer.sign_entity(epigraph_crypto::SignedEntity::Claim, &digest));
    }
    claim
}

/// A companion ready to write: built and signed, and its vector generated
/// (best-effort) before the report's transaction opened. Its owner and
/// visibility are resolved by [`write_outcome_companion`], on the report's
/// transaction, after an idempotency replay has had its chance to answer.
#[derive(Debug, Clone)]
pub struct OutcomeCompanion {
    /// Authored by the reporter (`claim.agent_id`), whose default the write
    /// resolves.
    pub claim: epigraph_core::Claim,
    /// The agent whose key signed `claim`, when it is signed.
    pub signer_id: Option<uuid::Uuid>,
    /// The pgvector literal of the content's embedding, if one was generated.
    pub embedding: Option<String>,
}

/// Take the dedup locks of the companion a report by `author` will write with
/// `content` (`ClaimRepository::lock_claim_any_visibility`: its declaration is not
/// resolved yet). A report calls it first in its transaction: a supersession or
/// an ingest holds such a lock when it updates a claim's row, and a report that updated the workflow's row first
/// would wait for the one while it holds the other (40P01).
///
/// # Errors
/// [`ServiceError::Repository`]: a refusal the caller can retry when a large
/// ingest by the same author kept the lock.
pub async fn lock_outcome_companion(
    conn: &mut sqlx::PgConnection,
    author: uuid::Uuid,
    content: &str,
) -> Result<(), ServiceError> {
    epigraph_db::ClaimRepository::lock_claim_any_visibility(
        conn,
        &epigraph_crypto::ContentHasher::hash(content.as_bytes()),
        author,
    )
    .await
    .map_err(ServiceError::Repository)
}

/// Write `companion` on `conn`, the report's own transaction (stamped for the
/// reporter, its locks taken by [`lock_outcome_companion`]): first the reporter's
/// default declaration, resolved with `ClaimRepository::resolve_write_decl` as `submit_claim` resolves an omitted
/// visibility, refused with [`OUTCOME_COMPANION_VIA_OPERATOR`] when it names
/// a team the reporter writes only through its operator; then the claim (a plain
/// insert, never a dedup: identical successive reports are two runs), its
/// labels, the reporter's AUTHORED edge, its vector, and a `cites` edge to the
/// workflow's claim when `viewer` reads one with that id. Returns the claim id.
///
/// A refused insert or label write fails the whole report (the caller drops
/// the transaction); a failed vector store or edge is logged and skipped, as
/// on every claim write.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a default reached only through the
/// operator, before anything is written; [`ServiceError::Repository`] for a
/// failed resolution or a refused insert or label write; and the edge
/// helper's errors.
pub async fn write_outcome_companion(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    companion: &OutcomeCompanion,
    workflow_id: uuid::Uuid,
    edge_key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    tool_name: &'static str,
) -> Result<uuid::Uuid, ServiceError> {
    use epigraph_db::{ClaimRepository, WorkflowRepository};
    let resolved = ClaimRepository::resolve_write_decl(
        &mut *conn,
        companion.claim.agent_id.as_uuid(),
        epigraph_core::VisibilityChoice::Default,
    )
    .await
    .map_err(ServiceError::Repository)?;
    if resolved.operator_grant.is_some() {
        return Err(ServiceError::InvalidParams(
            OUTCOME_COMPANION_VIA_OPERATOR.to_owned(),
        ));
    }
    let plan_public = WorkflowRepository::plan_is_public(&mut *conn, workflow_id)
        .await
        .map_err(ServiceError::Repository)?;
    let claim = ClaimRepository::create_strict_signed(
        &mut *conn,
        &companion.claim,
        resolved.decl,
        companion.signer_id,
    )
    .await
    .map_err(ServiceError::Repository)?;
    let claim_id = claim.id.as_uuid();
    ClaimRepository::update_labels_conn(
        &mut *conn,
        claim_id,
        &companion_labels(workflow_id, plan_public),
        &[],
    )
    .await
    .map_err(ServiceError::Repository)?;
    crate::claims::emit_verb_edge_best_effort(
        &mut *conn,
        claim.agent_id.as_uuid(),
        "agent",
        claim_id,
        "claim",
        "AUTHORED",
        Some(serde_json::json!({"tool": tool_name, "was_created": true})),
        tool_name,
        edge_key,
    )
    .await?;
    if let Some(pgvec) = companion.embedding.as_deref() {
        match ClaimRepository::store_embedding_if_unsealed(&mut *conn, viewer, claim_id, pgvec)
            .await
        {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                claim_id = %claim_id,
                tool = tool_name,
                "the outcome companion's vector matched no row; it is stored unembedded"
            ),
            Err(e) => tracing::warn!(
                claim_id = %claim_id,
                tool = tool_name,
                "the outcome companion's vector could not be stored: {e}"
            ),
        }
    }
    let workflow_claim = ClaimRepository::get_by_id(
        &mut *conn,
        viewer,
        epigraph_core::ClaimId::from_uuid(workflow_id),
    )
    .await
    .map_err(ServiceError::Repository)?;
    if workflow_claim.is_some() {
        crate::claims::emit_verb_edge_best_effort(
            &mut *conn,
            claim_id,
            "claim",
            workflow_id,
            "claim",
            "cites",
            Some(serde_json::json!({"tool": tool_name})),
            tool_name,
            edge_key,
        )
        .await?;
    }
    Ok(claim_id)
}

#[cfg(test)]
mod companion_tests {
    use super::*;

    fn date() -> chrono::NaiveDate {
        chrono::NaiveDate::from_ymd_opt(2026, 12, 14).expect("date")
    }

    #[test]
    fn content_names_the_verdict_date_details_and_the_reporters_steps() {
        let steps = [
            CompanionStep {
                step_index: 0,
                actual: "built it",
                deviated: false,
                deviation_reason: None,
            },
            CompanionStep {
                step_index: 2,
                actual: "skipped the lint",
                deviated: true,
                deviation_reason: Some("lint host down"),
            },
        ];
        assert_eq!(
            companion_content(false, date(), " gate red ", &steps),
            "Workflow outcome (failure, 2026-12-14): gate red\n\
             Step 0: built it\n\
             Step 2: skipped the lint (deviated: lint host down)"
        );
        assert_eq!(
            companion_content(true, date(), "ok", &[]),
            "Workflow outcome (success, 2026-12-14): ok"
        );
    }

    #[test]
    fn content_is_capped_on_a_char_boundary() {
        let details = "é".repeat(OUTCOME_COMPANION_MAX_BYTES);
        let text = companion_content(true, date(), &details, &[]);
        assert!(text.len() <= OUTCOME_COMPANION_MAX_BYTES, "{}", text.len());
        assert!(
            text.len() > OUTCOME_COMPANION_MAX_BYTES - 2,
            "{}",
            text.len()
        );
        let step = CompanionStep {
            step_index: 1,
            actual: "x",
            deviated: false,
            deviation_reason: None,
        };
        let many = vec![step; 2000];
        assert!(companion_content(true, date(), "d", &many).len() <= OUTCOME_COMPANION_MAX_BYTES);
    }

    #[test]
    fn only_a_public_plan_gives_the_workflow_id_label() {
        let id = uuid::Uuid::new_v4();
        assert_eq!(
            companion_labels(id, false),
            vec!["status".to_string(), "workflow-outcome".to_string()]
        );
        assert_eq!(
            companion_labels(id, true),
            vec![
                "status".to_string(),
                "workflow-outcome".to_string(),
                format!("workflow:{id}")
            ]
        );
        assert!(epigraph_core::labels::STATUS_CLAIM_LABELS.contains(&"status"));
    }
}
