//! The retraction cascade as an ADMINISTRATIVE act (migration 117, batch W10).
//!
//! # The rule
//!
//! A supersede, a dedup, a consolidation or a match-candidate retirement is
//! two things:
//!
//! * the CALLER's act -- retire its claim and insert the replacement, mark its
//!   duplicate, merge its sources -- which runs with the caller's own write
//!   authority on its own stamped transaction, exactly as before; and
//! * the CASCADE that follows -- re-pointing and retracting edges other writers
//!   asserted, moving, dropping and invalidating their edge-keyed BBAs, and
//!   re-deriving belief downstream -- which touches rows the caller does not
//!   own, and so runs with administrative authority: on the server's
//!   privileged maintenance connection, with that connection's bypass viewer,
//!   never with the caller's stamp.
//!
//! Every `apply_after_*` function here takes that maintenance connection. The
//! request paths (MCP `supersede_claim` / `mark_duplicate` /
//! `consolidate_claims`, and the matching HTTP routes) acquire it BEFORE
//! committing the act, commit the act, then call one of the `apply_after_*`
//! functions.
//!
//! # A match-candidate retirement has no caller's act
//!
//! Its act, the flip to `stale`, is administrative too: migration 118's
//! `match_candidates_stale_guard` refuses it on a non-privileged session. So
//! [`apply_match_retire`] runs the flip AND the cascade in one transaction on
//! the maintenance connection, with the applied row naming the caller, then
//! re-derives the belief of the pair's endpoints like the other causes do
//! (when the retirement withdrew anything). Without a maintenance connection
//! nothing about the candidate changes: the request path records the whole
//! retirement as deferred ([`record_deferral`], whose definer records the
//! candidate's status at that moment), and the replay carries it out only
//! while the candidate still has that status.
//!
//! # The audit trail
//!
//! * The repair and its [`EVENT_APPLIED`] row commit in ONE transaction on the
//!   maintenance connection, so an applied cross-owner repair never exists
//!   without the row naming the triggering principal ([`CascadeTrigger`]), the
//!   cause and what it touched (counts and ids).
//! * A repair that fails rolls back and writes [`EVENT_FAILED`], which the
//!   replay retries. A match-candidate retirement refused because the
//!   candidate was decided again can never apply: it writes an
//!   [`EVENT_RETIRED`] row with outcome [`OUTCOME_OBSOLETE`] instead, which
//!   closes it ([`CascadeState::Obsolete`]).
//! * The belief re-derivation that follows is best-effort (per claim) and
//!   writes its own [`EVENT_BELIEF`] row naming the applied row. After a
//!   supersession, one that reports an error is replayed
//!   ([`audit::BELIEF_STEP_FAILED`]).
//!
//! # What the CALLER is told
//!
//! The caller triggered the cascade but cannot read every row it touched: an
//! edge between another group's private claim and the caller's public one is
//! re-pointed with the rest. So the result a tool or route returns is filtered
//! to the caller's view: `cascade.touched` carries COUNTS only, the belief
//! report keeps only claim ids the caller's viewer can read (and drops any
//! error text naming anything else), and a failure's reason is generic. The
//! ids live in the audit rows, which only a privileged session reads.
//!
//! # No maintenance connection: deferred, never skipped
//!
//! A server without an explicitly configured maintenance DSN cannot run the
//! cascade. It still commits the caller's act, reports the cascade as
//! [`CascadeState::Deferred`] with a reason, and writes an
//! [`EVENT_DEFERRED`](epigraph_db::repos::admin_cascade::EVENT_DEFERRED)
//! row through [`record_deferral`] IN THE ACT'S OWN TRANSACTION, so the act and
//! its deferral commit together. Every repair re-verifies the committed act
//! and is idempotent, so [`replay_deferred`] runs the same `apply_after_*` call
//! on a maintenance connection later (`replay_deferred_cascades`, a CLI on the
//! operator's maintenance DSN). A match-candidate retirement commits no act:
//! its deferral is the whole request, and the replay runs
//! [`apply_match_retire`] against the status the deferral recorded.
//!
//! # Best-effort, like the belief cascade
//!
//! The act has committed by the time any of this runs. A failure here is
//! reported in the returned [`CascadeStatus`] (and in the audit row), never as
//! an `Err` that would tell the caller a committed write failed.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use epigraph_auth::claim_act::ClaimActRefusal;
use epigraph_db::repos::admin_cascade::{
    self as audit, WideningProgress, EVENT_APPLIED, EVENT_APPLIED_IDS, EVENT_BELIEF,
    EVENT_BELIEF_IDS, EVENT_CONTINUED, EVENT_FAILED, EVENT_RETIRED,
};
use epigraph_db::repos::match_candidate::RetirementOutcome;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, DbError, MatchCandidateRepo, RefusalKind};

use crate::retraction_cascade::{
    cascade_after_dedup, cascade_after_retraction, cascade_after_supersede, replay_widening,
    CascadeReport,
};

/// The reason a request path reports when it holds no maintenance connection,
/// which under operator decision D9 (batch W12a) is every request-serving
/// process: the cascade is deferred and the replay timer
/// (`epigraph-cascade-replay.timer`, `replay_deferred_cascades`) applies it.
///
/// Names no row: it reaches the caller. A client must not retry the act (a
/// retry hits "already superseded" / "already retired"); completion is
/// observable as the edges moving and beliefs changing.
pub const REASON_NOT_CONFIGURED: &str =
    "this server does not hold the administrative connection (operator decision D9); the \
     caller's act committed and the cascade across other writers' rows is applied by the \
     maintenance replay (normally within about two minutes)";

/// What triggered an administrative cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeCause {
    /// A claim was superseded by its author.
    Supersede,
    /// A claim was marked a duplicate of a canonical claim.
    Dedup,
    /// Two or more claims were consolidated into one merged claim.
    Consolidate,
    /// A promoted match candidate was retired: its matcher edge retracted, its
    /// derived factors, bp_messages and edge-keyed BBAs removed, and both
    /// endpoints' belief re-derived from the BBAs that survive.
    MatchRetire,
    /// An edge's owner retracted or deleted it (migration 120): every OTHER
    /// writer's edge-keyed BBA on it is removed administratively and the
    /// affected beliefs re-derived.
    EdgeRetract,
    /// A marked duplicate was un-marked: the dedup's repair reversed from its
    /// revert record, and both claims' belief re-derived. Never deferred
    /// (migration 117's deferral definer does not accept it), so an un-mark
    /// runs only where the maintenance connection is held.
    Undedup,
    /// A claim was retired as RETRACTED by a named current claim (migration
    /// 398, backlog 5f0c974a): nothing moves; the edge-keyed BBAs its outgoing
    /// edges froze onto current claims are invalidated and their holders
    /// re-derived ([`apply_after_retraction`]).
    Retraction,
    /// A publicize or a share widened claims' audience: the edge BBAs derived
    /// from their earlier values that the act's caller could not replace are
    /// replaced ([`apply_after_widening`]). The act's own audit row asks for
    /// it; there is no deferral row.
    Widening,
}

impl CascadeCause {
    /// The literal recorded in the audit row.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supersede => "supersede",
            Self::Dedup => "dedup",
            Self::Consolidate => "consolidate",
            Self::MatchRetire => "match_retire",
            Self::EdgeRetract => "edge_retract",
            Self::Undedup => "undedup",
            Self::Retraction => "retraction",
            Self::Widening => "widening",
        }
    }

    /// The inverse of [`Self::as_str`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "supersede" => Some(Self::Supersede),
            "dedup" => Some(Self::Dedup),
            "consolidate" => Some(Self::Consolidate),
            "match_retire" => Some(Self::MatchRetire),
            "edge_retract" => Some(Self::EdgeRetract),
            "undedup" => Some(Self::Undedup),
            "retraction" => Some(Self::Retraction),
            "widening" => Some(Self::Widening),
            _ => None,
        }
    }
}

/// The OAuth principal behind a request, where the transport has one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OauthPrincipal {
    /// The OAuth client that presented the token.
    pub client_id: Option<Uuid>,
    /// The human (or service) the token was issued to, when recorded.
    pub owner_id: Option<Uuid>,
    /// The agent the token carries, when it carries one.
    pub agent_id: Option<Uuid>,
}

/// The principal an authenticated call's token names, for the cascade's audit
/// row: its client, owner and agent, as the token carries them. Both
/// transports (HTTP routes and MCP tools) build it here, from the shared
/// `epigraph_auth::AuthContext`.
impl From<&epigraph_auth::AuthContext> for OauthPrincipal {
    fn from(auth: &epigraph_auth::AuthContext) -> Self {
        Self {
            client_id: Some(auth.client_id),
            owner_id: auth.owner_id,
            agent_id: auth.agent_id,
        }
    }
}

/// Where a replayed cascade came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayOrigin {
    /// The `cascade.deferred` / `cascade.admin_failed` row being replayed.
    pub deferred_event_id: Uuid,
    /// Who ran the replay (the operator-supplied label of the replay run).
    pub replayed_by: String,
}

/// Who triggered a cascade, and on what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CascadeTrigger {
    /// Why the cascade runs.
    pub cause: CascadeCause,
    /// The agent that called: the session principal of the act's stamped
    /// transaction, or on a recorded `claims:admin` borrow (migration 439) the
    /// calling admin, not the agent that lent its stamp. This is the audit
    /// row's `agent_id`.
    pub agent_id: Option<Uuid>,
    /// The OAuth principal behind the request, where present.
    pub oauth: Option<OauthPrincipal>,
    /// The retired claim (supersede), the duplicate (dedup), the merged claim
    /// (consolidate), the candidate (match retirement), or the act's audit row
    /// (widening).
    pub subject_id: Uuid,
    /// The replacement (supersede) or the canonical claim (dedup).
    pub object_id: Option<Uuid>,
    /// The retired sources of a consolidation; for an `edge_retract`, the
    /// claims whose own edge-keyed BBAs the owner's act deleted, as 120's
    /// deferral definer derived them from the session's rows (the caller
    /// names none; the replay re-derives their belief).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Uuid>,
    /// A match-candidate retirement's precondition: the candidate's status
    /// when the retirement was requested. The retirement is carried out only
    /// while the candidate still has it (or is already `stale`); see
    /// [`MatchCandidateRepo::retire_conn`]. A deferral's is recorded by the
    /// database, not by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_status: Option<String>,
    /// Set when this run replays a deferred or failed cascade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_of: Option<ReplayOrigin>,
}

impl CascadeTrigger {
    /// A trigger for a caller's act (not a replay, no consolidation sources).
    #[must_use]
    pub fn new(
        cause: CascadeCause,
        agent_id: Option<Uuid>,
        oauth: Option<OauthPrincipal>,
        subject_id: Uuid,
        object_id: Option<Uuid>,
    ) -> Self {
        Self {
            cause,
            agent_id,
            oauth,
            subject_id,
            object_id,
            sources: Vec::new(),
            candidate_status: None,
            replay_of: None,
        }
    }

    fn audit_details(&self) -> serde_json::Value {
        let mut trigger = serde_json::json!({
            "agent_id": self.agent_id,
            "oauth": self.oauth,
            "subject_id": self.subject_id,
            "object_id": self.object_id,
        });
        if !self.sources.is_empty() {
            trigger["sources"] = serde_json::json!(self.sources);
        }
        if let Some(status) = &self.candidate_status {
            trigger["candidate_status"] = serde_json::json!(status);
        }
        let mut details = serde_json::json!({
            "cause": self.cause.as_str(),
            "trigger": trigger,
            "migration": 117,
        });
        if let Some(r) = &self.replay_of {
            details["replay_of"] = serde_json::json!(r);
        }
        details
    }

    /// Rebuild the trigger an audit row recorded (for the replay). `None` when
    /// the row does not carry a well-formed trigger.
    #[must_use]
    pub fn from_audit(details: &serde_json::Value) -> Option<Self> {
        let cause = CascadeCause::parse(details.get("cause")?.as_str()?)?;
        let t = details.get("trigger")?;
        let uuid = |v: Option<&serde_json::Value>| -> Option<Uuid> {
            v.and_then(serde_json::Value::as_str)
                .and_then(|s| s.parse().ok())
        };
        let subject_id = uuid(t.get("subject_id"))?;
        let sources = match t.get("sources") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(v) => serde_json::from_value(v.clone()).ok()?,
        };
        let oauth = match t.get("oauth") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => serde_json::from_value(v.clone()).ok(),
        };
        Some(Self {
            cause,
            agent_id: uuid(t.get("agent_id")),
            oauth,
            subject_id,
            object_id: uuid(t.get("object_id")),
            sources,
            candidate_status: t
                .get("candidate_status")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            replay_of: None,
        })
    }
}

/// Whether the administrative cascade ran.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeState {
    /// The repair ran on the maintenance connection and committed with its
    /// audit row (`touched` counts what it did; per-claim belief failures are
    /// in the belief report's `errors`).
    Applied,
    /// It did not run: no maintenance connection. The act committed.
    #[default]
    Deferred,
    /// It started on the maintenance connection and its repair failed and
    /// rolled back. The act committed; the repair is idempotent and replayable.
    Failed,
    /// It can never apply, so it was CLOSED instead of failed: a
    /// match-candidate retirement whose candidate was decided again after the
    /// retirement was requested ([`apply_match_retire`]). Nothing changed, and
    /// the [`EVENT_RETIRED`] row it writes answers the pending cascade, so the
    /// replay does not retry it.
    Obsolete,
    /// A part of it ran and committed, and the replay goes on with the rest
    /// ([`apply_after_widening`]). Not a failure.
    Continued,
}

/// The `cascade` object a tool or route returns next to the caller's result.
///
/// This is the CALLER's copy: `touched` carries counts only and `reason` names
/// no row. The full record is the audit row `audit_event_id` names.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CascadeStatus {
    /// Applied, deferred, failed, (a match-candidate retirement only)
    /// obsolete, or (a widening act only) continued.
    pub status: CascadeState,
    /// Why it was deferred, failed or closed as obsolete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The `security_events` row recording it; `None` only when writing that
    /// row itself failed (and then `audit_error` says so), or when it is
    /// continued (each of its passes has a row of its own).
    pub audit_event_id: Option<Uuid>,
    /// The `security_events` row recording the belief re-derivation that
    /// followed an applied repair, when it could be written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_audit_event_id: Option<Uuid>,
    /// Set when an audit row could not be written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_error: Option<String>,
    /// What an applied cascade touched, as COUNTS (the ids are in the audit
    /// row).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub touched: Option<serde_json::Value>,
}

/// Record that `trigger`'s cascade was deferred, on `executor`.
///
/// A request path calls this on the CALLER's session, inside the act's own
/// transaction and after the act, so the act and its audit row commit
/// together (or neither does). The row is written by 117's
/// `epigraph_record_cascade_deferral` definer, which the replay trusts and a
/// session cannot bypass: `trigger.agent_id` must be the session principal,
/// and the act must be one the session made (see
/// [`epigraph_db::repos::admin_cascade::record_deferral`]). The row it writes
/// reads back through [`CascadeTrigger::from_audit`] as `trigger`. The reason
/// is the server's own text and names no row.
///
/// # Errors
/// The definer's refusal or the call's error; the caller propagates it, and
/// nothing commits.
pub async fn record_deferral<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    trigger: &CascadeTrigger,
    reason: &str,
) -> Result<CascadeStatus, DbError> {
    let oauth = trigger
        .oauth
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| DbError::InvalidData {
            reason: format!("the OAuth principal could not be encoded: {e}"),
        })?;
    let id = audit::record_deferral(
        executor,
        trigger.cause.as_str(),
        trigger.agent_id,
        trigger.subject_id,
        trigger.object_id,
        &trigger.sources,
        oauth.as_ref(),
        reason,
    )
    .await?;
    tracing::warn!(
        target: "tenancy.admin_cascade",
        cause = trigger.cause.as_str(),
        subject = %trigger.subject_id,
        audit_event_id = %id,
        "administrative cascade deferred: {reason}"
    );
    Ok(CascadeStatus {
        status: CascadeState::Deferred,
        reason: Some(reason.to_string()),
        audit_event_id: Some(id),
        ..CascadeStatus::default()
    })
}

/// The administrative session a claim act's cascade runs on, or its recorded
/// deferral: the core both transports' `admin_session_or_deferral` share.
///
/// `session` is what the transport's `admin_cascade_session` returned, asked
/// for BEFORE the caller's act commits. With one, it is handed back with a
/// default (not yet applied) status. With none (not configured, or not
/// usable: the `Err` is the reason), the deferral is recorded with
/// [`record_deferral`] inside the act's own transaction `tx`, stamped with the
/// caller's viewer, so the act and its audit row commit together.
///
/// # Errors
/// The deferral INSERT's error, unmapped: each transport answers it as its
/// own error type (CX03 as the caller's denial on supersede, anything else as
/// a fault), and nothing commits.
pub async fn session_or_record_deferral<'s>(
    session: Result<epigraph_db::MaintenanceSession<'s>, String>,
    tx: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
) -> Result<(Option<epigraph_db::MaintenanceSession<'s>>, CascadeStatus), DbError> {
    match session {
        Ok(session) => Ok((Some(session), CascadeStatus::default())),
        Err(reason) => {
            let status = record_deferral(&mut *tx, trigger, &reason).await?;
            Ok((None, status))
        }
    }
}

/// The database's refusal of a supersede ACT (`supersede_act_conn`),
/// classified by [`ClaimActRefusal::of_act`]: the one decision both
/// transports' `supersede_refusal` map onto their own error type.
///
/// Only a database error (`DbError::QueryFailed` carrying a driver
/// `Database` error) has a SQLSTATE and a message to read; every other
/// `DbError` is [`ClaimActRefusal::Other`].
#[must_use]
pub fn supersede_act_refusal(e: &DbError) -> ClaimActRefusal {
    database_refusal(e, ClaimActRefusal::of_act)
}

/// [`supersede_act_refusal`] for the cascade DEFERRAL a supersede records
/// ([`session_or_record_deferral`]'s error): [`ClaimActRefusal::of_deferral`],
/// so CX03 or a fault.
#[must_use]
pub fn cascade_deferral_refusal(e: &DbError) -> ClaimActRefusal {
    database_refusal(e, ClaimActRefusal::of_deferral)
}

/// `classify` over a database error's `(SQLSTATE, message)`, or over
/// `(None, "")` for any other `DbError`.
fn database_refusal(
    e: &DbError,
    classify: fn(Option<&str>, &str) -> ClaimActRefusal,
) -> ClaimActRefusal {
    match e {
        DbError::QueryFailed {
            source: sqlx::Error::Database(d),
        } => classify(d.code().as_deref(), d.message()),
        _ => classify(None, ""),
    }
}

/// Replace every array in `v` by its length, recursively: the caller's copy of
/// what a cascade touched.
fn counts_only(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Array(a) => serde_json::json!(a.len()),
        serde_json::Value::Object(o) => {
            serde_json::Value::Object(o.iter().map(|(k, v)| (k.clone(), counts_only(v))).collect())
        }
        other => other.clone(),
    }
}

/// Every UUID spelled inside `s`.
fn uuids_in(s: &str) -> Vec<Uuid> {
    s.split(|c: char| !(c.is_ascii_hexdigit() || c == '-'))
        .filter(|t| t.len() == 36)
        .filter_map(|t| t.parse().ok())
        .collect()
}

/// Filter a belief report to what `caller` may read: claim ids outside its
/// view are dropped, an error keeps only its context (the step and the ids it
/// ran on, never the error's own text; backlog f9acb220), and an error whose
/// context names anything but a claim or an edge it can read is replaced by a
/// generic line ([`caller_error_line`]). A bypass caller (a replay, a
/// maintenance job) gets the report unchanged. If the filter itself cannot
/// run, the caller gets no ids at all.
///
/// Edges count because the engine's per-edge savepoints (batch H-b) name the
/// edge a failed repair was keyed on ("repair claim C after invalidating edge
/// E"); an edge the caller can read reveals nothing outside its view, and
/// without this arm every such error lost the claim it names.
pub async fn report_for_caller(
    conn: &mut sqlx::PgConnection,
    caller: &Viewer,
    report: &CascadeReport,
) -> CascadeReport {
    if caller.is_bypass() {
        return report.clone();
    }
    let mut ids: Vec<Uuid> = report
        .targets
        .iter()
        .chain(&report.recomputed)
        .chain(&report.unbacked)
        .chain(&report.unchanged)
        .chain(&report.support_left_out)
        .copied()
        .collect();
    // Only the context's ids decide an entry (`caller_error_line`); ids inside
    // the error text never reach the caller.
    for e in &report.errors {
        ids.extend(uuids_in(
            e.split_once(": ").map_or("", |(context, _)| context),
        ));
    }
    ids.sort_unstable();
    ids.dedup();
    let visible = match visible_claims_and_edges(&mut *conn, caller, &ids).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                target: "tenancy.admin_cascade",
                error = %e,
                "the cascade report could not be filtered to the caller's view; withholding it"
            );
            return CascadeReport {
                invalidated_bbas: report.invalidated_bbas,
                retracted_key_kept: report.retracted_key_kept,
                errors: vec![
                    "the cascade report could not be filtered to the caller's view; the \
                     details are in the audit row"
                        .to_string(),
                ],
                ..CascadeReport::default()
            };
        }
    };
    let keep = |v: &[Uuid]| {
        v.iter()
            .copied()
            .filter(|id| visible.contains(id))
            .collect()
    };
    CascadeReport {
        targets: keep(&report.targets),
        invalidated_bbas: report.invalidated_bbas,
        recomputed: keep(&report.recomputed),
        unbacked: keep(&report.unbacked),
        unchanged: keep(&report.unchanged),
        errors: report
            .errors
            .iter()
            .map(|e| caller_error_line(e, |id| visible.contains(id)))
            .collect(),
        retracted_key_kept: report.retracted_key_kept,
        support_left_out: keep(&report.support_left_out),
    }
}

/// What a non-bypass caller is told about one [`CascadeReport::errors`] entry.
///
/// An entry is `"{context}: {error}"` (`CascadeReport::note_error`). The
/// context is the engine's own text: the step and the claim or edge ids it ran
/// on. The error is whatever the step returned, usually a driver error, which
/// can spell SQL, a constraint, a statement timeout or another writer's row.
/// The caller gets the context and a fixed tail; the full entry stays in the
/// server log and in the agent-less belief-ids audit row (`record_belief`).
/// Splitting at the first `": "` never shows error text: everything before
/// that separator was written by the context, which holds none.
///
/// An entry whose context names an id `visible` refuses, or that has no
/// context at all, becomes the generic line, with no ids in it.
fn caller_error_line(entry: &str, visible: impl Fn(&Uuid) -> bool) -> String {
    match entry.split_once(": ") {
        Some((context, _error)) if uuids_in(context).iter().all(visible) => {
            format!("{context}: failed; the details are in the audit row")
        }
        _ => "a cascade step failed on a row outside the caller's view; the details are in \
              the audit row"
            .to_string(),
    }
}

/// The subset of `ids` that `caller` can read as a claim or, failing that, as
/// an edge ([`report_for_caller`]). Only the ids not already visible as claims
/// are probed as edges, one at a time: a report names a handful of ids.
async fn visible_claims_and_edges(
    conn: &mut sqlx::PgConnection,
    caller: &Viewer,
    ids: &[Uuid],
) -> Result<HashSet<Uuid>, DbError> {
    let mut visible = ClaimRepository::visible_claim_ids(&mut *conn, caller, ids).await?;
    let rest: Vec<Uuid> = ids
        .iter()
        .copied()
        .filter(|id| !visible.contains(id))
        .collect();
    for id in rest {
        if epigraph_db::EdgeRepository::visible_to(&mut *conn, caller, id).await? {
            visible.insert(id);
        }
    }
    Ok(visible)
}

/// Filter a retirement outcome to what `caller` may read: endpoints and
/// retracted edges between claims outside its view are dropped.
pub async fn retirement_for_caller(
    conn: &mut sqlx::PgConnection,
    caller: &Viewer,
    outcome: &RetirementOutcome,
) -> RetirementOutcome {
    if caller.is_bypass() {
        return outcome.clone();
    }
    let mut ids: Vec<Uuid> = outcome.affected_claims.clone();
    for e in &outcome.retracted_edges {
        ids.push(e.source_id);
        ids.push(e.target_id);
    }
    ids.sort_unstable();
    ids.dedup();
    let visible = ClaimRepository::visible_claim_ids(&mut *conn, caller, &ids)
        .await
        .unwrap_or_default();
    let mut out = outcome.clone();
    out.affected_claims.retain(|id| visible.contains(id));
    out.retracted_edges
        .retain(|e| visible.contains(&e.source_id) && visible.contains(&e.target_id));
    out
}

/// The `details.reason_code` of an [`EVENT_FAILED`] row whose repair rolled
/// back. The other one is [`audit::BELIEF_STEP_FAILED`].
pub const FAILED_REASON_CODE: &str = "repair_failed";

/// The `epigraph_db::CALLER_REFUSAL_CODES` entry the database's message in
/// `error` opens with, never any of its text.
fn refusal_code(error: &str) -> Option<&'static str> {
    // `sqlx::Error`'s rendering, and `DbError::CheckViolation`'s (a 23514).
    ["error returned from database: ", " violated: "]
        .iter()
        .filter_map(|before| error.split_once(before))
        .find_map(|(_, message)| epigraph_db::caller_refusal_code(message))
}

/// Record a repair that failed (and rolled back), on the maintenance
/// connection, and build the caller's status: the reason it gets is generic.
///
/// The audit row carries a static reason ([`FAILED_REASON_CODE`] and the step
/// that failed), never the error: the row names the triggering agent, who can
/// read it, and the error is a driver error that can spell SQL, a constraint
/// or another writer's row (backlog 9d6f21c5). The error goes to the server
/// log. `step` is `&'static str` so only a literal can reach the row. The one
/// thing taken from the error is a reviewed refusal CODE it opens with
/// ([`refusal_code`]), itself a literal of `epigraph_db`'s list: it tells the
/// caller that a rule refused the repair (`TEN09`: an edge it would move is
/// declared private to a group the new endpoint leaves no room for), so a
/// replay fails the same way until that is settled.
async fn failed(
    admin: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
    step: &'static str,
    e: impl std::fmt::Display,
) -> CascadeStatus {
    let e = e.to_string();
    let code = refusal_code(&e).map_or(String::new(), |c| format!(" ({c})"));
    let reason = format!("{step} failed on the maintenance connection{code}");
    tracing::warn!(
        target: "tenancy.admin_cascade",
        cause = trigger.cause.as_str(),
        subject = %trigger.subject_id,
        error = %e,
        "{reason}"
    );
    let mut details = trigger.audit_details();
    details["outcome"] = serde_json::json!("failed");
    details["reason_code"] = serde_json::json!(FAILED_REASON_CODE);
    details["reason"] =
        serde_json::Value::String(format!("{reason}; the detail is in the server log"));
    let (audit_event_id, audit_error) =
        match audit::record(&mut *admin, EVENT_FAILED, trigger.agent_id, false, &details).await {
            Ok(id) => (Some(id), None),
            Err(e) => {
                tracing::error!(
                    target: "tenancy.admin_cascade",
                    cause = trigger.cause.as_str(),
                    subject = %trigger.subject_id,
                    error = %e,
                    "administrative cascade failed and its audit row could not be written"
                );
                (
                    None,
                    Some("the audit row could not be written; see the server log".to_string()),
                )
            }
        };
    CascadeStatus {
        status: CascadeState::Failed,
        reason: Some(format!("{reason}; {}", failed_consequence(trigger.cause))),
        audit_event_id,
        audit_error,
        ..CascadeStatus::default()
    }
}

/// What a failed repair of `cause` leaves behind, for the caller's reason
/// (backlog f58ea02a). A literal per cause: a match-candidate retirement
/// commits no caller's act (the flip is part of the repair), so the generic
/// "the caller's act committed" would misdescribe it.
const fn failed_consequence(cause: CascadeCause) -> &'static str {
    match cause {
        CascadeCause::MatchRetire => {
            "nothing was retired (the retirement runs on that connection or not at all), and \
             the request is replayable"
        }
        CascadeCause::Undedup => {
            "the un-mark rolled back with it; nothing changed (an un-mark is never deferred, so \
             it is not replayed: run it again)"
        }
        CascadeCause::Supersede
        | CascadeCause::Dedup
        | CascadeCause::Consolidate
        | CascadeCause::EdgeRetract
        | CascadeCause::Retraction => {
            "the caller's act committed, the repair rolled back and is replayable"
        }
        CascadeCause::Widening => {
            "the caller's act committed, and what the repair left is replayable"
        }
    }
}

/// `security_events.details.outcome` of the [`EVENT_RETIRED`] row that closes
/// an obsolete cascade ([`obsolete`]); an operator's retirement records
/// `retired_by_operator`.
pub const OUTCOME_OBSOLETE: &str = "obsolete";

/// The `reason_code` of that row.
pub const OBSOLETE_REASON_CODE: &str = "candidate_decided_again";

/// Close a cascade that can never apply instead of failing it (backlog
/// f58ea02a): write an [`EVENT_RETIRED`] row, which answers every open
/// deferred or failed row of the same cause and subject like an applied one
/// (so [`replay_deferred`] does not retry it), and build the caller's status.
///
/// The row is agent-less, as an operator's retirement is
/// ([`audit::retire_pending`]): privileged and admin sessions read it, the
/// triggering principal does not, so `reason` may name the subject. It carries
/// the trigger (and `replay_of`, when the replay closed it) like every cascade
/// row. `reason` is built by the caller from the trigger, never from the
/// database's error text. The caller's copy is generic.
async fn obsolete(
    admin: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
    reason: String,
    caller_reason: &'static str,
) -> CascadeStatus {
    tracing::info!(
        target: "tenancy.admin_cascade",
        cause = trigger.cause.as_str(),
        subject = %trigger.subject_id,
        "{reason}"
    );
    let mut details = trigger.audit_details();
    details["outcome"] = serde_json::json!(OUTCOME_OBSOLETE);
    details["reason_code"] = serde_json::json!(OBSOLETE_REASON_CODE);
    details["reason"] = serde_json::Value::String(reason);
    let (audit_event_id, audit_error) =
        match audit::record(&mut *admin, EVENT_RETIRED, None, true, &details).await {
            Ok(id) => (Some(id), None),
            Err(e) => {
                tracing::error!(
                    target: "tenancy.admin_cascade",
                    cause = trigger.cause.as_str(),
                    subject = %trigger.subject_id,
                    error = %e,
                    "an obsolete cascade could not be closed: its closing row was not written"
                );
                (
                    None,
                    Some("the audit row could not be written; see the server log".to_string()),
                )
            }
        };
    CascadeStatus {
        status: CascadeState::Obsolete,
        reason: Some(caller_reason.to_string()),
        audit_event_id,
        audit_error,
        ..CascadeStatus::default()
    }
}

/// Why a [`repair_with_audit!`] transaction rolled back. The repair's own
/// error keeps its [`DbError`] kind, so a caller can tell a permanent refusal
/// from a transient failure (backlog f58ea02a); `Display` is the text
/// [`failed`] logs.
#[derive(Debug)]
enum RepairError {
    /// The repair returned this error.
    Repair(DbError),
    /// The transaction, or an audit row written in it, failed.
    Around(String),
}

impl std::fmt::Display for RepairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Repair(e) => e.fmt(f),
            Self::Around(e) => f.write_str(e),
        }
    }
}

/// Run `repair` and write its [`EVENT_APPLIED`] row in ONE transaction on the
/// maintenance connection. Returns the repair's outcome and the row's id, or
/// a [`RepairError`] (the transaction rolled back; nothing of the repair or
/// the row committed).
macro_rules! repair_with_audit {
    ($admin:expr, $trigger:expr, |$tx:ident| $repair:expr, |$out:ident| $touched:expr) => {
        repair_with_audit!($admin, $trigger, |$tx| $repair, |$out| $touched, record: None)
    };
    ($admin:expr, $trigger:expr, |$tx:ident| $repair:expr, |$out:ident| $touched:expr,
     record: $record:expr) => {{
        let res: Result<_, RepairError> = async {
            let mut $tx = sqlx::Acquire::begin(&mut *$admin)
                .await
                .map_err(|e| RepairError::Around(e.to_string()))?;
            let $out = $repair.await.map_err(RepairError::Repair)?;
            let touched: serde_json::Value = $touched;
            let mut details = $trigger.audit_details();
            details["outcome"] = serde_json::json!("applied");
            // The applied row names the triggering principal (who could read
            // it before migration 169): it carries COUNTS. The ids the repair
            // moved -- other writers' edges among them -- go to an agent-less
            // companion row in the same transaction, when there are any.
            let counts = counts_only(&touched);
            let has_ids = counts != touched;
            details["touched"] = counts;
            let record: Option<serde_json::Value> = $record;
            let id = audit::record(&mut *$tx, EVENT_APPLIED, $trigger.agent_id, true, &details)
                .await
                .map_err(|e| RepairError::Around(format!("the audit row could not be written: {e}")))?;
            if has_ids {
                let ids = serde_json::json!({
                    "cause": $trigger.cause.as_str(),
                    "applied_event_id": id,
                    "subject_id": $trigger.subject_id,
                    "touched": &touched,
                });
                audit::record(&mut *$tx, EVENT_APPLIED_IDS, None, true, &ids)
                    .await
                    .map_err(|e| {
                        RepairError::Around(format!("the applied ids row could not be written: {e}"))
                    })?;
            }
            // The revert record names other writers' rows: its own row, which
            // the triggering principal cannot read (`audit::record_dedup_revert`),
            // committed with the applied row it belongs to.
            if let Some(record) = record {
                audit::record_dedup_revert(&mut *$tx, id, $trigger.subject_id, &record)
                    .await
                    .map_err(|e| {
                        RepairError::Around(format!("the revert record could not be written: {e}"))
                    })?;
            }
            $tx.commit().await.map_err(|e| RepairError::Around(e.to_string()))?;
            Ok(($out, id, touched))
        }
        .await;
        res
    }};
}

/// After an applied supersession whose belief step reported errors: write the
/// [`EVENT_FAILED`] row that keeps the cascade pending, so a replay runs it
/// again, and say so on `status`, which stays applied (the edges did move).
/// The errors themselves are in the belief rows and the server log.
///
/// The row is written after the applied row it must outlive
/// (`audit::pending_replays` reads the two by time).
async fn keep_belief_step_pending(
    admin: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
    applied_event_id: Uuid,
    report: &CascadeReport,
    status: &mut CascadeStatus,
) {
    if report.errors.is_empty() {
        return;
    }
    let reason = "the edges moved, but the belief step after it did not finish";
    let mut details = trigger.audit_details();
    details["outcome"] = serde_json::json!("failed");
    details["reason_code"] = serde_json::json!(audit::BELIEF_STEP_FAILED);
    details["reason"] = serde_json::json!(format!("{reason}; the detail is in the server log"));
    details["applied_event_id"] = serde_json::json!(applied_event_id);
    status.reason = Some(
        match audit::record(&mut *admin, EVENT_FAILED, trigger.agent_id, false, &details).await {
            Ok(_) => format!("{reason}; it is replayable"),
            Err(e) => {
                tracing::error!(
                    target: "tenancy.admin_cascade",
                    cause = trigger.cause.as_str(),
                    subject = %trigger.subject_id,
                    error = %e,
                    "the belief step failed and could not be recorded for a replay"
                );
                format!("{reason}, and that could not be recorded for a replay")
            }
        },
    );
}

/// The belief audit row's id, or why it could not be written.
type BeliefAudit = (Option<Uuid>, Option<String>);

/// Write the belief re-derivation's row after the applied repair (best-effort).
///
/// The row names the triggering principal (who could read it before migration
/// 169's `security_events_read`), so it carries [`belief_counts`]; the claim ids
/// and error texts go to an agent-less [`EVENT_BELIEF_IDS`] row, committed
/// with it in one transaction.
async fn record_belief(
    admin: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
    applied_event_id: Uuid,
    report: &CascadeReport,
) -> BeliefAudit {
    let mut details = trigger.audit_details();
    details["applied_event_id"] = serde_json::json!(applied_event_id);
    details["belief"] = belief_counts(report);
    let full = serde_json::json!({
        "invalidated_bbas": report.invalidated_bbas,
        "retracted_key_kept": report.retracted_key_kept,
        "targets": report.targets,
        "recomputed": report.recomputed,
        "unbacked": report.unbacked,
        "unchanged": report.unchanged,
        "support_left_out": report.support_left_out,
        "errors": report.errors,
    });
    let written: Result<Uuid, String> = async {
        let mut tx = sqlx::Acquire::begin(&mut *admin)
            .await
            .map_err(|e| e.to_string())?;
        let id = audit::record(
            &mut *tx,
            EVENT_BELIEF,
            trigger.agent_id,
            report.errors.is_empty(),
            &details,
        )
        .await
        .map_err(|e| e.to_string())?;
        let ids = serde_json::json!({
            "cause": trigger.cause.as_str(),
            "applied_event_id": applied_event_id,
            "belief_event_id": id,
            "subject_id": trigger.subject_id,
            "belief": full,
        });
        audit::record(&mut *tx, EVENT_BELIEF_IDS, None, true, &ids)
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(id)
    }
    .await;
    match written {
        Ok(id) => (Some(id), None),
        Err(e) => {
            tracing::error!(
                target: "tenancy.admin_cascade",
                cause = trigger.cause.as_str(),
                subject = %trigger.subject_id,
                error = %e,
                "belief re-derivation ran but its audit row could not be written"
            );
            (
                None,
                Some("the belief audit row could not be written; see the server log".to_string()),
            )
        }
    }
}

fn belief_counts(report: &CascadeReport) -> serde_json::Value {
    serde_json::json!({
        "invalidated_bbas": report.invalidated_bbas,
        "retracted_key_kept": report.retracted_key_kept,
        "targets": report.targets.len(),
        "recomputed": report.recomputed.len(),
        "unbacked": report.unbacked.len(),
        "unchanged": report.unchanged.len(),
        "support_left_out": report.support_left_out.len(),
        "errors": report.errors.len(),
    })
}

/// The applied status, the caller's copy.
fn applied(
    applied_event_id: Uuid,
    touched: &serde_json::Value,
    belief: Option<(&CascadeReport, BeliefAudit)>,
) -> CascadeStatus {
    let mut counts = counts_only(touched);
    let (belief_audit_event_id, audit_error) = match belief {
        Some((report, (id, err))) => {
            counts["belief"] = belief_counts(report);
            (id, err)
        }
        None => (None, None),
    };
    CascadeStatus {
        status: CascadeState::Applied,
        reason: None,
        audit_event_id: Some(applied_event_id),
        belief_audit_event_id,
        audit_error,
        touched: Some(counts),
    }
}

/// The supersede cascade: migrate the retired claim's edges onto the
/// replacement (the current head of its supersedes chain, should the
/// replacement have been superseded since:
/// [`ClaimRepository::migrate_superseded_edges_to_head_conn`]) and mint the
/// moved edges' BP factors (with its audit row, atomically), then invalidate
/// and re-derive the BBAs frozen from its interval ([`cascade_after_supersede`]).
///
/// `admin` must be the maintenance connection and `admin_viewer` its bypass
/// viewer (`MaintenanceSession::split`): the cascade walks downstream claims of
/// any owner, and a caller's viewer would hide other groups' rows from it.
/// `caller` is the triggering caller's viewer; the returned status and report
/// are filtered to it (see the module docs).
///
/// A belief step that reports an error leaves the cascade pending
/// ([`keep_belief_step_pending`]).
pub async fn apply_after_supersede(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    old_id: Uuid,
    new_id: Uuid,
) -> (CascadeStatus, CascadeReport) {
    // The migration and the regenerated BP factors of the edges it moved
    // commit together with the applied row: the retirement deleted the
    // predecessor's factors, and the INSERT-only factor trigger never sees the
    // migration's re-points.
    //
    // The edges go to the CURRENT head of `new_id`'s supersedes chain (backlog
    // 6a670eab): a replayed deferral's successor may have been superseded since
    // it was recorded. The factors and the belief cascade key on that head.
    // When the chain was followed, the claims after `new_id` are listed under
    // `superseded_onto` (the applied row carries their count, its ids row the
    // claims, the head last): they are other writers' claims.
    let repaired = repair_with_audit!(
        admin,
        trigger,
        |tx| async {
            let (m, chain) = ClaimRepository::migrate_superseded_edges_to_head_conn(
                &mut tx,
                admin_viewer,
                old_id,
                new_id,
            )
            .await?;
            let head = chain.last().copied().unwrap_or(new_id);
            let moved: Vec<Uuid> = m.retargeted.iter().chain(&m.resourced).copied().collect();
            let slots =
                ClaimRepository::regenerate_superseded_edge_factors_conn(&mut tx, head, &moved)
                    .await?;
            Ok::<_, DbError>((m, slots, chain))
        },
        |m| {
            let mut touched = serde_json::json!({
                "edges_retargeted": m.0.retargeted,
                "edges_resourced": m.0.resourced,
                "factors_minted": m.1,
            });
            if m.2.len() > 1 {
                touched["superseded_onto"] = serde_json::json!(&m.2[1..]);
            }
            touched
        }
    );
    let ((_, _, chain), applied_id, touched) = match repaired {
        Ok(r) => r,
        Err(e) => {
            return (
                failed(admin, trigger, "the supersede edge migration", e).await,
                CascadeReport::default(),
            )
        }
    };
    let head = chain.last().copied().unwrap_or(new_id);
    let report = cascade_after_supersede(&mut *admin, admin_viewer, old_id, head).await;
    let belief = record_belief(admin, trigger, applied_id, &report).await;
    let mut status = applied(applied_id, &touched, Some((&report, belief)));
    keep_belief_step_pending(admin, trigger, applied_id, &report, &mut status).await;
    (status, report_for_caller(admin, caller, &report).await)
}

/// The retraction cascade (migration 398, backlog 5f0c974a): re-verify the
/// committed retraction record ([`ClaimRepository::retraction_recorded_conn`],
/// with its audit row, atomically; nothing moves, so the applied row touches
/// nothing), then invalidate the edge-keyed BBAs the retired claim's outgoing
/// edges froze onto current claims and re-derive their holders
/// ([`cascade_after_retraction`]). A retraction that is not (or no longer)
/// recorded fails with a state refusal and repairs nothing.
/// `admin` / `admin_viewer` / `caller` as for [`apply_after_supersede`].
pub async fn apply_after_retraction(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    retracted: Uuid,
    retracted_by: Uuid,
) -> (CascadeStatus, CascadeReport) {
    let repaired = repair_with_audit!(
        admin,
        trigger,
        |tx| async {
            if ClaimRepository::retraction_recorded_conn(&mut tx, retracted, retracted_by).await? {
                Ok::<_, DbError>(())
            } else {
                // State: the claim is not retired as a retraction by
                // `retracted_by`; nothing is invalidated on its behalf.
                Err(DbError::Refused {
                    kind: RefusalKind::State,
                    message: format!(
                        "no committed retraction of {retracted} by {retracted_by} is recorded"
                    ),
                })
            }
        },
        |_m| serde_json::json!({})
    );
    let ((), applied_id, touched) = match repaired {
        Ok(r) => r,
        Err(e) => {
            return (
                failed(admin, trigger, "the retraction record check", e).await,
                CascadeReport::default(),
            )
        }
    };
    let report = cascade_after_retraction(&mut *admin, admin_viewer, retracted).await;
    let belief = record_belief(admin, trigger, applied_id, &report).await;
    let status = applied(applied_id, &touched, Some((&report, belief)));
    (status, report_for_caller(admin, caller, &report).await)
}

/// The widening cascade: what a publicize or a share left on claims its caller
/// could not write or read ([`replay_widening`]), for the act audit row
/// `trigger.subject_id` names. Run by [`replay_deferred`] on the maintenance
/// connection; the act's caller is told nothing of it.
///
/// **Passes.** It walks up to `limit` claims
/// ([`crate::retraction_cascade::MAX_REPLAY_DOWNSTREAM`]) in one transaction. A
/// pass that leaves something commits with an [`EVENT_CONTINUED`] row that says
/// where the next one starts, and answers [`CascadeState::Continued`]. The last
/// one commits before its applied row: should that row fail, its walk is
/// repeated, which derives the same values again.
///
/// **Rounds.** A client transaction that read a claim's value before the act,
/// or before a pass, changed it can commit a BBA derived from it afterwards,
/// where the walk could not see it. So a walk is followed by another one when
/// it changed a value, or when such transactions
/// ([`audit::open_writers`]) were open as it began, and that one starts only
/// once the transactions open at that moment have ended. Until then the act
/// waits: it is not answered, takes no part in a run, and is listed with the
/// server processes it waits for ([`ReplayReport::waiting`]). Which
/// transactions they are is fixed when they are listed, so later ones do not
/// prolong the wait, and what the first walk could repair is repaired at once.
/// A graph without cycles settles in one walk; for the others
/// [`MAX_WIDENING_ROUNDS`] ends the repetition, with a BBA at most one step
/// behind.
///
/// A pass waits [`REPLAY_LOCK_WAIT_MS`] for a row such a transaction holds,
/// then leaves the act to wait in the same way, so one act does not hold up
/// the run.
pub async fn apply_after_widening(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    trigger: &CascadeTrigger,
    limit: usize,
) -> CascadeStatus {
    let one_pass = None::<fn(&CascadeReport, usize)>;
    walk_after_widening(admin, admin_viewer, trigger, limit, one_pass).await
}

/// The most claims one transaction of [`follow_operator_move`] locks and
/// refolds, fewer than a replay's ([`crate::retraction_cascade::MAX_REPLAY_DOWNSTREAM`]):
/// writers of those claims wait for it.
const MAX_FOLLOW_DOWNSTREAM: usize = 250;

/// Refold at once what the operator's batch recorded as `act_event_id` left to
/// refold ([`audit::record_operator_move`]), with the claims downstream: the
/// replay's own passes ([`apply_after_widening`]), one after the other. Call it
/// on the maintenance connection right after the batch has committed, outside any
/// transaction. What it does not finish, or a command that dies before it leaves,
/// is the scheduled replay's: the record is the same. `each_part` is called after
/// each part but the last, with what is done and how many claims are left to go on
/// from.
pub async fn follow_operator_move(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    act_event_id: Uuid,
    each_part: impl FnMut(&CascadeReport, usize),
) -> CascadeStatus {
    let trigger = CascadeTrigger::new(CascadeCause::Widening, None, None, act_event_id, None);
    let limit = MAX_FOLLOW_DOWNSTREAM;
    walk_after_widening(admin, admin_viewer, &trigger, limit, Some(each_part)).await
}

/// [`apply_after_widening`]; with `each_part`, a pass that leaves something is
/// followed by the next one, and `each_part` is told what is done and how many
/// claims are left to go on from.
async fn walk_after_widening(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    trigger: &CascadeTrigger,
    limit: usize,
    mut each_part: Option<impl FnMut(&CascadeReport, usize)>,
) -> CascadeStatus {
    let mut report = CascadeReport::default();
    loop {
        let (more, reason) = match walk_once(admin, admin_viewer, trigger, limit).await {
            Ok((pass, WalkEnd::Settled)) => {
                add_pass(&mut report, pass);
                break;
            }
            Ok((pass, WalkEnd::Again)) => {
                add_pass(&mut report, pass);
                continue;
            }
            Ok((pass, WalkEnd::Part(left))) => match each_part.as_mut() {
                Some(tell) => {
                    add_pass(&mut report, pass);
                    tell(&report, left);
                    continue;
                }
                None => (
                    pass,
                    "a part of the repair committed; the next replay goes on from it",
                ),
            },
            Ok((pass, WalkEnd::Waits)) => (
                pass,
                "the repair waits for client transactions that were open when a value changed",
            ),
            Err(e) => return failed(admin, trigger, "the widening repair", e).await,
        };
        add_pass(&mut report, more);
        return CascadeStatus {
            status: CascadeState::Continued,
            reason: Some(reason.to_string()),
            touched: Some(widening_counts(&report)),
            ..CascadeStatus::default()
        };
    }
    let recorded = repair_with_audit!(
        admin,
        trigger,
        |tx| async { Ok::<_, DbError>(report) },
        |r| widening_counts(&r)
    );
    let (report, applied_id, touched) = match recorded {
        Ok(r) => r,
        Err(e) => return failed(admin, trigger, "the widening repair's record", e).await,
    };
    let belief = record_belief(admin, trigger, applied_id, &report).await;
    applied(applied_id, &touched, Some((&report, belief)))
}

/// The most rounds ([`apply_after_widening`]) that follow one another only
/// because the one before changed a value. Without a cycle the second changes
/// nothing; around one, each brings the values closer to where they settle.
const MAX_WIDENING_ROUNDS: i64 = 20;

/// How long a pass of the widening repair waits for one lock, in milliseconds.
const REPLAY_LOCK_WAIT_MS: u32 = 15_000;

/// What PostgreSQL's message says of a statement `lock_timeout` ended.
pub(crate) const LOCK_WAIT_RAN_OUT: &str = "due to lock timeout";

/// How one step of [`apply_after_widening`] ended.
enum WalkEnd {
    /// Nothing is left to do.
    Settled,
    /// The walk ended, and another one is to follow.
    Again,
    /// The pass left so many claims to the next one to go on from.
    Part(usize),
    /// Client transactions have to end first.
    Waits,
}

/// One step of [`apply_after_widening`]: a pass, or finding that it has to
/// wait. What it learned is in an [`EVENT_CONTINUED`] row, unless it settled or
/// still waits.
async fn walk_once(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    trigger: &CascadeTrigger,
    limit: usize,
) -> Result<(CascadeReport, WalkEnd), DbError> {
    let act = trigger.subject_id;
    let nothing = CascadeReport::default;
    let so_far = audit::widening_progress(&mut *admin, act)
        .await?
        .unwrap_or_default();
    let starts_round = so_far.next.is_empty();
    // The transactions this round has to be repeated for.
    let open_at_start = match &so_far.writers {
        Some(writers) if so_far.waiting => {
            if !audit::still_open(&mut *admin, writers).await?.is_empty() {
                return Ok((nothing(), WalkEnd::Waits));
            }
            // A round that begins now sees all they committed.
            if starts_round {
                Vec::new()
            } else {
                writers.clone()
            }
        }
        Some(writers) => writers.clone(),
        None => {
            let open = audit::open_writers(&mut *admin).await?;
            if so_far.pass > 0 && !open.is_empty() {
                let wait = WideningProgress {
                    pass: so_far.pass + 1,
                    writers: Some(open),
                    waiting: true,
                    ..so_far
                };
                record_progress(admin, trigger, &wait, None).await?;
                return Ok((nothing(), WalkEnd::Waits));
            }
            open
        }
    };

    let mut tx = sqlx::Acquire::begin(&mut *admin).await?;
    audit::bound_lock_waits(&mut *tx, REPLAY_LOCK_WAIT_MS).await?;
    let pass = match replay_widening(&mut tx, admin_viewer, act, &so_far, limit).await {
        Ok(pass) => pass,
        Err(e) => {
            tx.rollback().await?;
            let holders = if e.to_string().contains(LOCK_WAIT_RAN_OUT) {
                audit::open_writers(&mut *admin).await?
            } else {
                Vec::new()
            };
            if holders.is_empty() {
                return Err(e);
            }
            let wait = WideningProgress {
                pass: so_far.pass + 1,
                writers: Some(open_at_start.into_iter().chain(holders).collect()),
                waiting: true,
                ..so_far
            };
            record_progress(admin, trigger, &wait, None).await?;
            return Ok((nothing(), WalkEnd::Waits));
        }
    };
    let changed = so_far.changed || pass.changed;
    let part = !pass.next.is_empty();
    let round_again = changed && so_far.round + 1 < MAX_WIDENING_ROUNDS;
    if !part && !round_again && open_at_start.is_empty() {
        tx.commit().await?;
        return Ok((pass.report, WalkEnd::Settled));
    }
    let progress = WideningProgress {
        pass: so_far.pass + 1,
        next: pass.next,
        walked: pass.walked,
        round: so_far.round + i64::from(!part),
        changed: part && changed,
        // After a change they are listed once it is committed.
        writers: (part || !round_again).then_some(open_at_start),
        waiting: !part && !round_again,
        shown: (so_far.shown.into_iter())
            .filter(|(id, _)| pass.refold.contains(id))
            .collect(),
        refold: pass.refold,
        rescope: Vec::new(),
    };
    record_progress(&mut tx, trigger, &progress, Some(&pass.report)).await?;
    tx.commit().await?;
    let end = if part {
        WalkEnd::Part(progress.next.len())
    } else {
        WalkEnd::Again
    };
    Ok((pass.report, end))
}

/// Add what `pass` did to `report`.
fn add_pass(report: &mut CascadeReport, pass: CascadeReport) {
    report.invalidated_bbas += pass.invalidated_bbas;
    for (all, more) in [
        (&mut report.targets, pass.targets),
        (&mut report.recomputed, pass.recomputed),
    ] {
        all.extend(more);
        all.sort_unstable();
        all.dedup();
    }
}

/// What the widening repair touched, in counts.
fn widening_counts(report: &CascadeReport) -> serde_json::Value {
    serde_json::json!({
        "bbas_invalidated": report.invalidated_bbas,
        "claims_refolded": report.recomputed.len(),
    })
}

/// Write the [`EVENT_CONTINUED`] row of `trigger`'s act: how far its repair
/// has come, and what the pass it belongs to touched. It names claims only the
/// maintenance connection may read, so it carries no agent.
async fn record_progress(
    tx: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
    progress: &WideningProgress,
    pass: Option<&CascadeReport>,
) -> Result<Uuid, DbError> {
    let mut details = trigger.audit_details();
    details["outcome"] = serde_json::json!("continued");
    details["progress"] = serde_json::json!(progress);
    if let Some(report) = pass {
        details["touched"] = widening_counts(report);
    }
    audit::record(tx, EVENT_CONTINUED, None, true, &details).await
}

/// The dedup cascade: repair the edge and derived-record layers
/// ([`ClaimRepository::repair_marked_duplicate_conn`], with its audit row,
/// atomically), then recompute and re-derive ([`cascade_after_dedup`]).
/// `admin` / `admin_viewer` / `caller` as for [`apply_after_supersede`].
pub async fn apply_after_dedup(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    dup_id: Uuid,
    canonical_id: Uuid,
) -> (CascadeStatus, CascadeReport) {
    use epigraph_core::ClaimId;
    let repaired = repair_with_audit!(
        admin,
        trigger,
        |tx| ClaimRepository::repair_marked_duplicate_conn(
            &mut tx,
            ClaimId::from_uuid(dup_id),
            ClaimId::from_uuid(canonical_id),
        ),
        |r| serde_json::json!({
            "edges_retracted": r.retracted_edges,
            "edges_retargeted": r.retargeted_edges,
            "edges_resourced": r.resourced_edges.iter().map(|(id, _, _)| *id).collect::<Vec<_>>(),
            "bbas_deleted_with_retracted_edges": r.deleted_bbas,
            "bbas_moved": r.moved_bbas,
            "duplicate_copies_dropped": r.dropped_duplicate_copies,
            "false_bindings_not_copied": r.skipped_false_bindings,
            "bbas_pooled": r.pooled_bbas.len(),
            "bbas_kept_on_duplicate": r.kept_on_duplicate.len(),
            "bbas_kept_on_duplicate_by_retracted_holder": r.kept_on_duplicate_by_retracted_holder.len(),
            "bbas_rekeyed_onto_dedup_slot": r.rekeyed_bbas.len(),
            "bbas_live_left_on_duplicate": r.live_rows_left_on_duplicate.len(),
        }),
        record: serde_json::to_value(&r.revert).ok()
    );
    let (repair, applied_id, touched) = match repaired {
        Ok(r) => r,
        Err(e) => {
            return (
                failed(admin, trigger, "the dedup repair", e).await,
                CascadeReport::default(),
            )
        }
    };
    let report = cascade_after_dedup(&mut *admin, admin_viewer, canonical_id, &repair).await;
    let belief = record_belief(admin, trigger, applied_id, &report).await;
    let status = applied(applied_id, &touched, Some((&report, belief)));
    (status, report_for_caller(admin, caller, &report).await)
}

/// What [`apply_unmark`] did, the caller's copy.
#[derive(Debug, Clone, Serialize)]
pub struct UnmarkOutcome {
    /// The canonical the claim had been marked a duplicate of.
    pub canonical_id: Uuid,
    /// The canonical the duplicate was restored against: `canonical_id`, or
    /// the claim that replaced it since (supersession or consolidation,
    /// followed to the current one; operator ruling R-11).
    pub current_canonical_id: Uuid,
    /// The administrative cascade's status (`touched` holds counts only).
    pub cascade: CascadeStatus,
}

/// Why an un-mark changed nothing (its transaction rolled back).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnmarkRefusal {
    /// The act refused, by design: the claim is not a dedup-marked duplicate,
    /// its mark is not the one the caller was checked against, or the chain
    /// moved since. `kind` decides the transport's answer, as for any
    /// [`epigraph_db::DbError::Refused`] (input 400, authority 403, state 409),
    /// and `message` is text written for the caller. Only a designed refusal
    /// is an `Act`: any other error of the act is [`Self::Failed`], so driver
    /// text never reaches a caller as a refusal's reason (backlog dca9ed56).
    Act {
        kind: epigraph_db::RefusalKind,
        message: String,
    },
    /// No applied repair record and no open cascade for this mark, and it is
    /// not a legacy mark the operator backfill gave its identity edge: there is
    /// nothing to reverse it from.
    NoRecord,
    /// Any other failure of the reversal or its audit row.
    Failed(String),
}

impl std::fmt::Display for UnmarkRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Act { message, .. } => f.write_str(message),
            Self::NoRecord => f.write_str(
                "there is no record of this dedup's repair (it was repaired before revert \
                 records existed, or not through the administrative cascade), so it cannot \
                 be reversed exactly; nothing was changed",
            ),
            Self::Failed(e) => write!(f, "the un-mark failed and nothing was changed: {e}"),
        }
    }
}

/// The un-mark's answer to an error of its act
/// ([`ClaimRepository::unmark_duplicate_act_authorized_conn`]): a designed
/// refusal keeps its kind and its text ([`UnmarkRefusal::Act`]); a claim that
/// vanished since the caller read it is a state refusal; anything else (the
/// database failing: a lock timeout, a lost connection) is
/// [`UnmarkRefusal::Failed`], whose text the transports keep in the server log.
fn act_refusal(e: epigraph_db::DbError) -> UnmarkRefusal {
    match e {
        epigraph_db::DbError::Refused { kind, message } => UnmarkRefusal::Act { kind, message },
        // The duplicate was deleted after the caller read it: its state moved,
        // and the text is the fixed not-found template naming an id the caller
        // supplied.
        e @ epigraph_db::DbError::NotFound { .. } => UnmarkRefusal::Act {
            kind: epigraph_db::RefusalKind::State,
            message: e.to_string(),
        },
        other => UnmarkRefusal::Failed(other.to_string()),
    }
}

/// A refusal of the reversal's own (a declared edge its record cannot account
/// for) is a state refusal. Its text names the edge, which may be another
/// writer's private row: the server log keeps it, and the caller is told what
/// happened without the id.
fn reversal_refusal(e: epigraph_db::DbError) -> UnmarkRefusal {
    match e {
        epigraph_db::DbError::Refused { kind, message }
            if message.starts_with(epigraph_db::UNSETTLED_EDGE_REFUSAL) =>
        {
            tracing::warn!(detail = %message, "un-mark refused by its reversal");
            UnmarkRefusal::Act {
                kind,
                message: "a private edge the dedup moved cannot be put back as recorded: a group \
                          it was private to is not in its declaration; an operator must settle \
                          that edge first (the server log names it); nothing was changed"
                    .to_string(),
            }
        }
        other => UnmarkRefusal::Failed(other.to_string()),
    }
}

/// Un-mark a duplicate, administratively and atomically: in ONE transaction
/// on the maintenance connection, the un-mark's act
/// ([`ClaimRepository::unmark_duplicate_act_conn`]), the reversal of the
/// dedup's repair from the revert record its applied audit row kept
/// ([`ClaimRepository::reverse_marked_duplicate_conn`]), the retirement of any
/// still-open cascade of that mark, and an applied `undedup` audit row naming
/// the caller. Then the belief of both claims (and every far-end claim whose
/// BBAs moved) is re-derived, with the DUPLICATE's interval refreshed first
/// ([`cascade_after_dedup`] over [`epigraph_db::DedupReversal::as_repair`]).
///
/// The act runs here, not on the caller's stamped transaction, so that the
/// act and the reversal cannot be split: an un-mark cannot be deferred
/// (migration 117's deferral definer has no such cause), and a committed act
/// whose reversal failed would leave a current claim with its edges and BBAs
/// still on the canonical. The request paths therefore establish the caller's
/// write authority FIRST, by running the same act on the caller's stamped
/// transaction and rolling it back. Under operator decision D9 no request
/// path holds that connection, so in production the un-mark runs from the
/// `unmark_duplicate` operator CLI (epigraph-cli), which calls this with the
/// maintenance session's viewer as both admin and caller.
///
/// A canonical superseded or consolidated since the mark is followed to the
/// current one, and the duplicate is restored against it (operator ruling
/// R-11): the reversal takes each repaired row back from wherever along that
/// chain it now is.
///
/// # Errors
/// [`UnmarkRefusal`]: nothing was changed. `expected_canonical` is the
/// canonical the caller's authority was checked against; a duplicate marked
/// onto any other is refused as [`UnmarkRefusal::Act`].
pub async fn apply_unmark(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    dup_id: Uuid,
    expected_canonical: Uuid,
) -> Result<(UnmarkOutcome, CascadeReport), UnmarkRefusal> {
    apply_unmark_authorized(
        admin,
        admin_viewer,
        caller,
        trigger,
        dup_id,
        expected_canonical,
        None,
    )
    .await
}

/// [`apply_unmark`] for a request path that checked the caller's authority
/// over every claim of the canonical's chain
/// ([`ClaimRepository::unmark_chain_conn`], read on the caller's own
/// transaction): `authorized_chain` is that chain, and an act that resolves
/// any other (the canonical was replaced again since) is refused as
/// [`UnmarkRefusal::Act`], as a different canonical is.
///
/// # Errors
/// As [`apply_unmark`].
pub async fn apply_unmark_authorized(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    dup_id: Uuid,
    expected_canonical: Uuid,
    authorized_chain: Option<&[Uuid]>,
) -> Result<(UnmarkOutcome, CascadeReport), UnmarkRefusal> {
    apply_unmark_checked(
        admin,
        admin_viewer,
        caller,
        trigger,
        dup_id,
        expected_canonical,
        authorized_chain,
        None,
    )
    .await
}

/// A check of the caller's authority that must hold on the un-mark's OWN
/// transaction, not only on the request's earlier, rolled-back one: run by
/// [`apply_unmark_checked`] first, before the act, on the transaction the
/// un-mark commits on. A refusal (an [`UnmarkRefusal`]: an authority
/// [`UnmarkRefusal::Act`] for a denial, [`UnmarkRefusal::Failed`] for a fault,
/// whose text the transports keep in the server log) rolls back with nothing
/// changed.
///
/// What it is for: a request path whose gate rolled back re-decides here what
/// must still hold at the commit, and writes what must commit or roll back
/// with the un-mark (the MCP server's audit row of a `claims:admin` borrow).
#[allow(clippy::double_must_use)] // async_trait's generated #[must_use] on an already-must-use boxed future
#[async_trait::async_trait]
pub trait UnmarkPrecondition: Send + Sync {
    /// Decide on `tx`, the un-mark's own transaction.
    async fn check(&self, tx: &mut sqlx::PgConnection) -> Result<(), UnmarkRefusal>;
}

/// [`apply_unmark_authorized`] with `precondition` run first on the un-mark's
/// own transaction (see [`UnmarkPrecondition`]). `None` is
/// [`apply_unmark_authorized`].
///
/// # Errors
/// As [`apply_unmark`], and the precondition's own refusal.
#[allow(clippy::too_many_arguments)]
pub async fn apply_unmark_checked(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    dup_id: Uuid,
    expected_canonical: Uuid,
    authorized_chain: Option<&[Uuid]>,
    precondition: Option<&dyn UnmarkPrecondition>,
) -> Result<(UnmarkOutcome, CascadeReport), UnmarkRefusal> {
    use epigraph_core::ClaimId;
    let mut tx = sqlx::Acquire::begin(&mut *admin)
        .await
        .map_err(|e| UnmarkRefusal::Failed(e.to_string()))?;
    // Before the act takes any row lock, so a precondition that waits on a
    // lock (the link lock) holds none a link writer could be waiting on.
    if let Some(precondition) = precondition {
        precondition.check(&mut tx).await?;
    }
    // The act re-reads the canonical's chain and refuses one other than
    // `authorized_chain` (the canonical was replaced again since the caller
    // was checked) without naming what it read under the admin viewer.
    let unmarked = ClaimRepository::unmark_duplicate_act_authorized_conn(
        &mut tx,
        admin_viewer,
        ClaimId::from_uuid(dup_id),
        authorized_chain,
    )
    .await
    .map_err(act_refusal)?;
    let canonical_id = unmarked.canonical;
    // The act locked the duplicate's row; the mark it found must be the one
    // the caller was authorized against (read earlier, on its own transaction).
    if canonical_id != expected_canonical {
        // State: the mark moved since the caller was checked.
        return Err(UnmarkRefusal::Act {
            kind: epigraph_db::RefusalKind::State,
            message: format!(
                "claim {dup_id} is now marked a duplicate of {canonical_id}, not of \
                 {expected_canonical}, which the caller's authority was checked against; \
                 nothing was changed"
            ),
        });
    }
    let current_canonical_id = unmarked.current_canonical();
    let failed = |e: String| UnmarkRefusal::Failed(e);
    let record = audit::dedup_revert_record(&mut *tx, dup_id, unmarked.identity_edge)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let open = audit::open_dedup_cascades(&mut *tx, dup_id)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let (reversed_event_id, reversal) = match record {
        Some((event_id, json)) => {
            let rec: epigraph_db::DedupRevert =
                serde_json::from_value(json).map_err(|e| failed(format!("revert record: {e}")))?;
            let reversal = ClaimRepository::reverse_marked_duplicate_conn(
                &mut tx,
                admin_viewer,
                ClaimId::from_uuid(dup_id),
                &unmarked.chain,
                &rec,
            )
            .await
            .map_err(reversal_refusal)?;
            (Some(event_id), reversal)
        }
        // A legacy `fuzzy_dedup_claims` mark whose identity edge the operator
        // backfill reconstructed is an ordinary dedup record (operator ruling
        // R-7). Its raw-SQL repair kept no record, so the reversal has nothing
        // to put back; it still runs, with the empty record, so the duplicate's
        // own edges get their BP factors back as on every un-mark.
        None if unmarked.legacy_backfill => {
            let rec = epigraph_db::DedupRevert {
                identity_edge: Some(unmarked.identity_edge),
                ..Default::default()
            };
            let reversal = ClaimRepository::reverse_marked_duplicate_conn(
                &mut tx,
                admin_viewer,
                ClaimId::from_uuid(dup_id),
                &unmarked.chain,
                &rec,
            )
            .await
            .map_err(|e| failed(e.to_string()))?;
            (None, reversal)
        }
        // The mark's repair never ran (its cascade is still deferred or
        // failed): there is nothing to put back, only the cascade to retire.
        None if !open.is_empty() => (
            None,
            epigraph_db::DedupReversal {
                stale_claims: vec![dup_id, current_canonical_id],
                ..Default::default()
            },
        ),
        None => return Err(UnmarkRefusal::NoRecord),
    };
    for event_id in &open {
        audit::retire_pending(
            &mut *tx,
            *event_id,
            "unmark_duplicate",
            "the duplicate was un-marked before this cascade was applied",
        )
        .await
        .map_err(|e| failed(e.to_string()))?;
    }
    // Counts only: this row names the caller (`agent_id`), who may read it,
    // and the reversal's ids are other writers' rows.
    let mut touched = serde_json::json!({
        "edges_resourced_back": reversal.resourced_back.len(),
        "edges_retargeted_back": reversal.retargeted_back.len(),
        "edges_unretracted": reversal.unretracted_edges.len(),
        "bbas_returned": reversal.returned_bbas.len(),
        "bbas_restored": reversal.restored_bbas.len(),
        "frames_unbound": reversal.unbound_frames.len(),
        "cached_rows_cleared": reversal.cleared_cached_rows,
        "drifted": reversal.drifted.len(),
        "cascades_retired": open.len(),
    });
    let legacy_mark = reversed_event_id.is_none() && unmarked.legacy_backfill;
    if legacy_mark {
        // Said, not left to read as an exact reversal: the legacy script moved
        // or deleted the duplicate's rows and recorded none of it.
        touched["legacy_mark"] = serde_json::json!(true);
    }
    let mut details = trigger.audit_details();
    details["outcome"] = serde_json::json!("applied");
    if legacy_mark {
        details["legacy_mark"] = serde_json::json!(true);
    }
    if let Some(stripped) = &unmarked.legacy_stripped {
        // What the act stripped from the restored legacy claim (operator
        // ruling R-18): the duplicate's own label and properties, which the
        // caller's authority over the duplicate already covers.
        details["legacy_stripped"] = stripped.clone();
    }
    if current_canonical_id != canonical_id {
        // Restored against the canonical's current replacement (R-11).
        details["canonical_chain"] = serde_json::json!(unmarked.chain);
    }
    details["identity_edge"] = serde_json::json!(unmarked.identity_edge);
    details["reversed_event_id"] = serde_json::json!(reversed_event_id);
    details["touched"] = touched.clone();
    let applied_id = audit::record(&mut *tx, EVENT_APPLIED, trigger.agent_id, true, &details)
        .await
        .map_err(|e| failed(format!("the audit row could not be written: {e}")))?;
    tx.commit().await.map_err(|e| failed(e.to_string()))?;

    let report =
        cascade_after_dedup(&mut *admin, admin_viewer, dup_id, &reversal.as_repair()).await;
    let belief = record_belief(admin, trigger, applied_id, &report).await;
    let cascade = applied(applied_id, &touched, Some((&report, belief)));
    Ok((
        UnmarkOutcome {
            canonical_id,
            current_canonical_id,
            cascade,
        },
        report_for_caller(admin, caller, &report).await,
    ))
}

/// Whether [`apply_unmark`] would refuse `dup_id` as
/// [`UnmarkRefusal::NoRecord`], read-only: `Some(NoRecord)` when its mark
/// (identity edge `identity_edge`, `legacy_backfill` when the legacy backfill
/// wrote it, as [`ClaimRepository::unmark_identity_edge_conn`] reads them) has
/// no revert record, no open dedup cascade, and is not a backfilled legacy
/// mark; `None` when the un-mark has something to reverse it from. The same
/// three reads and the same rule as [`apply_unmark_authorized`], so a
/// preflight (the `unmark_duplicate` CLI's dry run) predicts the act's
/// refusal instead of reporting the mark admissible and refusing at apply,
/// after earlier marks of the same run have committed.
///
/// Maintenance connection only (the audit reads are unfiltered).
///
/// # Errors
/// `DbError::QueryFailed` on a failed read; `DbError::InvalidData` for a
/// revert record without an applied row id ([`audit::dedup_revert_record`]),
/// which the act fails on too.
pub async fn predict_no_record(
    conn: &mut sqlx::PgConnection,
    dup_id: Uuid,
    identity_edge: Uuid,
    legacy_backfill: bool,
) -> Result<Option<UnmarkRefusal>, DbError> {
    // Both reads first, in the act's order, so a read the act fails on (a
    // revert record with no applied row id) fails the preflight too, even for
    // a mark the legacy rule would admit.
    let record = audit::dedup_revert_record(&mut *conn, dup_id, identity_edge).await?;
    let open = audit::open_dedup_cascades(&mut *conn, dup_id).await?;
    if record.is_some() || legacy_backfill || !open.is_empty() {
        return Ok(None);
    }
    Ok(Some(UnmarkRefusal::NoRecord))
}

/// The consolidation cascade: migrate the retired sources' live edges onto
/// the merged claim and retract the redundant copies
/// ([`ClaimRepository::migrate_consolidated_edges_conn`], with its audit row,
/// atomically). `trigger.subject_id` is the merged claim and
/// `trigger.sources` the retired sources. No belief cascade follows, as none
/// did before the split.
pub async fn apply_after_consolidate(
    admin: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
) -> CascadeStatus {
    let merged_id = trigger.subject_id;
    let sources = trigger.sources.clone();
    let repaired = repair_with_audit!(
        admin,
        trigger,
        |tx| ClaimRepository::migrate_consolidated_edges_conn(&mut tx, merged_id, &sources),
        |m| serde_json::json!({
            "edges_migrated": m.migrated,
            "edges_retracted": m.retracted,
        })
    );
    match repaired {
        Ok((_, applied_id, touched)) => applied(applied_id, &touched, None),
        Err(e) => failed(admin, trigger, "the consolidation edge migration", e).await,
    }
}

/// The whole match-candidate retirement, on the maintenance connection: flip
/// the candidate to `stale` (decided by `trigger.agent_id`), retract its
/// matcher edges and remove their derived rows
/// ([`MatchCandidateRepo::retire_conn`]), and write its audit row, in ONE
/// transaction. `trigger.candidate_status`, when set, is the status the
/// retirement was requested against, and a candidate decided again since is
/// refused: nothing changes, and the request is CLOSED as obsolete on first
/// sight (the status is `obsolete`, with an [`EVENT_RETIRED`] row naming the
/// candidate), never failed, so the replay does not retry it.
///
/// Then, when the retirement withdrew anything (an edge, a factor or an
/// edge-keyed BBA), the belief of both endpoints is re-derived from the
/// `mass_functions` that survive, like every other cascade that removes belief
/// inputs ([`crate::retraction_cascade::cascade_after_edge_withdrawal`]: each
/// endpoint is recomputed on `binary_truth`, or has its cache vacated to the
/// explicit vacuous value when no BBA on any frame backs it), and the re-derivation writes its own
/// [`EVENT_BELIEF`] row. This is the only operation that repairs a
/// `pignistic_prob` a past `POST /api/v1/bp/propagate` with
/// `apply_updates: true` biased through the retired factor: a later propagate
/// builds its variables from the surviving `factors` only, so an endpoint whose
/// only factor was the matcher edge is no longer a variable at all, and scalar
/// BP seeds its priors from the stored (biased) value. A retirement that
/// withdrew nothing (a candidate never promoted, or retired already) changed no
/// belief input, and re-deriving would only rewrite caches it never fed.
///
/// `admin` / `admin_viewer` / `caller` as for [`apply_after_supersede`]: the
/// re-derivation runs with the bypass viewer, and the returned outcome and
/// belief report are filtered to `caller`.
pub async fn apply_match_retire(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    caller: &Viewer,
    trigger: &CascadeTrigger,
    candidate_id: Uuid,
) -> (CascadeStatus, Option<RetirementOutcome>, CascadeReport) {
    let expected = trigger.candidate_status.clone();
    let repaired = repair_with_audit!(
        admin,
        trigger,
        |tx| MatchCandidateRepo::retire_conn(
            &mut tx,
            candidate_id,
            trigger.agent_id,
            expected.as_deref()
        ),
        |o| serde_json::json!({
            "previous_status": o.previous_status,
            "edges_retracted": o.retracted_edges.iter().map(|e| e.edge_id).collect::<Vec<_>>(),
            "edges_retracted_now": o.edges_retracted,
            "factors_deleted": o.factors_deleted,
            "bp_messages_deleted": o.bp_messages_deleted,
            "bbas_invalidated": o.bbas_invalidated,
            "affected_claims": o.affected_claims,
        })
    );
    let (outcome, applied_id, touched) = match repaired {
        Ok(r) => r,
        // A STATE refusal is permanent: the candidate was decided again since
        // the retirement was requested, and no replay changes that. Closed as
        // obsolete on first sight, never failed (a failed row is replayable,
        // and the replay would retry it up to its failure bound).
        Err(RepairError::Repair(DbError::Refused {
            kind: RefusalKind::State,
            ..
        })) => {
            let asked = trigger
                .candidate_status
                .as_deref()
                .unwrap_or("the status recorded with the request");
            let reason = format!(
                "match candidate {candidate_id} was {asked} when its retirement was requested \
                 and has been decided again since, so the retirement would withdraw a decision \
                 the requester never saw; the request is obsolete and is closed, not retried"
            );
            return (
                obsolete(
                    admin,
                    trigger,
                    reason,
                    "the candidate was decided again after the retirement was requested; the \
                     request is obsolete and was not carried out (nothing changed)",
                )
                .await,
                None,
                CascadeReport::default(),
            );
        }
        Err(e) => {
            return (
                failed(admin, trigger, "the match-candidate retirement", e).await,
                None,
                CascadeReport::default(),
            )
        }
    };
    let withdrew = outcome.edges_retracted + outcome.factors_deleted + outcome.bbas_invalidated > 0;
    let (status, report) = if withdrew {
        // Over the UNFILTERED endpoints, with the bypass viewer: the caller's
        // view filters what it is told, never what is repaired.
        let report = crate::retraction_cascade::cascade_after_edge_withdrawal(
            &mut *admin,
            admin_viewer,
            &outcome.affected_claims,
            outcome.bbas_invalidated,
        )
        .await;
        let belief = record_belief(admin, trigger, applied_id, &report).await;
        let status = applied(applied_id, &touched, Some((&report, belief)));
        (status, report_for_caller(admin, caller, &report).await)
    } else {
        (
            applied(applied_id, &touched, None),
            CascadeReport::default(),
        )
    };
    let outcome = retirement_for_caller(admin, caller, &outcome).await;
    (status, Some(outcome), report)
}

/// The `edge_retract` cascade (migration 120), on the maintenance connection:
/// remove every BBA keyed on the withdrawn edge
/// ([`epigraph_db::EdgeRepository::remove_withdrawn_edge_bbas_conn`], keyed on
/// the edge's slot, `slot_kind = 'edge'`) with its audit row, atomically, then re-derive
/// the beliefs of the claims those BBAs lived on AND the `sources` of every
/// OPEN `edge_retract` deferral of the edge (not only the trigger's: two acts
/// before one replay record two deferrals, and this run's applied row closes
/// both). A deferral's sources are the claims whose OWN edge-keyed BBAs the
/// owner's act deleted, derived by 120's definer from the session's rows,
/// never named by the caller (the owner cannot re-derive a cache it does not
/// own) ([`crate::retraction_cascade::cascade_after_edge_withdrawal`]).
///
/// STATE-DERIVED: when the edge is in force at the time of the call (its owner
/// un-retracted it, or the deferral was stale) nothing is removed and the
/// applied row says so (`touched.edge_withdrawn = false`, zero counts, and a
/// reason). That is a legitimate state, so it is `admin_applied`, never
/// `admin_failed`, which would go stuck and page the operator. The `sources`
/// are re-derived in that case too: the owner's rows are gone whatever the
/// edge's state, and a re-derivation only reads the rows a claim has.
///
/// The applied row names `trigger.agent_id`: the edge's owner whose act
/// deferred it (or, for the one-shot legacy sweep, the acting operator).
/// `touched` carries COUNTS only, never another writer's BBA ids or source
/// agents, because the row names its `agent_id` (who could read it before
/// migration 169). `sweep_reason` is the operator's text for the one-shot
/// sweep, recorded in `touched`.
pub async fn apply_after_edge_retract(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    trigger: &CascadeTrigger,
    sweep_reason: Option<&str>,
) -> CascadeStatus {
    let edge_id = trigger.subject_id;
    let repaired = repair_with_audit!(
        admin,
        trigger,
        |tx| async {
            // The removal locks the edge row first; the open deferrals read
            // after it include every committed act on the edge, and the
            // applied row this transaction writes closes them all.
            let removed =
                epigraph_db::EdgeRepository::remove_withdrawn_edge_bbas_conn(&mut tx, edge_id)
                    .await?;
            let mut sources = audit::open_edge_retract_sources(&mut *tx, edge_id).await?;
            sources.extend(trigger.sources.iter().copied());
            sources.sort_unstable();
            sources.dedup();
            Ok::<_, epigraph_db::DbError>((removed, sources))
        },
        |r| {
            let (r, sources) = (&r.0, &r.1);
            let mut t = serde_json::json!({
                "edge_withdrawn": r.withdrawn,
                "bbas_deleted": r.deleted,
                "claims_affected": r.claims.len(),
                "owner_claims_rederived": sources.len(),
            });
            if !r.withdrawn {
                t["reason"] = serde_json::json!(
                    "the edge is in force at the time of the replay; nothing was removed"
                );
            }
            if let Some(why) = sweep_reason {
                t["sweep_reason"] = serde_json::json!(why);
            }
            t
        }
    );
    let ((removed, sources), applied_id, touched) = match repaired {
        Ok(r) => r,
        Err(e) => return failed(admin, trigger, "the edge-keyed BBA removal", e).await,
    };
    let mut claims = removed.claims;
    claims.extend(sources);
    claims.sort_unstable();
    claims.dedup();
    if claims.is_empty() {
        return applied(applied_id, &touched, None);
    }
    let report = crate::retraction_cascade::cascade_after_edge_withdrawal(
        &mut *admin,
        admin_viewer,
        &claims,
        removed.deleted,
    )
    .await;
    let belief = record_belief(admin, trigger, applied_id, &report).await;
    applied(applied_id, &touched, Some((&report, belief)))
}

/// One edge the one-shot legacy sweep handled.
#[derive(Debug, Clone, Serialize)]
pub struct WithdrawnEdgeSweepItem {
    /// The withdrawn edge whose BBAs were removed.
    pub edge_id: Uuid,
    /// What the removal did (its audit row names the acting operator).
    pub status: CascadeStatus,
}

/// The one-shot legacy sweep (`replay_deferred_cascades
/// --sweep-withdrawn-edge-bbas`), on the maintenance connection: every edge
/// whose edge-keyed BBAs outlived it (an edge slot with BBAs whose
/// edge is absent or out of force, retracted before migration 120 recorded
/// deferrals) goes through [`apply_after_edge_retract`], audited as cause
/// `edge_retract` naming `acting_agent` (the operator running it, D1) with
/// `reason`. NOT on the timer. Up to `limit` edges per run.
///
/// # Errors
/// Only the candidate query's error; each edge's own failure is in its item.
pub async fn sweep_withdrawn_edge_bbas(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    acting_agent: Uuid,
    reason: &str,
    limit: i64,
) -> Result<Vec<WithdrawnEdgeSweepItem>, DbError> {
    let edges =
        epigraph_db::EdgeRepository::withdrawn_edges_with_bbas_conn(&mut *admin, limit).await?;
    let mut items = Vec::with_capacity(edges.len());
    for edge_id in edges {
        let trigger = CascadeTrigger::new(
            CascadeCause::EdgeRetract,
            Some(acting_agent),
            None,
            edge_id,
            None,
        );
        let status = apply_after_edge_retract(admin, admin_viewer, &trigger, Some(reason)).await;
        items.push(WithdrawnEdgeSweepItem { edge_id, status });
    }
    Ok(items)
}

/// One replayed cascade.
#[derive(Debug, Clone, Serialize)]
pub struct ReplayItem {
    /// The deferred (or failed) row replayed.
    pub deferred_event_id: Uuid,
    /// Its cause, when the row carried one.
    pub cause: Option<CascadeCause>,
    /// Its subject, when the row carried one.
    pub subject_id: Option<Uuid>,
    /// What the replay did.
    pub status: CascadeStatus,
}

/// A pending cascade held out of the replay window because its repair has
/// failed `max_failures` times: an operator reads why and retires it
/// (`replay_deferred_cascades --retire`).
#[derive(Debug, Clone, Serialize)]
pub struct StuckItem {
    /// Its oldest pending deferred (or failed) row: the id to retire.
    pub deferred_event_id: Uuid,
    /// Its cause, when the row carried one.
    pub cause: Option<CascadeCause>,
    /// Its subject, when the row carried one.
    pub subject_id: Option<Uuid>,
    /// How many times its repair has failed since it was deferred.
    pub failures: i64,
}

/// The default of [`replay_deferred`]'s `max_failures`: a cascade whose
/// repair has failed this many times leaves the window for an operator.
pub const DEFAULT_MAX_FAILURES: i64 = 5;

/// What [`replay_deferred`] did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReplayReport {
    /// Cascades in this run's window (up to the limit).
    pub pending: usize,
    /// Cascades applied by this run.
    pub applied: usize,
    /// Cascades whose repair, or a supersession's belief step, failed again
    /// (still pending).
    pub failed: usize,
    /// Widening acts this run repaired in part ([`CascadeState::Continued`]);
    /// the next run goes on. Not a failure of the run.
    pub continued: usize,
    /// Cascades closed as obsolete by this run ([`CascadeState::Obsolete`]):
    /// they can never apply, so they are answered rather than retried. Not a
    /// failure of the run.
    pub obsolete: usize,
    /// Rows whose trigger could not be read (left pending, reported).
    pub unreadable: usize,
    /// One entry per row considered.
    pub items: Vec<ReplayItem>,
    /// Cascades held out of the window (failed `max_failures` times or more),
    /// after this run.
    pub stuck: Vec<StuckItem>,
    /// Widening acts that wait for an open client transaction, after this run
    /// ([`apply_after_widening`]).
    pub waiting: Vec<audit::WaitingAct>,
}

/// Replay the pending administrative cascades
/// ([`epigraph_db::repos::admin_cascade::pending_replays`]: one per cause and
/// subject, fewest failures first, then oldest), up to `limit` cascades, and
/// report the ones held back after `max_failures` failed repairs. Runs on the
/// maintenance connection with its bypass viewer.
///
/// Every row it reads was written by 117's deferral definer (which checked the
/// act was the recorded principal's own) or by a privileged session: a
/// non-privileged session cannot write a `cascade.*` row.
///
/// Each replay runs the same `apply_after_*` call the request path would have,
/// with the trigger the deferral recorded (so the applied row still names the
/// original caller) plus `replay_of` naming the deferral and `replayed_by`.
/// Every repair re-verifies the committed act, so a deferral whose act was
/// since undone fails loudly instead of repairing, and is left pending. A
/// deferred match-candidate retirement is the request itself: the replay
/// carries it out while the candidate still has the status the deferral
/// recorded, and once it was decided again closes it as obsolete on first
/// sight ([`CascadeState::Obsolete`], counted in [`ReplayReport::obsolete`]):
/// that refusal is permanent, so retrying it could only fail again.
///
/// Within the same `limit`, after those, it follows up each publicize and
/// share since [`audit::WIDENING_ACTS_FROM`], one pass a run until it is
/// finished ([`apply_after_widening`]). One that fails is pending from then on.
/// One that waits for an open client transaction takes no place in the run and
/// is listed in [`ReplayReport::waiting`].
///
/// # Errors
/// Only the pending-row query's error; each cascade's own failure is reported
/// in its [`ReplayItem`].
pub async fn replay_deferred(
    admin: &mut sqlx::PgConnection,
    admin_viewer: &Viewer,
    replayed_by: &str,
    limit: i64,
    max_failures: i64,
) -> Result<ReplayReport, DbError> {
    let mut rows = audit::pending_replays(&mut *admin, limit, max_failures).await?;
    let room = limit - i64::try_from(rows.len()).unwrap_or(limit);
    if room > 0 {
        let waiting: Vec<Uuid> = audit::waiting_widening_acts(&mut *admin)
            .await?
            .into_iter()
            .map(|w| w.act_event_id)
            .collect();
        let acts = audit::unwalked_widening_acts(&mut *admin, room, &waiting).await?;
        rows.extend(acts.into_iter().map(|(event_id, agent_id)| {
            let act = CascadeTrigger::new(CascadeCause::Widening, agent_id, None, event_id, None);
            audit::PendingReplay {
                event_id,
                details: act.audit_details(),
                failures: 0,
            }
        }));
    }
    let mut report = ReplayReport {
        pending: rows.len(),
        ..ReplayReport::default()
    };
    let mut seen: HashSet<(CascadeCause, Uuid)> = HashSet::new();
    for audit::PendingReplay {
        event_id, details, ..
    } in rows
    {
        let Some(mut trigger) = CascadeTrigger::from_audit(&details) else {
            report.unreadable += 1;
            report.items.push(ReplayItem {
                deferred_event_id: event_id,
                cause: None,
                subject_id: None,
                status: CascadeStatus {
                    status: CascadeState::Deferred,
                    reason: Some("the deferral row carries no readable trigger".to_string()),
                    audit_event_id: Some(event_id),
                    ..CascadeStatus::default()
                },
            });
            continue;
        };
        if !seen.insert((trigger.cause, trigger.subject_id)) {
            continue;
        }
        trigger.replay_of = Some(ReplayOrigin {
            deferred_event_id: event_id,
            replayed_by: replayed_by.to_string(),
        });
        let subject = trigger.subject_id;
        let status = match (trigger.cause, trigger.object_id) {
            (CascadeCause::Supersede, Some(new_id)) => {
                let (mut status, belief) = apply_after_supersede(
                    admin,
                    admin_viewer,
                    admin_viewer,
                    &trigger,
                    subject,
                    new_id,
                )
                .await;
                // Still pending, so not an applied one.
                if !belief.errors.is_empty() {
                    status.status = CascadeState::Failed;
                }
                status
            }
            (CascadeCause::Dedup, Some(canonical)) => {
                apply_after_dedup(
                    admin,
                    admin_viewer,
                    admin_viewer,
                    &trigger,
                    subject,
                    canonical,
                )
                .await
                .0
            }
            (CascadeCause::Consolidate, _) => apply_after_consolidate(admin, &trigger).await,
            (CascadeCause::MatchRetire, _) => {
                apply_match_retire(admin, admin_viewer, admin_viewer, &trigger, subject)
                    .await
                    .0
            }
            (CascadeCause::EdgeRetract, _) => {
                apply_after_edge_retract(admin, admin_viewer, &trigger, None).await
            }
            (CascadeCause::Retraction, Some(retracted_by)) => {
                apply_after_retraction(
                    admin,
                    admin_viewer,
                    admin_viewer,
                    &trigger,
                    subject,
                    retracted_by,
                )
                .await
                .0
            }
            (CascadeCause::Widening, _) => {
                apply_after_widening(
                    admin,
                    admin_viewer,
                    &trigger,
                    crate::retraction_cascade::MAX_REPLAY_DOWNSTREAM,
                )
                .await
            }
            (CascadeCause::Undedup, _)
            | (CascadeCause::Supersede | CascadeCause::Dedup | CascadeCause::Retraction, None) => {
                report.unreadable += 1;
                report.items.push(ReplayItem {
                    deferred_event_id: event_id,
                    cause: Some(trigger.cause),
                    subject_id: Some(subject),
                    status: CascadeStatus {
                        status: CascadeState::Deferred,
                        reason: Some(if trigger.cause == CascadeCause::Undedup {
                            "an un-mark is never deferred; this row cannot be replayed".to_string()
                        } else {
                            "the deferral row names no object claim".to_string()
                        }),
                        audit_event_id: Some(event_id),
                        ..CascadeStatus::default()
                    },
                });
                continue;
            }
        };
        match status.status {
            CascadeState::Applied => report.applied += 1,
            CascadeState::Obsolete => report.obsolete += 1,
            CascadeState::Continued => report.continued += 1,
            CascadeState::Deferred | CascadeState::Failed => report.failed += 1,
        }
        report.items.push(ReplayItem {
            deferred_event_id: event_id,
            cause: Some(trigger.cause),
            subject_id: Some(subject),
            status,
        });
    }
    report.waiting = audit::waiting_widening_acts(&mut *admin).await?;
    report.stuck = audit::stuck_replays(&mut *admin, max_failures)
        .await?
        .into_iter()
        .map(|p| {
            let trigger = CascadeTrigger::from_audit(&p.details);
            StuckItem {
                deferred_event_id: p.event_id,
                cause: trigger.as_ref().map(|t| t.cause),
                subject_id: trigger.as_ref().map(|t| t.subject_id),
                failures: p.failures,
            }
        })
        .collect();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The audit row's principal is the token's client, owner and agent, as
    /// both transports used to build it by hand: the client always, owner and
    /// agent only when the token carries them.
    #[test]
    fn an_oauth_principal_names_the_tokens_client_owner_and_agent() {
        let token = |owner: Option<Uuid>, agent: Option<Uuid>| epigraph_auth::AuthContext {
            client_id: Uuid::from_u128(1),
            agent_id: agent,
            owner_id: owner,
            client_type: epigraph_auth::ClientType::Agent,
            scopes: vec!["claims:write".to_string()],
            jti: Uuid::from_u128(4),
            family_id: Some(Uuid::from_u128(5)),
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: Some(Uuid::from_u128(6)),
        };
        assert_eq!(
            OauthPrincipal::from(&token(Some(Uuid::from_u128(2)), Some(Uuid::from_u128(3)))),
            OauthPrincipal {
                client_id: Some(Uuid::from_u128(1)),
                owner_id: Some(Uuid::from_u128(2)),
                agent_id: Some(Uuid::from_u128(3)),
            }
        );
        assert_eq!(
            OauthPrincipal::from(&token(None, None)),
            OauthPrincipal {
                client_id: Some(Uuid::from_u128(1)),
                owner_id: None,
                agent_id: None,
            }
        );
    }

    /// The act's errors split three ways (backlog dca9ed56): a designed
    /// refusal keeps its kind; a duplicate deleted after the caller read it
    /// is a state refusal (409 / INVALID_PARAMS), with the fixed not-found
    /// text naming the id the caller supplied; anything else is a failure,
    /// redacted by both transports. No request path can delete the duplicate
    /// between the caller's read and the act on demand, so the `NotFound` arm
    /// is pinned here.
    #[test]
    fn an_act_error_is_a_refusal_only_when_it_is_designed() {
        use epigraph_db::{DbError, RefusalKind};
        let refused = act_refusal(DbError::Refused {
            kind: RefusalKind::Authority,
            message: "unmark_duplicate: refused".into(),
        });
        assert_eq!(
            refused,
            UnmarkRefusal::Act {
                kind: RefusalKind::Authority,
                message: "unmark_duplicate: refused".into(),
            }
        );
        let id = Uuid::new_v4();
        let deleted = act_refusal(DbError::NotFound {
            entity: "Claim".into(),
            id,
        });
        let UnmarkRefusal::Act { kind, message } = &deleted else {
            panic!("a deleted duplicate must be a state refusal: {deleted:?}");
        };
        assert_eq!(*kind, RefusalKind::State);
        assert_eq!(message, &format!("Claim with ID {id} not found"));
        let failed = act_refusal(DbError::QueryFailed {
            source: sqlx::Error::PoolTimedOut,
        });
        assert!(matches!(failed, UnmarkRefusal::Failed(_)), "{failed:?}");
    }

    #[test]
    fn counts_only_replaces_every_array_by_its_length() {
        let v = serde_json::json!({
            "edges_retargeted": [Uuid::nil(), Uuid::nil()],
            "bbas_moved": 3,
            "belief": {"targets": [Uuid::nil()], "errors": []},
        });
        assert_eq!(
            counts_only(&v),
            serde_json::json!({
                "edges_retargeted": 2,
                "bbas_moved": 3,
                "belief": {"targets": 1, "errors": 0},
            })
        );
    }

    #[test]
    fn uuids_in_finds_every_spelled_uuid() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let found = uuids_in(&format!("target {a}: failed (edge {b}); code 42501"));
        assert_eq!(found, vec![a, b]);
        assert!(uuids_in("no ids here, just 42501").is_empty());
    }

    #[test]
    fn a_caller_error_line_keeps_the_context_and_withholds_the_error_text() {
        let (seen, hidden) = (Uuid::new_v4(), Uuid::new_v4());
        let visible = |id: &Uuid| *id == seen;
        // The error text names a row the caller cannot read; only the context
        // decides, and none of the error's text survives.
        let entry = format!(
            "recompute claim {seen}: error returned from database: canary-f9ac relation \
             secret_shadow row {hidden}"
        );
        let line = caller_error_line(&entry, visible);
        assert_eq!(
            line,
            format!("recompute claim {seen}: failed; the details are in the audit row")
        );
        // A context naming a row the caller cannot read, and an entry with no
        // context, both become the generic line, with no id in it.
        for entry in [
            format!("repair claim {seen} after invalidating edge {hidden}: canary-f9ac"),
            "canary-f9ac with no context".to_string(),
        ] {
            let line = caller_error_line(&entry, visible);
            assert!(
                line.contains("outside the caller's view") && uuids_in(&line).is_empty(),
                "{entry:?} -> {line:?}"
            );
            assert!(!line.contains("canary-f9ac"), "{line:?}");
        }
    }

    #[test]
    fn a_trigger_round_trips_through_its_audit_row() {
        let mut t = CascadeTrigger::new(
            CascadeCause::Consolidate,
            Some(Uuid::new_v4()),
            Some(OauthPrincipal {
                client_id: Some(Uuid::new_v4()),
                owner_id: None,
                agent_id: None,
            }),
            Uuid::new_v4(),
            None,
        );
        t.sources = vec![Uuid::new_v4(), Uuid::new_v4()];
        assert_eq!(CascadeTrigger::from_audit(&t.audit_details()), Some(t));
        let mut r = CascadeTrigger::new(
            CascadeCause::MatchRetire,
            Some(Uuid::new_v4()),
            None,
            Uuid::new_v4(),
            None,
        );
        r.candidate_status = Some("promoted".to_string());
        assert_eq!(CascadeTrigger::from_audit(&r.audit_details()), Some(r));
        for c in [
            CascadeCause::Supersede,
            CascadeCause::Dedup,
            CascadeCause::Consolidate,
            CascadeCause::MatchRetire,
            CascadeCause::EdgeRetract,
            CascadeCause::Undedup,
            CascadeCause::Retraction,
        ] {
            assert_eq!(CascadeCause::parse(c.as_str()), Some(c));
        }
    }
}
