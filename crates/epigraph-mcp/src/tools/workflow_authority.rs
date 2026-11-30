//! Caller authority over a hierarchical workflow (batch H-b, H3; backlog
//! 84b2a98d).
//!
//! # The measurement that bounds this module
//!
//! Every write a workflow mutation makes used to be authored by, and stamped
//! from, the registered workflow-ingest system agent, and before batch H-b
//! nothing on that path asked whether the CALLER had any authority over the
//! workflow it named (since workflow writes moved to the caller, the rows are
//! authored by and stamped from the caller itself,
//! `claim_helper::begin_caller_workflow_tx`; this gate is unchanged): any `claims:write` caller could
//! `add_step` / `delete_step` on any workflow (the e2e `delete_step` arm drove a
//! step's truth to 0.05 with no relation between caller and workflow).
//!
//! Measured on `origin/main` before choosing a rule: the `workflows` table has
//! no owner column, its claims are all the system agent's, and the executor
//! records no submitter anywhere. "Owner" is therefore UNDEFINED for every
//! workflow written before this change, and inventing one (the system agent,
//! the first `executes` edge's author, ...) would be a guess dressed as a rule.
//!
//! # The rule, forward-only
//!
//! * A workflow row CREATED through an ingest entry point records its submitter
//!   — the request's write identity — once, under
//!   `WorkflowRepository::SUBMITTER_KEY` in `metadata`. A re-ingest never
//!   overwrites it, and the key is stripped from caller-supplied metadata so it
//!   cannot be forged.
//! * A NEW GENERATION of a canonical name that already has rows is a generation
//!   of THAT lineage, whether or not the caller names a parent. It requires
//!   authority over the lineage's current head and INHERITS the head's
//!   submitter (an unrecorded head passes on no record). Batch H-b review,
//!   measured on the real binary: the first revision checked authority only
//!   when `parent_canonical_name` was set, so any `claims:write` caller could
//!   ingest `generation + 1` of another agent's lineage with no parent, be
//!   recorded as its submitter, and then pass every head-keyed check
//!   (`add_step`, `delete_step`, `improve_workflow_hierarchy`) while the real
//!   submitter was refused on its own lineage.
//! * Every new generation that links a parent — a variant ingest
//!   (`parent_canonical_name` set), or since U032 an unnamed generation > 0
//!   linked to its lineage predecessor — also requires authority over EXACTLY
//!   the row the executor links as `parent_id`
//!   (`WorkflowRepository::ingest_anchors`, via
//!   `WorkflowRepository::resolve_ingest_parent`), not the latest generation of
//!   the parent's name, and inherits that row's submitter when the name is new.
//! * `add_step`, `delete_step`, `deprecate_workflow`, `evolve_step` and every
//!   new generation require, over the AUTHENTICATED transport and when a
//!   submitter is recorded, in this order: the submitter; its operator (#503,
//!   the operator itself as on every HTTP gate); a DELEGATE of the submitter;
//!   a WRITER OF THE WORKFLOW'S OWNER GROUP; or the AUDITED admin arm. The
//!   allowlisted agent bound to the submitter's human through the
//!   author-binding allowlist gains nothing as such over HTTP with its OWN
//!   token (operator ruling, 2026-10-13: the shared host credential must not
//!   gain edit rights over a human's workflows through the binding); its
//!   authorship traces through the `AUTHORED` edges below. A delegated run
//!   token minted for one of the human's LIVE-LINKED agents is different: it
//!   carries that agent's delegate authority (operator ruling R-183, below),
//!   so whoever holds a delegator credential for the human reaches the
//!   human's identity authority through it.
//! * THE DELEGATE ARM (operator ruling R-183: agents acting for a principal
//!   inherit its authority, wherever the principal itself is admitted by
//!   identity). The caller's ACTING operator link names a principal `P`
//!   (`AgentRepository::operator_actor_for_act`, on the write's own
//!   transaction under the operator-link lock, so a concurrent retire or
//!   writer revoke cannot land between this read and the write's commit: a
//!   not-retired link record AND a live writer membership of `P`'s own
//!   personal group), and `P` is the submitter itself, or the submitter's
//!   operator (`P` admitted by the upward arm, retired links of the
//!   submitter included, read on the same transaction). One hop on the
//!   caller's side: an agent operated by an agent operated by `P` is not
//!   admitted (the read returns the caller's direct operator, and migration
//!   107 refuses to record a chain). A retired link grants nothing. Over the
//!   authenticated transport an operated caller holds a viewer only through a
//!   delegated run token whose delegation is live
//!   ([`crate::tools::viewer::live_delegation_on`], on the write's own
//!   transaction), and the arm re-asks that,
//!   as the claim gate's actor arm does. Recorded as `"arm": "delegate"` with
//!   `operator` = `P`, the principal it acted for. Tenancy is unchanged: the
//!   rows the write creates land in a group the delegate writes itself, and
//!   row security still refuses any other.
//! * THE OWNER-GROUP WRITER ARM. A team's workflows are the team's: a caller
//!   that holds a live writer or admin membership of the row's owner group
//!   (direct or through a role binding, checked live on the write's own
//!   transaction by `epigraph_ingest_executor::caller_writes_group_now`, which
//!   also asks the session stamp) may edit it and publish its next generation,
//!   whoever submitted it, and on a row with no recorded submitter too. An
//!   author binding confers no membership, so an agent bound to a human
//!   through the allowlist is admitted over the human's workflows only where
//!   it holds a membership row of their owner group itself. An agent
//!   live-linked to the submitter is admitted first, as its DELEGATE (above),
//!   so its write is recorded as the delegation it is. Recorded as
//!   `"arm": "owner_group_writer"` with the `owner_group`.
//! * STDIO (backlog 222289f3, reversing the batch H-b bar that left stdio
//!   unchecked). The writes used to run on the system agent's stamp, which
//!   wrote every group the system agent was a writer of, so an unchecked stdio
//!   caller could add a step to, soft-delete the steps of, mint the next
//!   generation of, or deprecate a GROUP-PRIVATE lineage it could not even
//!   read, while the REST twins refused the same outsider. They now run on the
//!   caller's own stamp; the check below stays, so a refusal is decided before
//!   any write and worded for the row. The stdio caller (this server's own
//!   agent, the write identity) is now checked against the TARGET row
//!   ([`stdio_workflow_authority`]): it must READ the row on its OWN stamp
//!   (a row it cannot read is refused without naming it) and, for a group row,
//!   WRITE the row's owner group; then a recorded submitter admits the
//!   submitter, its operator (the operator itself, as over HTTP), a delegate
//!   (this server's agent live-linked to the submitter or to its operator), or a live
//!   writer of the row's owner group (there is no admin arm without a token). A
//!   row with NO recorded submitter admits on stdio exactly what it admits over
//!   HTTP without the admin arm: a live writer of its owner group, through the
//!   same predicate. With no submitter there is no principal to act for, so
//!   the delegate arm admits nothing there, on either transport. It used to
//!   admit any stdio caller that could READ it, so an agent bound to any
//!   human could extend, edit, deprecate or take over the head of every
//!   public legacy lineage of another group. One stdio-only arm remains,
//!   recorded: a server with NO declared signer identity
//!   (`--agent-key` / `--agent-model` absent, a random per-process agent) is
//!   admitted on a submitted row that passes the same check, with a WARN, because
//!   ownership is undecidable for it, exactly as
//!   `tools::claims::require_owner_or_admin`'s stdio arm decides for claims.
//!   The submitter is still INHERITED by a new generation: only the submitter,
//!   its operator, its delegate or a writer of its owner group can add one, so
//!   the inheritance names the lineage's submitter, not the agent that acted.
//! * PROVENANCE. Every write admitted over the authenticated transport is
//!   recorded on its own transaction ([`record_workflow_write`]): the admin
//!   arm's `workflows.admin_write` row, and for every other arm
//!   one `workflows.caller_write` `security_events` row
//!   ([`record_caller_workflow_write`]) naming the `arm`, the `acting_agent`,
//!   the human it acted for (`operator`: the caller itself on the operator
//!   arm, the principal its live link names on the delegate arm), the
//!   `submitter`, the tool (`action`), the `workflow_id`, the `transport`, the
//!   token (`client_id`, `token_jti`, and `delegated_by`, a delegated run
//!   token's delegator) and the tool's own facts (`write`). The row is
//!   attributed to the session principal (077's `security_events_append`
//!   admits no other attribution), which is now the caller itself; the actor
//!   is `acting_agent`. A new generation records one row per anchor it
//!   was checked against, naming the anchor and the row it created. A stdio
//!   write records the same `workflows.caller_write` row with
//!   `"transport": "stdio"` and no token (`client_id` / `token_jti` null).
//! * AUTHORSHIP, on EVERY transport (stdio included). Every claim a workflow
//!   mutation CREATES gets an `AUTHORED` edge (agent -> claim) from the ACTING
//!   agent (the caller over HTTP, this server's pinned agent on stdio), on the
//!   write's own transaction
//!   (`epigraph_ingest_executor::record_caller_authorship`). The claims are
//!   authored by that same acting agent (`claims.agent_id`) since workflow
//!   writes moved to the caller; the edge is the graph form of it. Only claims the
//!   call CREATED get one: a reused claim (a step already present, an
//!   operation atom shared with another workflow or a document, a re-ingest)
//!   keeps the edge of the agent that created it. The edge is idempotent, its
//!   tenancy is the edges trigger's, and `delete_step` / `deprecate_workflow`
//!   create no claims and write none (the provenance row records who acted).
//! * THE ADMIN ARM IS NOT THE TOKEN'S SCOPE. It was: the first revision reused
//!   [`crate::tools::claims::require_owner_or_admin`], which admits on
//!   `claims:admin` in the token alone, and the write then ran on the system
//!   stamp, where RLS is no backstop because the rows are system-owned. So a
//!   token whose client record grants nothing kept cross-owner workflow
//!   mutation (measured) while the same token was refused `ADM02` on
//!   `update_labels`. Now the client record is re-checked with migration 111's
//!   predicate (active, `claims:admin` granted, bound to the principal), and
//!   the write records a `workflows.admin_write` `security_events` row on its
//!   own transaction, naming the admin, the token, the workflow, its submitter
//!   and what was written (D2's semantics for a write that needs no definer).
//! * A workflow with NO record (every workflow written before batch H-b) is
//!   PLATFORM CORPUS (U005, default decision A, following the D1 ruling that
//!   the legacy corpus stays platform-owned). Over the authenticated transport
//!   it is mutable ONLY through the audited admin arm, whose audit row records
//!   `"submitter": null`; everyone else, the agent that happened to ingest it
//!   included, is refused with "no recorded submitter". It used to keep the
//!   pre-H-b behaviour with a WARN, which left any `claims:write` token able to
//!   `delete_step` on the whole legacy corpus. A new generation of a legacy
//!   lineage inherits no record, so platform lineage stays platform. No
//!   submitter is backfilled: there is no provenance to backfill from. On
//!   stdio a legacy row is admitted only to a live writer of its owner group
//!   (see STDIO above). When the custodian role
//!   (#529) lands, its check replaces `claims:admin` in `admin_arm`.
//! * A refusal names the WORKFLOW and its submitter. It used to reuse the claim
//!   gate's text ("claim is owned by agent X ... cannot retire it"), which named
//!   the wrong object and the wrong verb. It names them only to a caller that
//!   can READ the row (backlog c831df4a, ruling R-100): a REFUSAL to a caller
//!   that cannot read the row is the call site's not-found answer, with no id,
//!   no submitter and no arm. Only the answer
//!   changes: the arms admit exactly whom they admitted before.
//!
//! Writing as the caller adds the database's own check on top of these arms
//! for the rows a write CREATES: they land in a group the caller writes
//! (`epigraph_ingest_executor::owner`) and row security refuses a new claim or
//! edge in one it does not. On the existing `workflows` row itself, migration
//! 237's `workflows_update_owner` admits an UPDATE (or a row lock) only from a
//! writer of the row's owner group, public rows included, so the database
//! backs the owner-group writer arm. The identity arms (submitter, operator,
//! delegate) are NOT backed there: a caller they admit that does not write
//! the owner group writes nothing to the row (its UPDATE matches no row,
//! without an error), so `deprecate_workflow` refuses such a call unless the
//! row already reads deprecated, rather than retire the plan's claims and
//! leave the row live. The admin arm writes the row through 237's audited
//! admin definer (`WorkflowRepository::admin_deprecate_row`), which re-checks
//! the live grant and writes the audit row itself. An entry point must still
//! never update an existing row on a path these arms did not admit (a
//! re-ingest stores no goal embedding).

use crate::caller_authority::CallerAuthority;
use crate::errors::{internal_error_logged, internal_error_text, McpError};
use crate::server::EpiGraphMcpFull;
use crate::write_identity::WriteIdentity;

/// Which arm of [`require_workflow_authority`] admitted the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkflowArm {
    /// The caller is the recorded submitter.
    Submitter,
    /// The caller is the operator of the submitter (#503).
    Operator,
    /// The caller acts for principal `operator`: its live operator link names
    /// it, and it is the submitter or the submitter's operator (operator
    /// ruling R-183, one hop).
    Delegate { operator: uuid::Uuid },
    /// The caller writes the workflow's owner group `group`, live.
    OwnerGroupWriter { group: uuid::Uuid },
    /// The AUDITED admin arm.
    Admin,
    /// stdio only: this server has no declared signer identity, so ownership
    /// of a submitted row is undecidable; admitted on a row that passes the
    /// read (and group write) check, with a WARN.
    StdioUndeclaredSigner,
}

/// What [`require_workflow_authority`] admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkflowGrant {
    /// The workflow's recorded submitter, if any.
    pub owner: Option<uuid::Uuid>,
    /// The arm that admitted the caller. Every write it admits records it on
    /// the same transaction through [`record_workflow_write`].
    pub arm: WorkflowArm,
}

impl WorkflowGrant {
    /// Admitted ONLY through the audited admin arm.
    pub(crate) fn is_admin(&self) -> bool {
        matches!(self.arm, WorkflowArm::Admin)
    }
}

/// Refuse the caller unless it has authority over workflow `workflow_id`; see
/// the module doc for the rule and the order of its arms.
///
/// `not_found` is the CALL SITE's answer for a workflow that does not exist
/// (a step tool's unknown name, `evolve_step`'s unknown parent, ...). Over the
/// authenticated transport every REFUSAL to a caller that cannot READ the row
/// is exactly that answer, never text naming the row or its submitter
/// (backlog c831df4a, ruling R-100: ids stay deterministic, so the answer
/// must not confirm one). The caller's own view decides what it is told. It
/// also bounds the owner-group writer arm, which admits only a caller that
/// reads the row; the submitter, operator, delegate and admin arms run
/// whether or not the caller reads it (the ruling masks answers and changes
/// no authority).
///
/// `viewer` is the view the tool resolved for this request. Over the
/// authenticated transport it names `caller` (`write_identity` refuses any
/// other), and the caller's view of the row is read through it on `conn`; the
/// stdio arm uses it only when it names `caller`. Every read stays on `conn`,
/// the write's own transaction, never a second pool connection (backlogs
/// 26a436c6, bdc96181).
///
/// # Errors
/// A workflow-specific refusal naming the submitter (never the claim gate's
/// "cannot retire it" wording, which named the wrong object and verb), the
/// call site's not-found answer for a row the caller cannot read, or an
/// internal error if the caller's view, the submitter, the operator link or
/// the admin grant cannot be read.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn require_workflow_authority(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
    tool_name: &'static str,
    not_found: &(dyn Fn() -> McpError + Send + Sync),
) -> Result<WorkflowGrant, McpError> {
    let owner = epigraph_db::WorkflowRepository::submitter_of(&mut *conn, workflow_id)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!("{tool_name}: could not read the workflow's submitter"),
                e,
            )
        })?;
    let grant = |arm| WorkflowGrant { owner, arm };
    // stdio (backlog 222289f3): no token, so the caller is this server's own
    // agent, checked against the target row on its own stamp.
    let Some(auth) = auth else {
        let arm =
            stdio_workflow_authority(server, conn, caller, viewer, workflow_id, owner, tool_name)
                .await?;
        return Ok(grant(arm));
    };
    let caller_agent = caller.agent_id();
    // The CALLER's view of the row (backlog c831df4a). It words refusals only:
    // a refusal to a caller that cannot read the row is answered as the call
    // site answers an unknown one, and names nothing. Admission is unchanged.
    let view = caller_view_of(conn, viewer, caller_agent, workflow_id, tool_name).await?;
    let readable = view.is_some();
    let refuse = |text: String| {
        if readable {
            crate::errors::invalid_params(text)
        } else {
            not_found()
        }
    };
    // A workflow with NO recorded submitter (written before batch H-b) has no
    // submitter to match and no operator to derive: a writer of its owner
    // group, or the audited admin arm. When the custodian role lands (#529),
    // its check replaces `claims:admin` here. A GROUP row with no record (a
    // plan migration 183 backfilled into its group) is the group's, not the
    // platform's, and is not called one.
    let Some(owner) = owner else {
        if let Some(group) =
            unrecorded_row_owner_group_arm(conn, caller_agent, view.as_ref(), tool_name).await?
        {
            return Ok(grant(WorkflowArm::OwnerGroupWriter { group }));
        }
        let group_row = matches!(view.as_ref(), Some((visibility, _)) if visibility == "group");
        let (subject, kind) = if group_row {
            (
                format!(
                    "workflow {workflow_id} has no recorded submitter (a group workflow written \
                     before batch H-b)"
                ),
                "a workflow with no recorded submitter",
            )
        } else {
            (
                format!(
                    "workflow {workflow_id} has no recorded submitter (legacy platform \
                     workflow, written before batch H-b)"
                ),
                "a legacy platform workflow",
            )
        };
        let needs = "a writer of the workflow's owner group, or a live claims:admin grant (the \
                     audited claims:admin path)";
        return match admin_arm(
            conn,
            auth,
            caller_agent,
            &subject,
            needs,
            tool_name,
            &refuse,
        )
        .await?
        {
            Some(()) => Ok(grant(WorkflowArm::Admin)),
            None => Err(refuse(format!(
                "{subject}; caller agent {caller_agent} does not write the workflow's owner \
                 group and holds no claims:admin. {tool_name} on {kind} requires a writer of its \
                 owner group or the audited claims:admin path. Nothing was written."
            ))),
        };
    };
    // 1. The submitter.
    if caller_agent == owner {
        return Ok(grant(WorkflowArm::Submitter));
    }
    // 2. The submitter's operator (#503; HTTP admits the operator itself, never
    //    the actor arm, exactly as `require_owner_or_admin` does).
    if crate::tools::claims::operator_arm_allows(&mut *conn, caller_agent, owner, false).await? {
        return Ok(grant(WorkflowArm::Operator));
    }
    // 3. A delegate (R-183): the caller's acting link names the submitter,
    //    or the submitter's operator. Over HTTP only with a live delegated
    //    run token, the one way an operated agent holds an HTTP viewer.
    if let Some(operator) = delegate_arm(conn, caller_agent, owner, tool_name).await? {
        if crate::tools::viewer::live_delegation_on(server, &mut *conn, Some(auth), caller_agent)
            .await?
            .is_some()
        {
            return Ok(grant(WorkflowArm::Delegate { operator }));
        }
    }
    // 4. A writer of the workflow's owner group.
    if let Some(group) = owner_group_arm(conn, caller_agent, view.as_ref(), tool_name).await? {
        return Ok(grant(WorkflowArm::OwnerGroupWriter { group }));
    }
    // 5. The AUDITED admin arm.
    let subject = format!("workflow {workflow_id} was submitted by agent {owner}");
    let needs = "the workflow's submitter, the submitter's operator, an agent acting for the \
                 submitter or for the submitter's operator through a live operator link, a \
                 writer of its owner group, or a live claims:admin grant";
    if admin_arm(
        conn,
        auth,
        caller_agent,
        &subject,
        needs,
        tool_name,
        &refuse,
    )
    .await?
    .is_some()
    {
        return Ok(grant(WorkflowArm::Admin));
    }
    Err(refuse(format!(
        "workflow {workflow_id} was submitted by agent {owner}; caller agent {caller_agent} is \
         neither that submitter, its operator, nor an agent acting for it or for its operator \
         through a live operator link, does not write the workflow's owner group, and holds no \
         claims:admin. {tool_name} requires the workflow's submitter, the submitter's operator, \
         an agent acting for the submitter or for the submitter's operator through a live \
         operator link, a writer of its owner group, or the audited claims:admin path. Nothing \
         was written."
    )))
}

/// A hierarchical outcome reporter's standing over the workflow (migration
/// 363, backlog 1b2a760b), decided by [`require_workflow_authority`] on the
/// report's own transaction and NEVER refusing: a caller it would refuse is
/// an [`epigraph_db::ReporterStanding::Outsider`], whose report is private to
/// its own group and does not count toward promotion. Only the arms the
/// promotion rule names (the submitter, its operator, the audited admin arm)
/// count; every other arm keeps the plan's tenancy without counting.
///
/// Reporting stays open to every reader of the plan, as before; the standing
/// only decides where the rows live and whether they count.
#[derive(Clone, Copy)]
pub(crate) struct ReporterAuthority<'a> {
    pub server: &'a EpiGraphMcpFull,
    pub auth: Option<&'a epigraph_auth::AuthContext>,
    pub viewer: &'a epigraph_db::visibility::Viewer,
}

/// The standing each [`WorkflowArm`] gives a reporter.
pub(crate) fn reporter_standing(arm: WorkflowArm) -> epigraph_db::ReporterStanding {
    match arm {
        WorkflowArm::Submitter | WorkflowArm::Operator | WorkflowArm::Admin => {
            epigraph_db::ReporterStanding::Promoting
        }
        WorkflowArm::Delegate { .. }
        | WorkflowArm::OwnerGroupWriter { .. }
        | WorkflowArm::StdioUndeclaredSigner => epigraph_db::ReporterStanding::PlanTenant,
    }
}

#[async_trait::async_trait]
impl crate::tools::workflow_hierarchical::ReporterStandingProbe for ReporterAuthority<'_> {
    async fn standing(
        &self,
        conn: &mut sqlx::PgConnection,
        workflow_id: uuid::Uuid,
    ) -> Result<epigraph_db::ReporterStanding, McpError> {
        let ReporterAuthority {
            server,
            auth,
            viewer,
        } = *self;
        // A caller with no write identity (an HTTP token naming no agent) has
        // no authority to hold; the database then finds it no group to own
        // the report either, and the report is refused before any row.
        let Ok(caller) = server.write_identity(auth, viewer).await else {
            return Ok(epigraph_db::ReporterStanding::Outsider);
        };
        let not_found = || {
            crate::errors::invalid_params(format!("no hierarchical workflow with id {workflow_id}"))
        };
        match require_workflow_authority(
            server,
            conn,
            auth,
            caller,
            viewer,
            workflow_id,
            "report_hierarchical_outcome",
            &not_found,
        )
        .await
        {
            Ok(grant) => {
                let standing = reporter_standing(grant.arm);
                // The admin arm moves the promotion sample of a workflow it
                // does not own: audited on this transaction, as every admin
                // workflow write is, so the report and its audit row commit
                // together. Reached only by a recorded report (a replay
                // returns before the standing is read).
                if grant.is_admin() {
                    audit_admin_workflow_write(
                        conn,
                        auth,
                        caller,
                        "report_hierarchical_outcome",
                        workflow_id,
                        grant.owner,
                        serde_json::json!({ "counts_for_promotion": true }),
                    )
                    .await?;
                }
                Ok(standing)
            }
            // A failed read is a failed report; a refusal is a reader without
            // authority (the refusal paths write nothing and log nothing).
            Err(e) if e.code == rmcp::model::ErrorCode::INTERNAL_ERROR => Err(e),
            Err(_) => Ok(epigraph_db::ReporterStanding::Outsider),
        }
    }
}

/// The owner-group writer arm: `Some(group)` when the caller can READ the row
/// (`view`, its own view of it) and holds a live writer or admin membership
/// of the row's owner group NOW, on `conn` (the write's own transaction,
/// stamped from the caller): the live-membership definer and the session
/// stamp both (`epigraph_ingest_executor::caller_writes_group_now`). An
/// author binding is not a membership, so it admits no agent bound to a human
/// through the allowlist alone; a live operator link admits its agent over the
/// operator's own workflows through [`delegate_arm`], which runs first.
async fn owner_group_arm(
    conn: &mut sqlx::PgConnection,
    caller_agent: uuid::Uuid,
    view: Option<&(String, uuid::Uuid)>,
    tool_name: &'static str,
) -> Result<Option<uuid::Uuid>, McpError> {
    let Some((_, group)) = view else {
        return Ok(None);
    };
    let writes = epigraph_ingest_executor::caller_writes_group_now(conn, caller_agent, *group)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!("{tool_name}: could not check the caller's owner-group membership"),
                e,
            )
        })?;
    Ok(writes.then_some(*group))
}

/// The delegate arm (operator ruling R-183: wherever a principal `P` is
/// admitted by identity, an agent acting for `P` is too): `Some(P)` when the
/// caller's ACTING operator link names `P`, and `P` is the `submitter`
/// itself or the submitter's operator (the upward arm's admission of `P`).
///
/// Both reads run on `conn` (the write's own transaction), through migration
/// 107's two definers, one per side. CALLER side: `epigraph_operator_actor`, a
/// not-retired link record AND a live writer membership of `P`'s own personal
/// group; it returns the caller's DIRECT operator only, so the caller's side
/// is one hop, and it is never the author read (`operator_of_author`), which
/// includes retired links (a retired identity's key may be exposed). TARGET
/// side: `epigraph_operator_of_author(submitter)`, the same record the upward
/// arm admits `P` on, retired links included (an operator owns its retired
/// identities' work). A chain is not followed: an agent operated by an agent
/// operated by `P` names that agent, not `P`.
///
/// The caller-side read GRANTS on the link, so it is made under 107's link
/// lock, shared, held to `conn`'s commit
/// (`AgentRepository::operator_actor_for_act`, backlog f1438bfb): a link
/// retire, or a revoke of the writer row the link needs, that is in flight
/// makes the act wait and read it; one that starts later waits for the act's
/// commit. Every caller passes the transaction it commits on, before that
/// transaction's first write. The target-side read needs no lock: it counts
/// retired links too, and a link record is never deleted.
async fn delegate_arm(
    conn: &mut sqlx::PgConnection,
    caller_agent: uuid::Uuid,
    submitter: uuid::Uuid,
    tool_name: &'static str,
) -> Result<Option<uuid::Uuid>, McpError> {
    let link = epigraph_db::AgentRepository::operator_actor_for_act(&mut *conn, caller_agent)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!("{tool_name}: could not read the caller's operator link"),
                e,
            )
        })?;
    let Some(principal) = link.map(|l| l.operator_id) else {
        return Ok(None);
    };
    if principal == submitter {
        return Ok(Some(principal));
    }
    let submitter_op = epigraph_db::AgentRepository::operator_of_author(&mut *conn, submitter)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!("{tool_name}: could not read the submitter's operator"),
                e,
            )
        })?;
    Ok(submitter_op
        .is_some_and(|o| o.operator_id == principal)
        .then_some(principal))
}

/// The ONE arm a workflow with no recorded submitter admits without a
/// token, on every transport: [`owner_group_arm`], a live writer of the row's
/// owner group. HTTP and stdio both call this, so the rule for such a row
/// cannot drift between them; HTTP then has the audited admin arm, which
/// stdio lacks.
/// The delegate arm ([`delegate_arm`]) is never asked about such a row: it
/// admits an agent acting for a principal admitted by identity, and a row
/// with no recorded submitter admits no one by identity.
async fn unrecorded_row_owner_group_arm(
    conn: &mut sqlx::PgConnection,
    caller_agent: uuid::Uuid,
    view: Option<&(String, uuid::Uuid)>,
    tool_name: &'static str,
) -> Result<Option<uuid::Uuid>, McpError> {
    owner_group_arm(conn, caller_agent, view, tool_name).await
}

/// The stdio arms of [`require_workflow_authority`] (backlog 222289f3; see the
/// module doc's STDIO bullet). `caller` is the write identity, this server's
/// own agent. The check is on the principal that writes: `viewer` (the view
/// the tool resolved for this request) is used only when it names `caller`,
/// which it always does on stdio; any other viewer a driver passed is
/// ignored and the caller's own is resolved instead.
///
/// # One connection (backlog 26a436c6)
///
/// Every read here runs on `conn`, the write's own caller-stamped
/// transaction. The row read used to check out a SECOND, separately stamped
/// connection from the same pool while `conn` was held (twice per target in
/// `deprecate_workflow`), and the operator read and the viewer resolution a
/// third and fourth, so concurrent stdio writes could each hold one
/// connection while waiting for another and exhaust the pool (hold and
/// wait). `conn`'s stamp is the caller's own (`begin_caller_workflow_tx`
/// stamps the write identity's viewer), so the row read answers exactly what
/// the separate stamp answered.
///
/// 1. The caller must READ the row on its OWN stamp (the stamp the write runs
///    on). A row it cannot read is refused without its id or submitter. That text is NOT a
///    tool's own not-found text (an unknown `canonical_name` reaches the
///    executor's "workflow not found"), so a stdio caller can still tell that
///    a hidden name exists: the reveal residual ruling R-100 accepted, as the
///    HTTP twins' 403 does.
/// 2. A GROUP row: the caller must hold a live writer/admin membership of the
///    row's owner group, the group the write lands in.
/// 3. A recorded submitter: the submitter, its operator (the operator
///    itself, as over HTTP), a delegate of the submitter or of its operator
///    ([`delegate_arm`]), or a live writer of the row's owner group; a
///    server with no declared signer identity is admitted with a WARN
///    (undecidable, as for claims). No submitter: a live writer of the row's
///    owner group only ([`unrecorded_row_owner_group_arm`], HTTP's own
///    predicate), else a refusal naming the rule.
///
/// # Errors
/// A refusal (nothing was written), or an internal error if the caller's view
/// or the operator link cannot be read.
async fn stdio_workflow_authority(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    caller: WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
    owner: Option<uuid::Uuid>,
    tool_name: &'static str,
) -> Result<WorkflowArm, McpError> {
    let caller_agent = caller.agent_id();
    let resolved;
    let viewer = if viewer.principal() == Some(caller_agent) {
        viewer
    } else {
        resolved = epigraph_db::visibility::Viewer::resolve(&server.pool, caller_agent)
            .await
            .map_err(|e| {
                internal_error_logged(
                    format!("{tool_name}: could not resolve the stdio caller's viewer"),
                    e,
                )
            })?;
        &resolved
    };
    // On `conn`, never a second connection (see the doc): its stamp is the
    // caller's own, and the in-query predicate states the same view.
    let tenancy = epigraph_db::WorkflowRepository::tenancy_as_viewer(conn, viewer, workflow_id)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!("{tool_name}: could not read the workflow as the stdio caller"),
                e,
            )
        })?;
    let Some((visibility, owner_group)) = tenancy else {
        return Err(crate::errors::invalid_params(format!(
            "{tool_name}: no workflow this caller (agent {caller_agent}) can read matches the \
             request. Nothing was written."
        )));
    };
    if visibility == "group" && !viewer.writable_groups().contains(&owner_group) {
        return Err(crate::errors::invalid_params(format!(
            "{tool_name}: the workflow belongs to a group caller agent {caller_agent} does not \
             write (it holds no live writer or admin membership of the workflow's owner group). \
             Nothing was written."
        )));
    }
    let view = (visibility, owner_group);
    // A row with NO recorded submitter admits on stdio exactly what it admits
    // over HTTP: a live writer of its owner group, through the SAME predicate
    // (`unrecorded_row_owner_group_arm`). HTTP's other arm, the audited
    // admin path, needs a token, so stdio has none. Reading the row is not
    // enough: a public legacy row is readable by everyone, and before this an
    // agent bound to ANY human could extend, edit or take over the head of
    // every public legacy lineage over stdio.
    let Some(owner) = owner else {
        if let Some(group) =
            unrecorded_row_owner_group_arm(conn, caller_agent, Some(&view), tool_name).await?
        {
            return Ok(WorkflowArm::OwnerGroupWriter { group });
        }
        let kind = if view.0 == "group" {
            "a group workflow written before batch H-b"
        } else {
            "legacy platform workflow, written before batch H-b"
        };
        return Err(crate::errors::invalid_params(format!(
            "workflow {workflow_id} has no recorded submitter ({kind}); stdio caller agent \
             {caller_agent} does not write the workflow's owner group. {tool_name} on a workflow \
             with no recorded submitter requires a writer of its owner group (the audited \
             claims:admin path needs an authenticated transport). Nothing was written."
        )));
    };
    if caller_agent == owner {
        return Ok(WorkflowArm::Submitter);
    }
    if crate::tools::claims::operator_arm_allows(&mut *conn, caller_agent, owner, false).await? {
        return Ok(WorkflowArm::Operator);
    }
    if let Some(operator) = delegate_arm(conn, caller_agent, owner, tool_name).await? {
        return Ok(WorkflowArm::Delegate { operator });
    }
    if let Some(group) = owner_group_arm(conn, caller_agent, Some(&view), tool_name).await? {
        return Ok(WorkflowArm::OwnerGroupWriter { group });
    }
    if !server.signer_identity_declared {
        tracing::warn!(
            workflow_id = %workflow_id,
            submitter = %owner,
            caller_agent = %caller_agent,
            tool = tool_name,
            "workflow mutation allowed on stdio over another agent's workflow: this server has \
             no declared signer identity (--agent-key / --agent-model absent), so ownership is \
             undecidable. Pass --agent-key to enforce the submitter rule."
        );
        return Ok(WorkflowArm::StdioUndeclaredSigner);
    }
    Err(crate::errors::invalid_params(format!(
        "workflow {workflow_id} was submitted by agent {owner}; stdio caller agent \
         {caller_agent} is neither that submitter, its operator, nor an agent acting for it or \
         for its operator through a live operator link, and does not write the workflow's owner \
         group. {tool_name} over stdio requires the workflow's submitter, the submitter's \
         operator, an agent acting for the submitter or for the submitter's operator through a \
         live operator link, or a writer of its owner group (the audited claims:admin path needs \
         an authenticated transport). Nothing was written."
    )))
}

/// `(visibility, owner_group_id)` of workflow `workflow_id` as the caller
/// `caller_agent` reads it, on the act's own connection (so the answer is
/// what both that connection's stamp and the caller read), or `None` when the
/// caller cannot read it (backlog c831df4a).
///
/// The view is `viewer`, the caller's own: over the authenticated transport
/// `write_identity` refused a viewer naming any other principal, and the
/// ingest passes the caller's resolved viewer. It used to be resolved again
/// here on `server.pool`, a SECOND pool connection taken while the write's
/// transaction held `conn` (backlog bdc96181: concurrent HTTP workflow writes
/// on a small pool each held one connection and waited for another). A viewer
/// naming anyone else is refused, never resolved on the pool.
async fn caller_view_of(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    caller_agent: uuid::Uuid,
    workflow_id: uuid::Uuid,
    tool_name: &'static str,
) -> Result<Option<(String, uuid::Uuid)>, McpError> {
    if viewer.principal() != Some(caller_agent) {
        return Err(internal_error_text(format!(
            "{tool_name}: the request's view is not the caller's own, so the caller's authority \
             over the workflow cannot be decided. Nothing was written."
        )));
    }
    epigraph_db::WorkflowRepository::tenancy_as_viewer(conn, viewer, workflow_id)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!("{tool_name}: could not read the workflow as the caller"),
                e,
            )
        })
}

/// The AUDITED admin arm, shared by a submitted workflow (after its submitter
/// and operator arms) and a legacy one (its only arm). The token's scope is
/// necessary, not sufficient: its client record must still grant
/// `claims:admin` to this principal (migration 111's ADM02 predicate), and the
/// write that follows records a `workflows.admin_write` audit row on the same
/// transaction.
///
/// `Ok(Some(()))`: admitted. `Ok(None)`: the token holds no `claims:admin`, so
/// the caller words its own refusal. `Err`: the token holds `claims:admin` but
/// its client record grants none (ADM02), refused through `refuse` with
/// `subject` naming the workflow and `needs` naming the arms that would admit
/// (`refuse` masks the text for a caller that cannot read the row).
async fn admin_arm(
    conn: &mut sqlx::PgConnection,
    auth: &epigraph_auth::AuthContext,
    caller_agent: uuid::Uuid,
    subject: &str,
    needs: &str,
    tool_name: &'static str,
    refuse: &(dyn Fn(String) -> McpError + Send + Sync),
) -> Result<Option<()>, McpError> {
    if !auth.has_scope("claims:admin") {
        return Ok(None);
    }
    let live = epigraph_db::SecurityEventRepository::admin_grant_is_live(
        &mut *conn,
        auth.client_id,
        caller_agent,
        auth.admin_scopes == epigraph_auth::AdminScopePosture::Armed,
    )
    .await
    .map_err(|e| {
        internal_error_logged(
            format!("{tool_name}: could not re-check the admin grant"),
            e,
        )
    })?;
    if live {
        return Ok(Some(()));
    }
    Err(refuse(format!(
        "{subject}; caller agent {caller_agent} holds claims:admin in its token, but the token's \
         client record ({}) grants it no live claims:admin, so the audited admin path refused it \
         (ADM02). {tool_name} requires {needs}. Nothing was written.",
        auth.client_id
    )))
}

/// The `details` of a `workflows.admin_write` audit row: the tool, the
/// target, its recorded submitter, the token's delegator and the tool's own
/// before / after facts. Shared by [`audit_admin_workflow_write`] and the
/// admin deprecation of a row (`deprecate_workflow`), whose definer writes the
/// row itself.
///
/// The admin arm needs a token, so its row is always an authenticated
/// call's; it states so, as every `workflows.caller_write` row states its
/// transport (backlog 26a436c6), and it names the token's delegator, null for
/// an undelegated token (backlog 7d95803e).
pub(crate) fn admin_workflow_audit_record(
    tool_name: &'static str,
    workflow_id: uuid::Uuid,
    submitter: Option<uuid::Uuid>,
    delegated_by: Option<uuid::Uuid>,
    details: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "action": tool_name,
        "workflow_id": workflow_id,
        "submitter": submitter,
        "transport": "http",
        "delegated_by": delegated_by,
        "write": details,
    })
}

/// Record a cross-owner workflow write made through the audited admin arm
/// (`workflows.admin_write`), on the SAME transaction as the write, so the two
/// commit together or not at all. `details` carries the tool's own before /
/// after facts; this adds the admin, the token and the target.
///
/// # Errors
/// An internal error if the audit row cannot be written; the caller's write
/// then rolls back with it.
pub(crate) async fn audit_admin_workflow_write(
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    tool_name: &'static str,
    workflow_id: uuid::Uuid,
    submitter: Option<uuid::Uuid>,
    details: serde_json::Value,
) -> Result<(), McpError> {
    let Some(token) = auth else {
        return Err(internal_error_text(format!(
            "{tool_name}: an admin workflow write with no token to audit. Nothing was written."
        )));
    };
    let record = admin_workflow_audit_record(
        tool_name,
        workflow_id,
        submitter,
        token.delegated_by,
        details,
    );
    // Migration 112's definer, not an INSERT: the audit row is written with
    // the definer's own guarantees (the token's live grant re-checked) on
    // whatever stamp the write runs on; it used to be the system agent's, where
    // `security_events_append` refused an INSERT attributed to the caller.
    epigraph_db::SecurityEventRepository::admin_audit_write(
        &mut *conn,
        token.client_id,
        token.jti,
        caller.agent_id(),
        "workflows.admin_write",
        &record,
    )
    .await
    .map_err(|e| {
        internal_error_logged(
            format!("{tool_name}: could not write the admin audit row. Nothing was written."),
            e,
        )
    })
}

/// Record the write a [`WorkflowGrant`] admitted, on the SAME transaction as
/// the write: the admin arm's `workflows.admin_write` row
/// ([`audit_admin_workflow_write`]); for every other arm,
/// [`record_caller_workflow_write`], on either transport. `details` carries
/// the tool's own facts.
///
/// # Errors
/// An internal error if the row cannot be written; the caller's write then
/// rolls back with it.
pub(crate) async fn record_workflow_write(
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    tool_name: &'static str,
    workflow_id: uuid::Uuid,
    grant: WorkflowGrant,
    details: serde_json::Value,
) -> Result<(), McpError> {
    if grant.is_admin() {
        return audit_admin_workflow_write(
            conn,
            auth,
            caller,
            tool_name,
            workflow_id,
            grant.owner,
            details,
        )
        .await;
    }
    record_caller_workflow_write(conn, auth, caller, tool_name, workflow_id, grant, details).await
}

/// The PROVENANCE of a write admitted through any non-admin arm, on either
/// transport: one `workflows.caller_write`
/// `security_events` row on the write's own transaction
/// (`SecurityEventRepository::workflow_caller_write`), recording the arm, the
/// acting agent, the human it acted for (`operator`: the caller itself on the
/// operator arm, the submitter on the delegate arm, null on the submitter
/// arm), the submitter, the tool, the
/// workflow and the token. The rows the write makes are authored and stamped
/// by the caller; this row records under which arm it acted, and the
/// `AUTHORED` edges which claims it created. `transport` says which transport carried
/// the call; a stdio row has no token (`client_id` / `token_jti` null). A
/// no-op for an admin grant (the admin arm has its own row).
///
/// # Errors
/// An internal error if the row cannot be written; the caller's write then
/// rolls back with it.
pub(crate) async fn record_caller_workflow_write(
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    tool_name: &'static str,
    workflow_id: uuid::Uuid,
    grant: WorkflowGrant,
    details: serde_json::Value,
) -> Result<(), McpError> {
    let acting = caller.agent_id();
    let (arm, operator, owner_group) = match grant.arm {
        WorkflowArm::Admin => return Ok(()),
        WorkflowArm::Submitter => ("submitter", None, None),
        WorkflowArm::Operator => ("operator", Some(acting), None),
        WorkflowArm::Delegate { operator } => ("delegate", Some(operator), None),
        WorkflowArm::OwnerGroupWriter { group } => ("owner_group_writer", None, Some(group)),
        WorkflowArm::StdioUndeclaredSigner => ("undeclared_signer", None, None),
    };
    let authority = CallerAuthority::of(auth);
    let transport = authority.transport_label();
    let (client_id, token_jti, delegated_by) = match authority {
        CallerAuthority::Http(token) => {
            (Some(token.client_id), Some(token.jti), token.delegated_by)
        }
        CallerAuthority::Stdio => (None, None, None),
    };
    if authority.is_http() && matches!(grant.arm, WorkflowArm::StdioUndeclaredSigner) {
        return Err(internal_error_text(format!(
            "{tool_name}: a stdio-only {arm} grant on an authenticated call. Nothing was written."
        )));
    }
    let record = serde_json::json!({
        "action": tool_name,
        "workflow_id": workflow_id,
        "submitter": grant.owner,
        "arm": arm,
        "acting_agent": acting,
        "operator": operator,
        "owner_group": owner_group,
        "transport": transport,
        "client_id": client_id,
        "token_jti": token_jti,
        // A delegated run token's delegator (`dlg`), the credential whose
        // authority a delegate exercised (backlog 7d95803e); null otherwise.
        "delegated_by": delegated_by,
        "write": details,
    });
    epigraph_db::SecurityEventRepository::workflow_caller_write(&mut *conn, &record)
        .await
        .map_err(|e| {
            internal_error_logged(
                format!(
                    "{tool_name}: could not record the write's provenance. Nothing was written."
                ),
                e,
            )
        })
}

/// Remove the submitter key from caller-supplied workflow metadata, so only the
/// ingest entry point can write it.
pub(crate) fn strip_submitter(metadata: &mut serde_json::Value) {
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(epigraph_db::WorkflowRepository::SUBMITTER_KEY);
    }
}
