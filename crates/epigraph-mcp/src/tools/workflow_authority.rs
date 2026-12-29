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
//! * CONTROL IS THE OWNER GROUP (ownership P1, "teams own"; backlog
//!   ee290133). On every transport, an EDIT (`add_step`, `evolve_step`,
//!   `improve_workflow_hierarchy`, every new generation, `link_alternative`'s
//!   rival gate, `link_hierarchical`) needs a live WRITER of the row's owner
//!   group; a RETIREMENT (`deprecate_workflow`, and `delete_step` through
//!   [`DELETE_STEP_NEEDS`]) needs a live ADMIN of it. "Live" is
//!   `GroupMembershipRepository::owner_group_control_conn` at
//!   `ControlVerb::Content`, on the write's own transaction: a membership of
//!   the caller (direct or through a role binding) AND a session stamp that
//!   writes the group. Over the authenticated transport the AUDITED admin arm
//!   (below) admits too. A team's workflows are the team's: whoever submitted
//!   a row, any live writer of its group may edit it and publish its next
//!   generation, and a submitter that no longer writes the group may not.
//! * THE RECORDED SUBMITTER GRANTS NOTHING. It used to admit the submitter,
//!   its operator (#503) and a delegate live-linked to either (ruling R-183)
//!   by identity. Those arms are gone: the submitter is a recorded value, kept
//!   on the row, inherited by a new generation and named in every provenance
//!   row, and nothing else. An author binding or an operator link confers no
//!   membership, so neither admits anyone; an operated agent acts on a team's
//!   workflow only as a member of that team.
//! * STDIO (backlog 222289f3). The writes run on the caller's own stamp. The
//!   stdio caller (this server's own agent, the write identity) is checked
//!   against the TARGET row ([`stdio_workflow_authority`]): it must READ the
//!   row on its OWN stamp (a row it cannot read is refused without naming it)
//!   and hold the tool's control over the row's owner group, through the same
//!   predicate as HTTP. There is no admin arm without a token.
//! * A NEW GENERATION of a lineage inherits the head's submitter (an
//!   unrecorded head passes on no record), whoever the writer that published
//!   it is.
//! * STDIO NEEDS A DECLARED SIGNER (operator ruling on backlog a37edb42). A
//!   server with NO declared signer identity (no `--agent-key`: a random
//!   per-process agent) is refused EVERY mutation of an existing workflow,
//!   before the row is read, with nothing written. Its agent is a different
//!   one on every start, so no rule above can name it: it used to be admitted
//!   on any row that passed the read and group-write check, with a WARN
//!   ("ownership is undecidable"), recorded as `arm = undeclared_signer`. That
//!   arm is gone. Claims are decided by their owner group
//!   (`tools::claims::require_owner_or_admin`), on every transport.
//! * PROVENANCE. Every write admitted over the authenticated transport is
//!   recorded on its own transaction ([`record_workflow_write`]): the admin
//!   arm's `workflows.admin_write` row, and for every other arm
//!   one `workflows.caller_write` `security_events` row
//!   ([`record_caller_workflow_write`]) naming the `arm`
//!   (`owner_group_writer`), the `control` the caller held (`writer` /
//!   `admin`), the `acting_agent`, the `owner_group`, the recorded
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
//! * THE ADMIN ARM ADMITS EDITS ONLY. A RETIREMENT (`delete_step`,
//!   `deprecate_workflow`: `need` is [`Control::Admin`]) has no admin arm at
//!   all: only a live admin of the owner group retires a workflow (operator
//!   ruling 99bf36ee, 2026-12-21; backlog 352a42b8). A `claims:admin` token,
//!   its grant live or not, is refused as any other caller is, in words that
//!   offer no admin path. The break-glass is the operator's privileged
//!   maintenance session, never a token's scope. Before the ruling the gate
//!   admitted the scope and migration 435's definer then refused it.
//! * A workflow with NO record (every workflow written before batch H-b)
//!   follows the same rule: a live writer (admin, to retire) of its owner
//!   group, or for an edit the audited admin arm. A legacy platform row is
//!   owned by a memberless group, so only the admin arm edits it, its audit
//!   row records `"submitter": null`, and no request retires it. When the custodian role (#529) lands, its
//!   check replaces `claims:admin` in `admin_arm`.
//! * A refusal names the WORKFLOW, its owner group and the control the tool
//!   needs. It names them only to a caller that can READ the row (backlog
//!   c831df4a, ruling R-100): a REFUSAL to a caller that cannot read the row
//!   is the call site's not-found answer, with no id and no arm.
//!
//! Writing as the caller adds the database's own check on top of these arms
//! for the rows a write CREATES: they land in a group the caller writes
//! (`epigraph_ingest_executor::owner`) and row security refuses a new claim or
//! edge in one it does not. On the existing `workflows` row itself, migration
//! 237's `workflows_update_owner` admits an UPDATE (or a row lock) only from a
//! writer of the row's owner group, public rows included, so the database
//! backs the owner-group arm. An entry point must still never update an
//! existing row on a path these arms did not admit (a re-ingest stores no goal
//! embedding).

use crate::caller_authority::CallerAuthority;
use crate::errors::{internal_error_logged, internal_error_text, McpError};
use crate::server::EpiGraphMcpFull;
use crate::write_identity::WriteIdentity;
use epigraph_db::{Control, ControlVerb};

/// The control a workflow DELETE needs: `delete_step` retires plan
/// memberships, a retirement, so an ADMIN of the plan's owner group (operator
/// ruling 2026-12-20). The one switch for it: migration 435's
/// `epigraph_retire_plan_members` re-checks the same level in the database.
pub(crate) const DELETE_STEP_NEEDS: Control = Control::Admin;

/// The scope that MCP `link_hierarchical`, `link_alternative` and a closing
/// `patch_edge` ask for an edge with a workflow at either end, over and above
/// `edges:write`: it changes what a workflow runs or references, so it takes the
/// scope of `add_step` and `evolve_step`. Asked before anything is written.
/// Stdio carries no token and has no scope gate.
pub(crate) fn require_workflow_edge_scope(
    auth: Option<&epigraph_auth::AuthContext>,
    tool: &str,
    end_types: [&str; 2],
) -> Result<(), McpError> {
    let may_change_workflows = auth.is_none_or(|a| a.has_scope("claims:write"));
    if end_types.contains(&"workflow") && !may_change_workflows {
        return Err(crate::errors::denied(format!(
            "Forbidden: tool '{tool}' requires scope 'claims:write' for an edge with a \
             workflow at either end; nothing was written."
        )));
    }
    Ok(())
}

/// Which arm of [`require_workflow_authority`] admitted the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkflowArm {
    /// The caller holds `control` over the workflow's owner group `group`,
    /// live, on the write's own transaction (at least the level the tool
    /// asked for).
    OwnerGroup { group: uuid::Uuid, control: Control },
    /// The AUDITED admin arm.
    Admin,
}

/// What [`require_workflow_authority`] admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkflowGrant {
    /// The workflow's recorded submitter, if any: a recorded, inherited value
    /// that grants nothing.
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

/// The words a refusal uses for the control a tool needs.
fn needs_text(need: Control) -> &'static str {
    match need {
        Control::Writer => "a live writer (or admin) of the workflow's owner group",
        Control::Admin => "a live admin of the workflow's owner group",
    }
}

/// Refuse the caller unless it holds `need` over workflow `workflow_id`'s
/// owner group, or, for an EDIT over the authenticated transport, the audited
/// admin arm; see the module doc for the rule.
///
/// `need` is the tool's: [`Control::Writer`] for an edit (`add_step`,
/// `evolve_step`, a new generation, a rival link), [`Control::Admin`] for a
/// retirement (`deprecate_workflow`, `delete_step` through
/// [`DELETE_STEP_NEEDS`]), which no admin arm admits. The recorded submitter is read for the grant (and
/// so for the provenance row) and admits nothing.
///
/// `not_found` is the CALL SITE's answer for a workflow that does not exist
/// (a step tool's unknown name, `evolve_step`'s unknown parent, ...). Over the
/// authenticated transport every REFUSAL to a caller that cannot READ the row
/// is exactly that answer, never text naming the row (backlog c831df4a,
/// ruling R-100: ids stay deterministic, so the answer must not confirm one).
/// The owner-group arm admits only a caller that reads the row; the admin arm
/// runs whether or not the caller reads it (the ruling masks answers and
/// changes no authority).
///
/// `viewer` is the view the tool resolved for this request. Over the
/// authenticated transport it names `caller` (`write_identity` refuses any
/// other), and the caller's view of the row is read through it on `conn`; the
/// stdio arm uses it only when it names `caller`. Every read stays on `conn`,
/// the write's own transaction, never a second pool connection (backlogs
/// 26a436c6, bdc96181).
///
/// # Errors
/// A workflow-specific refusal naming the control the tool needs, the call
/// site's not-found answer for a row the caller cannot read, or an internal
/// error if the caller's view, the submitter, the membership or the admin
/// grant cannot be read.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn require_workflow_authority(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
    tool_name: &'static str,
    need: Control,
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
            stdio_workflow_authority(server, conn, caller, viewer, workflow_id, need, tool_name)
                .await?;
        return Ok(grant(arm));
    };
    let caller_agent = caller.agent_id();
    // The CALLER's view of the row (backlog c831df4a). It bounds the
    // owner-group arm and words refusals: a refusal to a caller that cannot
    // read the row is answered as the call site answers an unknown one, and
    // names nothing.
    let view = caller_view_of(conn, viewer, caller_agent, workflow_id, tool_name).await?;
    let readable = view.is_some();
    let refuse = |text: String| {
        if readable {
            crate::errors::invalid_params(text)
        } else {
            not_found()
        }
    };
    // 1. The owner group: a live member at `need` or above, on this stamp.
    if let Some(arm) = owner_group_arm(conn, caller_agent, view.as_ref(), need, tool_name).await? {
        return Ok(grant(arm));
    }
    // 2. The AUDITED admin arm: edits only. A retirement asks nothing of the
    //    token's scope, so its refusal below is the one any caller gets
    //    (ruling 99bf36ee).
    if admin_arm_applies(need) {
        let subject = format!("workflow {workflow_id}");
        let needs = format!("{}, or a live claims:admin grant", needs_text(need));
        if admin_arm(
            conn,
            auth,
            caller_agent,
            &subject,
            &needs,
            tool_name,
            &refuse,
        )
        .await?
        .is_some()
        {
            return Ok(grant(WorkflowArm::Admin));
        }
    }
    let group = view.as_ref().map(|(_, g)| *g);
    Err(refuse(refusal_text(
        workflow_id,
        group,
        caller_agent,
        need,
        tool_name,
        true,
    )))
}

/// Whether the audited `claims:admin` arm can admit a tool that needs `need`:
/// an edit's [`Control::Writer`] only. [`Control::Admin`] is what a retirement
/// needs, and only a live admin of the owner group retires a workflow
/// (operator ruling 99bf36ee).
fn admin_arm_applies(need: Control) -> bool {
    match need {
        Control::Writer => true,
        Control::Admin => false,
    }
}

/// The refusal for a caller that reads the row and holds `need` over neither
/// its owner group nor (for an edit over HTTP) the audited admin arm. A
/// recorded submitter is not named: it grants nothing. A retirement's text
/// names the owner group's admin and nothing else (`admin_arm_applies`).
fn refusal_text(
    workflow_id: uuid::Uuid,
    group: Option<uuid::Uuid>,
    caller_agent: uuid::Uuid,
    need: Control,
    tool_name: &'static str,
    http: bool,
) -> String {
    let group = group.map_or_else(String::new, |g| format!(" (owner group {g})"));
    let (holds, admin) = if !admin_arm_applies(need) {
        ("", "")
    } else if http {
        (
            " and holds no claims:admin",
            ", or the audited claims:admin path",
        )
    } else {
        (
            "",
            " (the audited claims:admin path needs an authenticated transport)",
        )
    };
    format!(
        "workflow {workflow_id}{group}: caller agent {caller_agent} is not {} on this \
         session{holds}. {tool_name} requires {}, whoever submitted the workflow{admin}. Nothing \
         was written.",
        needs_text(need),
        needs_text(need),
    )
}

/// A hierarchical outcome reporter's standing over the workflow (migration
/// 363, backlog 1b2a760b), decided by [`require_workflow_authority`] at
/// [`Control::Writer`] on the report's own transaction and NEVER refusing: a
/// caller it would refuse is an [`epigraph_db::ReporterStanding::Outsider`],
/// whose report is private to its own group and does not count toward
/// promotion. A writer (or admin) of the plan's owner group, and the audited
/// admin arm, count.
///
/// Reporting stays open to every reader of the plan, as before; the standing
/// only decides where the rows live and whether they count.
#[derive(Clone, Copy)]
pub(crate) struct ReporterAuthority<'a> {
    pub server: &'a EpiGraphMcpFull,
    pub auth: Option<&'a epigraph_auth::AuthContext>,
    pub viewer: &'a epigraph_db::visibility::Viewer,
}

/// The standing each [`WorkflowArm`] gives a reporter: every arm promotes
/// (the owner group's writers are the team the plan belongs to).
pub(crate) fn reporter_standing(arm: WorkflowArm) -> epigraph_db::ReporterStanding {
    match arm {
        WorkflowArm::OwnerGroup { .. } | WorkflowArm::Admin => {
            epigraph_db::ReporterStanding::Promoting
        }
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
            Control::Writer,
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

/// The owner-group arm, on every transport: `Some(OwnerGroup)` when the
/// caller can READ the row (`view`, its own view of it) and holds `need` or
/// more over the row's owner group NOW, on `conn` (the write's own
/// transaction, stamped from the caller):
/// `GroupMembershipRepository::owner_group_control_conn` at
/// [`ControlVerb::Content`], a live membership of the caller (direct or
/// through a role binding) AND a stamp that writes the group. Content, never
/// Label: migration 392's operator-team grant admits a claim's labels only,
/// and admits no workflow write. An author binding or an operator link is no
/// membership, so neither admits anyone.
async fn owner_group_arm(
    conn: &mut sqlx::PgConnection,
    caller_agent: uuid::Uuid,
    view: Option<&(String, uuid::Uuid)>,
    need: Control,
    tool_name: &'static str,
) -> Result<Option<WorkflowArm>, McpError> {
    let Some((_, group)) = view else {
        return Ok(None);
    };
    let held = epigraph_db::GroupMembershipRepository::owner_group_control_conn(
        conn,
        caller_agent,
        *group,
        ControlVerb::Content,
    )
    .await
    .map_err(|e| {
        internal_error_logged(
            format!("{tool_name}: could not check the caller's owner-group membership"),
            e,
        )
    })?;
    Ok(match held {
        Some(control) if need.admits(Some(control)) => Some(WorkflowArm::OwnerGroup {
            group: *group,
            control,
        }),
        _ => None,
    })
}

/// The stdio arm of [`require_workflow_authority`] (backlog 222289f3; see the
/// module doc's STDIO bullet). `caller` is the write identity, this server's
/// own agent. The check is on the principal that writes: `viewer` (the view
/// the tool resolved for this request) is used only when it names `caller`,
/// which it always does on stdio; any other viewer a driver passed is
/// ignored and the caller's own is resolved instead.
///
/// # One connection (backlog 26a436c6)
///
/// Every read here runs on `conn`, the write's own caller-stamped
/// transaction, never a second connection from the same pool while `conn` is
/// held (hold and wait). `conn`'s stamp is the caller's own
/// (`begin_caller_workflow_tx` stamps the write identity's viewer).
///
/// 0. This server must have a DECLARED signer identity (`--agent-key`): one
///    with a generated per-process agent is refused before anything is read
///    (operator ruling on backlog a37edb42; see the module doc).
/// 1. The caller must READ the row on its OWN stamp (the stamp the write runs
///    on). A row it cannot read is refused without its id. That text is NOT a
///    tool's own not-found text (an unknown `canonical_name` reaches the
///    executor's "workflow not found"), so a stdio caller can still tell that
///    a hidden name exists: the reveal residual ruling R-100 accepted, as the
///    HTTP twins' 403 does.
/// 2. The caller must hold `need` over the row's owner group
///    ([`owner_group_arm`], HTTP's own predicate). There is no admin arm
///    without a token.
///
/// # Errors
/// A refusal (nothing was written), or an internal error if the caller's view
/// or the membership cannot be read.
async fn stdio_workflow_authority(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    caller: WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
    need: Control,
    tool_name: &'static str,
) -> Result<WorkflowArm, McpError> {
    if !server.signer_identity_declared {
        return Err(crate::errors::invalid_params(format!(
            "{tool_name} over stdio needs a declared signer identity (--agent-key); this server's \
             agent is generated per process, so no workflow authority rule can name it. Nothing \
             was written."
        )));
    }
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
    let Some(view) = tenancy else {
        return Err(crate::errors::invalid_params(format!(
            "{tool_name}: no workflow this caller (agent {caller_agent}) can read matches the \
             request. Nothing was written."
        )));
    };
    if let Some(arm) = owner_group_arm(conn, caller_agent, Some(&view), need, tool_name).await? {
        return Ok(arm);
    }
    Err(crate::errors::invalid_params(refusal_text(
        workflow_id,
        Some(view.1),
        caller_agent,
        need,
        tool_name,
        false,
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

/// The AUDITED admin arm of an EDIT, after the owner-group arm, on every row
/// (a legacy platform row's only arm; `admin_arm_applies`). The token's scope is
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
    match live_admin_grant(conn, auth, caller_agent, tool_name).await? {
        None => return Ok(None),
        Some(true) => return Ok(Some(())),
        Some(false) => {}
    }
    Err(refuse(format!(
        "{subject}; caller agent {caller_agent} holds claims:admin in its token, but the token's \
         client record ({}) grants it no live claims:admin, so the audited admin path refused it \
         (ADM02). {tool_name} requires {needs}. Nothing was written.",
        auth.client_id
    )))
}

/// What the audited admin arm asks of a token: `None` when the request holds no
/// `claims:admin` authority (no scope, or an unelevated request while the
/// admin-scope switch is armed), else whether the token's client record still
/// grants it to `caller_agent`.
async fn live_admin_grant(
    conn: &mut sqlx::PgConnection,
    auth: &epigraph_auth::AuthContext,
    caller_agent: uuid::Uuid,
    tool_name: &'static str,
) -> Result<Option<bool>, McpError> {
    if !auth.has_scope("claims:admin") {
        return Ok(None);
    }
    epigraph_db::SecurityEventRepository::admin_grant_is_live(
        &mut *conn,
        auth.client_id,
        caller_agent,
        auth.admin_scopes == epigraph_auth::AdminScopePosture::Armed,
    )
    .await
    .map(Some)
    .map_err(|e| {
        internal_error_logged(
            format!("{tool_name}: could not re-check the admin grant"),
            e,
        )
    })
}

/// The admin act a plan write may name, by the same checks as [`admin_arm`],
/// whichever arm admitted the caller over the workflow. The plan definers use
/// it only for a row no writer arm admits, re-check it, and audit that row as
/// `admin`. `None` leaves such a row to their own refusal.
///
/// # Errors
/// An internal error if the grant could not be read.
pub(crate) async fn plan_admin_act(
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: WriteIdentity,
    tool_name: &'static str,
) -> Result<Option<epigraph_db::repos::PlanMemberAdminAct>, McpError> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    let live = live_admin_grant(conn, auth, caller.agent_id(), tool_name).await?;
    Ok(
        (live == Some(true)).then_some(epigraph_db::repos::PlanMemberAdminAct {
            client_id: auth.client_id,
            token_jti: auth.jti,
        }),
    )
}

/// The `details` of a `workflows.admin_write` audit row: the tool, the
/// target, its recorded submitter, the token's delegator and the tool's own
/// before / after facts, as [`audit_admin_workflow_write`] writes them.
///
/// The admin arm needs a token, so its row is always an authenticated
/// call's; it states so, as every `workflows.caller_write` row states its
/// transport (backlog 26a436c6), and it names the token's delegator, null for
/// an undelegated token (backlog 7d95803e).
fn admin_workflow_audit_record(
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
/// control the caller held, the acting agent, the owner group, the recorded
/// submitter, the tool, the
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
    let (arm, control, owner_group) = match grant.arm {
        WorkflowArm::Admin => return Ok(()),
        // The arm's label is unchanged from the writer arm it replaces, so a
        // reader of earlier rows keys on one name; `control` says whether the
        // caller held the group's admin.
        WorkflowArm::OwnerGroup { group, control } => {
            ("owner_group_writer", control.as_str(), group)
        }
    };
    let authority = CallerAuthority::of(auth);
    let transport = authority.transport_label();
    let (client_id, token_jti, delegated_by) = match authority {
        CallerAuthority::Http(token) => {
            (Some(token.client_id), Some(token.jti), token.delegated_by)
        }
        CallerAuthority::Stdio => (None, None, None),
    };
    let record = serde_json::json!({
        "action": tool_name,
        "workflow_id": workflow_id,
        "submitter": grant.owner,
        "arm": arm,
        "control": control,
        "acting_agent": acting,
        // No arm acts for anyone since the identity arms went: kept, null,
        // so the row's shape is the one earlier rows have.
        "operator": serde_json::Value::Null,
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
