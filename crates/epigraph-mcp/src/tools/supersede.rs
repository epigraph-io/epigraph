use rmcp::model::{CallToolResult, ContentBlock};

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{
    MarkDuplicateParams, RetractClaimParams, SupersedeClaimParams, UnmarkDuplicateParams,
};
use epigraph_auth::claim_act::ClaimActRefusal;
use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, DuplicateProvenance};
use epigraph_engine::admin_cascade::{
    self, CascadeCause, CascadeStatus, CascadeTrigger, OauthPrincipal,
};
use epigraph_engine::retraction_cascade::CascadeReport;

pub async fn supersede_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SupersedeClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let old = parse_uuid(&params.claim_id)?;
    // The replacement's size cap, before the act's transaction opens: a refusal
    // leaves the old claim current.
    crate::tools::claims::check_claim_content_length(&params.content)?;
    // The replacement's truth value, refused (not clamped) before the act, as
    // its HTTP twin refuses it (backlog 41cd11dd).
    let truth_value = crate::errors::unit_interval("truth_value", params.truth_value)?;
    let old_claim_id = ClaimId::from_uuid(old);

    // The gate read, the authority decision and the stamped transaction the
    // act runs on (batch OA1): see [`begin_claim_act`]. `actor` is the
    // principal that transaction is stamped as; `caller` is the agent that
    // called, which the cascade's audit row names (the same agent unless a
    // `claims:admin` caller borrowed this server's stamp, in which case the
    // operator binding is still checked on the caller, whom the borrow's
    // record names: migrations 439 and 440).
    // The act's edges are attested at INSERT with the server's key (backlog
    // `dae795f8`), resolved before the act's transaction opens.
    let edge_key = server.edge_signing_key().await?;
    let (mut tx, actor, caller, borrowed) = begin_claim_act(
        server,
        viewer,
        auth,
        old,
        None,
        epigraph_db::Control::Writer,
        "supersede_claim",
        "supersede",
    )
    .await?;

    // THE DEPENDENTS (backlog 80ab341f): every current claim the retired claim
    // supports or corroborates, with its cached belief, read BEFORE the act and
    // the cascade move those edges onto the replacement. The cascade's report
    // names only the dependents it found a derived record to repair on, and a
    // deferred cascade names none, so this is the caller's one complete list.
    // Read through the CALLER's viewer (edge and claim predicates both) on the
    // act's own transaction: on the `claims:admin` borrow that transaction is
    // stamped as this server's agent, and the caller's predicate still bounds
    // what is named. A failed read fails the call before anything commits.
    let dependents = epigraph_db::EdgeRepository::claim_dependents(&mut *tx, viewer, old)
        .await
        .map_err(internal_error)?;

    // THE ACT (migration 117): retire the claim, insert the replacement and the
    // `supersedes` edge. It does NOT migrate the old claim's other edges: an
    // incoming edge is its source writer's assertion, and re-pointing another
    // writer's edge is the administrative cascade's job below.
    let truth = TruthValue::clamped(truth_value);
    //
    // The replacement is credited to the CALLER, the agent that wrote it
    // (ownership P3, backlog 3d02368f: the writer is the author), and the
    // caller is also recorded as its `AUTHORED` edge (backlog 73085534). It
    // stays in the retired claim's owner group. Not the borrowed server
    // stamp: an admin's borrow credits the calling admin, never the server
    // agent whose transaction it borrows.
    let (new_id, old_id) = ClaimRepository::supersede_act_conn(
        &mut tx,
        Some(edge_key),
        old_claim_id,
        &params.content,
        truth,
        &params.reason,
        epigraph_db::SupersedeActor::new(caller, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .map_err(|e| match borrowed {
        Some(borrow) => borrowed_supersede_refusal(old, borrow, e),
        None => supersede_refusal(old, e),
    })?;

    let trigger = CascadeTrigger::new(
        CascadeCause::Supersede,
        Some(caller),
        auth.map(OauthPrincipal::from),
        old_id,
        Some(new_id),
    );
    // The administrative connection is acquired BEFORE the act commits. With
    // none (not configured, or unusable), the deferral is recorded in the act's
    // own transaction, attributed to the principal it is stamped with, so the
    // act and its audit row commit together (or neither does).
    let (mut session, deferred) = supersede_session_or_deferral(server, &mut tx, &trigger).await?;
    tx.commit().await.map_err(internal_error)?;

    // THE CASCADE (backlog 20e9ed83; migration 117): migrate the retired
    // claim's edges onto the replacement, then invalidate the BBAs its
    // supporters froze from ITS interval and re-derive them. It runs with
    // ADMINISTRATIVE authority, on the server's maintenance connection and its
    // bypass viewer, because the edges and BBAs it rewrites belong to other
    // writers; the repair and its `security_events` row naming this caller
    // commit together. What comes back is filtered to the CALLER's viewer.
    // Best-effort by construction: the act has committed, and failing the call
    // here would hand the caller an error for a write that succeeded (the retry
    // then hits "already been superseded").
    let (cascade, belief_cascade) = match (session.as_mut(), deferred) {
        (Some(session), _) => {
            let (conn, v) = session.split();
            admin_cascade::apply_after_supersede(conn, v, viewer, &trigger, old_id, new_id).await
        }
        (None, status) => (status, CascadeReport::default()),
    };
    // The maintenance connection goes back to its pool BEFORE the provider
    // round trip below: an embedding call must not hold a pooled connection.
    drop(session);

    // The replacement is a new CURRENT claim, so it is embedded post-commit,
    // best-effort (CLAUDE.md's write-path rule; backlog 7628ab2c): without a
    // vector it is invisible to recall. Stored on a connection stamped as
    // `actor`, the principal whose transaction just INSERTed the row (and so
    // provably writes its owner group) and, since ownership P3, the
    // replacement's author. The retired claim's author may no longer write
    // the group the claim lives in.
    let embedded = crate::claim_helper::embed_claim_author_stamped(
        server,
        actor,
        new_id,
        &params.content,
        None,
        "supersede_claim",
    )
    .await;

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&serde_json::json!({
            "new_claim_id": new_id,
            "superseded_claim_id": old_id,
            "reason": params.reason,
            "embedded": embedded,
            "cascade": cascade,
            "belief_cascade": belief_cascade,
            "dependents": dependents,
        }))
        .map_err(internal_error)?,
    )]))
}

/// The answer `supersede_claim` gives when the database refuses its act on
/// `claim` (`supersede_act_conn`) (supersede SPEC K5). The refusal's KIND is
/// decided once, for both transports, by
/// [`epigraph_engine::admin_cascade::supersede_act_refusal`]
/// ([`ClaimActRefusal::of_act`]); this only answers each kind as an
/// `McpError` ([`claim_act_refusal`]). Every denial is `INVALID_REQUEST` with
/// its code in the text, and nothing was written (the act and its deferral
/// share one transaction):
///
/// 1. [`ClaimActRefusal::Cx03`]: the session does not write the claim's group
///    ([`epigraph_auth::claim_act::supersede_not_recorded_message`]), the same
///    text as a refused deferral's CX03 ([`supersede_deferral_refusal`]);
/// 2. [`ClaimActRefusal::NotWriter`], row security's uncoded `42501`
///    (`claims_tenancy`'s WITH CHECK: the stamp, the caller's own or the
///    borrowed server agent's, does not write the claim's owner group), with
///    the HTTP route's words ([`SUPERSEDE_GROUP_WRITE_REFUSED`]);
/// 3. the act's own [`epigraph_db::DbError::Refused`] (the claim is sealed, or
///    already superseded) through [`crate::errors::refused`];
/// 4. [`ClaimActRefusal::CodedDenial`] and [`ClaimActRefusal::Other`] through
///    [`crate::errors::db_caller_error`], which keeps a coded refusal's code,
///    names OPL01 / OPL02 / ROL01 and `WriteRefused` as denials, and keeps a
///    fault a fault.
///
/// An act on the `claims:admin` borrow of this server's agent is answered by
/// [`borrowed_supersede_refusal`] instead.
pub fn supersede_refusal(claim: uuid::Uuid, e: epigraph_db::DbError) -> McpError {
    let kind = admin_cascade::supersede_act_refusal(&e);
    claim_act_refusal(kind, claim, e)
}

/// The answer to a failed supersede DEFERRAL
/// ([`admin_cascade::cascade_deferral_refusal`]): CX03 is the caller's denial
/// ([`supersede_refusal`]'s first arm, the same text); anything else is a
/// [`ClaimActRefusal::DeployFault`], answered as [`admin_session_or_deferral`]
/// answers it for the other claim acts. An uncoded `42501` here is a missing
/// EXECUTE grant on the definer, not row security refusing the caller, so it
/// must not read as the group-write denial.
pub fn supersede_deferral_refusal(claim: uuid::Uuid, e: epigraph_db::DbError) -> McpError {
    let kind = admin_cascade::cascade_deferral_refusal(&e);
    claim_act_refusal(kind, claim, e)
}

/// A refusal that rolled back `mark_duplicates_onto`'s one transaction of
/// `n` marks, as the caller's error, its message saying nothing was marked.
///
/// * A source another writer changed (or removed) since the gates is a
///   `State` refusal: `INVALID_PARAMS` as before, its kind `conflict`
///   (backlog 63e7fa8d), what [`crate::errors::refused`] names the same
///   refusal on every other tool. A malformed pair (`Input`) or a missing row
///   is `INVALID_PARAMS` with its own kind (`invalid`, `not_found`): the
///   caller's to re-read, not a fault to retry blindly.
/// * A denial of the caller's authority the gates do not predict (the act's
///   FA04 / FA07 refusals, a row-security refusal): the denial class, as
///   `db_caller_error` answers it on every write tool, not a server fault an
///   agent would retry.
fn dedup_rollback_error(n: usize, e: epigraph_db::DbError) -> McpError {
    let mut err = match e {
        epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::State,
            message,
        } => crate::errors::mcp_error(
            rmcp::model::ErrorCode::INVALID_PARAMS,
            crate::errors::McpErrorKind::Conflict,
            message,
        ),
        epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::Input,
            message,
        } => invalid_params(message),
        e @ epigraph_db::DbError::NotFound { .. } => invalid_params(e.to_string()),
        epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::Authority,
            message,
        } => crate::errors::refused(epigraph_db::RefusalKind::Authority, message),
        other
            if matches!(other, epigraph_db::DbError::WriteRefused { .. })
                || other.is_write_authority_refusal() =>
        {
            crate::errors::db_caller_error(other)
        }
        other => internal_error(other),
    };
    err.message = format!(
        "{} (no source was marked: the {n} marks are one transaction, and this refusal \
         rolled it back)",
        err.message
    )
    .into();
    err
}

/// The act's error in a single `mark_duplicate`. A refusal the act authored
/// (the duplicate is already superseded or already retired, the canonical is
/// not current) is the caller's to act on: `INVALID_REQUEST` with its own text
/// and `retryable: false`, since the same call is refused again; an `Input`
/// refusal is `INVALID_PARAMS`. Anything else is answered as before.
fn mark_refusal(e: epigraph_db::DbError) -> McpError {
    let mut err = match e {
        epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::Input,
            message,
        } => invalid_params(message),
        epigraph_db::DbError::Refused { kind, message } => crate::errors::refused(kind, message),
        other => return internal_error(other),
    };
    if let Some(serde_json::Value::Object(data)) = err.data.as_mut() {
        data.insert("retryable".into(), false.into());
    }
    err
}

/// A claim act's refusal of kind `kind` (classified by `epigraph-auth`, once
/// for both transports) as this transport's error. The HTTP twin maps the
/// same kinds onto `ApiError`.
fn claim_act_refusal(
    kind: ClaimActRefusal,
    claim: uuid::Uuid,
    e: epigraph_db::DbError,
) -> McpError {
    match kind {
        ClaimActRefusal::Cx03 => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                tool = "supersede_claim",
                claim = %claim,
                error = %e,
                "the cascade deferral refused the supersession"
            );
            caller_denial(epigraph_auth::claim_act::supersede_not_recorded_message(
                claim,
            ))
        }
        ClaimActRefusal::NotWriter => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                tool = "supersede_claim",
                claim = %claim,
                error = %e,
                "the database refused the supersession"
            );
            caller_denial(SUPERSEDE_GROUP_WRITE_REFUSED.to_string())
        }
        ClaimActRefusal::CodedDenial | ClaimActRefusal::Other => match e {
            // The act's own refusal (a sealed claim, SEAL01; a claim already
            // superseded) is the caller's to act on; HTTP answers it 409.
            epigraph_db::DbError::Refused { kind, message } => {
                crate::errors::refused(kind, message)
            }
            e => crate::errors::db_caller_error(e),
        },
        ClaimActRefusal::DeployFault => internal_error(e),
    }
}

/// Row security's refusal of a supersession, in the words the HTTP route
/// answers it with (`epigraph_api::errors::write_refused("claim")`).
pub const SUPERSEDE_GROUP_WRITE_REFUSED: &str =
    "no write authority over the group that owns this claim; nothing was written";

/// The stable code of [`borrowed_supersede_refusal`]'s denial (backlog
/// `bafff75d`): a `claims:admin` supersede that borrowed this server's
/// agent's stamp, whose write to the claim's owning group the database then
/// refused too. Sent as `data.error` and at the head of the message.
pub const BORROW_SERVER_CANNOT_WRITE_GROUP: &str = "borrow_server_cannot_write_group";

/// The answer `supersede_claim` gives when the database refuses an act that
/// runs on the `claims:admin` borrow of this server's agent
/// ([`begin_claim_act`] step 3). A group-write refusal of that stamp
/// ([`ClaimActRefusal::NotWriter`], or the deferral definer's
/// [`ClaimActRefusal::Cx03`]) is the database refusing the SERVER AGENT's
/// write to the claim's owning group: the borrow cannot write there, whoever
/// holds `claims:admin`. That is the caller's denial, coded
/// [`BORROW_SERVER_CANNOT_WRITE_GROUP`], keeping the
/// [`SUPERSEDE_GROUP_WRITE_REFUSED`] words the off-borrow denial carries, and
/// naming the group and the audited routes that can write it, never a fault;
/// the act's transaction rolls back, so nothing was written. Every other kind
/// is answered as [`supersede_refusal`] answers it.
///
/// The kind is `epigraph_auth::claim_act::ClaimActRefusal::of_act`'s, shared
/// with HTTP and with the off-borrow answer: it reads every uncoded `42501`
/// as [`ClaimActRefusal::NotWriter`]. The text therefore says the database
/// refused the agent's write to the group, not that the agent is no member of
/// it.
pub fn borrowed_supersede_refusal(
    claim: uuid::Uuid,
    borrow: BorrowedStamp,
    e: epigraph_db::DbError,
) -> McpError {
    match admin_cascade::supersede_act_refusal(&e) {
        ClaimActRefusal::NotWriter | ClaimActRefusal::Cx03 => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                tool = "supersede_claim",
                claim = %claim,
                owner_group = %borrow.owner_group,
                error = %e,
                "the database refused the supersession on the claims:admin borrow"
            );
            borrow_server_cannot_write_group(claim, borrow.owner_group)
        }
        kind => claim_act_refusal(kind, claim, e),
    }
}

/// [`BORROW_SERVER_CANNOT_WRITE_GROUP`]'s denial for `claim`, owned by `group`.
fn borrow_server_cannot_write_group(claim: uuid::Uuid, group: uuid::Uuid) -> McpError {
    McpError {
        code: rmcp::model::ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "{BORROW_SERVER_CANNOT_WRITE_GROUP}: {SUPERSEDE_GROUP_WRITE_REFUSED}. You do not \
             write group {group}, which owns claim {claim}, so this claims:admin supersede \
             ran as this server's own agent, and the database refused that agent's write to \
             group {group}. Supersede it as an agent that writes group {group}, or through \
             the audited custodial path (the operator's `custodial-supersede`, on the \
             maintenance connection)."
        )),
        data: Some(serde_json::json!({
            "error": BORROW_SERVER_CANNOT_WRITE_GROUP,
            "claim_id": claim,
            "owner_group_id": group,
            "retryable": false,
        })),
    }
}

/// A denial of authority: `INVALID_REQUEST` with designed text.
fn caller_denial(message: String) -> McpError {
    crate::errors::denied(message)
}

/// The denial a borrow gets when the caller's client stopped granting
/// `claims:admin` after the borrow's own re-check.
const ADMIN_GRANT_GONE: &str =
    "the token's client record no longer grants claims:admin, so this caller may not act under \
     this server's own agent's stamp (ADM02); nothing was written";

/// The answer to a refused `claims:admin` borrow record (migration 439's
/// `epigraph_record_admin_borrow`), nothing written:
/// * `ADM02`: the caller's client stopped granting `claims:admin` between the
///   borrow's own re-check and the record. The caller's denial, in the
///   words the borrow's re-check uses.
/// * `ABR02`: this server's agent is not the registered 'mcp-server' system
///   agent. A deployment fault (the operator registration step), not the
///   caller's: an internal error, logged with the database's text.
/// * anything else: an internal error.
fn admin_borrow_record_error(e: epigraph_db::DbError) -> McpError {
    match epigraph_db::refusal_codes::route_code(&e) {
        Some(epigraph_db::refusal_codes::ADM02) => caller_denial(ADMIN_GRANT_GONE.to_string()),
        _ => internal_error(e),
    }
}

/// [`admin_session_or_deferral`] for `supersede_claim`: the deferral's own
/// refusal is answered by [`supersede_deferral_refusal`] for the trigger's
/// subject (the retired claim): CX03 as the caller's denial, anything else as
/// a fault. The other claim acts keep [`admin_session_or_deferral`].
///
/// # Errors
/// The deferral INSERT's error, mapped: the caller propagates it and nothing
/// commits.
pub async fn supersede_session_or_deferral<'s>(
    server: &'s EpiGraphMcpFull,
    tx: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
) -> Result<(Option<epigraph_db::MaintenanceSession<'s>>, CascadeStatus), McpError> {
    let claim = trigger.subject_id;
    admin_cascade::session_or_record_deferral(
        crate::maintenance::admin_cascade_session(server).await,
        tx,
        trigger,
    )
    .await
    .map_err(|e| supersede_deferral_refusal(claim, e))
}

/// Acquire the administrative (maintenance) session BEFORE the caller's act
/// commits. When there is none -- not configured, or not usable -- record the
/// deferral inside the act's own transaction `tx`, so the act and its audit row
/// commit together, and return that status. The core is
/// [`admin_cascade::session_or_record_deferral`], shared with the HTTP routes;
/// this answers its error as a [`ClaimActRefusal::DeployFault`].
///
/// # Errors
/// The deferral INSERT's error: the caller propagates it and nothing commits.
pub(crate) async fn admin_session_or_deferral<'s>(
    server: &'s EpiGraphMcpFull,
    tx: &mut sqlx::PgConnection,
    trigger: &CascadeTrigger,
) -> Result<(Option<epigraph_db::MaintenanceSession<'s>>, CascadeStatus), McpError> {
    let claim = trigger.subject_id;
    admin_cascade::session_or_record_deferral(
        crate::maintenance::admin_cascade_session(server).await,
        tx,
        trigger,
    )
    .await
    .map_err(|e| claim_act_refusal(ClaimActRefusal::DeployFault, claim, e))
}

/// A claim act that runs on the `claims:admin` borrow of this server's agent's
/// stamp ([`begin_claim_act`] step 3): the claim's owning group, which the
/// caller does not write, so the act's write authority there is the server
/// agent's. [`borrowed_supersede_refusal`] names it when that is refused.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedStamp {
    owner_group: uuid::Uuid,
    /// The caller's token's client record, whose `claims:admin` grant admits
    /// the borrow and is re-checked wherever the borrow is recorded.
    client_id: uuid::Uuid,
    /// This server's agent, which lends the stamp.
    server_agent: uuid::Uuid,
}

/// The gate read, the authority decision and the stamped transaction a claim
/// act (`supersede_claim`, `mark_duplicate`, `unmark_duplicate`,
/// `retract_claim`) runs on. Returns that transaction, the principal it is
/// stamped as, the CALLER's write identity (the agent that called; it differs
/// from the stamp only on the `claims:admin` borrow of this server's agent,
/// step 3 below), and, on that borrow only, the [`BorrowedStamp`].
///
/// One rule on both transports (ownership P1, "teams own, writers get
/// credit"): a claim is controlled by its OWNER GROUP, and the caller is
/// admitted by its live membership there, never by authorship, an operator
/// link or a delegation.
///
/// 1. `claim` (and `canonical`, the dedup's target) are read through the
///    CALLER's viewer on a transaction stamped with the caller's write
///    identity. A claim it cannot read is `claim <id> not found`, the same
///    text a missing id gets, so nothing here is an existence oracle. Both are
///    read before either is judged, so a refusal never concerns a claim the
///    caller cannot see.
/// 2. [`crate::tools::claims::require_owner_or_admin`] on that transaction:
///    the caller must hold `need` in the claim's owning group (a writer for
///    supersede, dedup and un-mark; an ADMIN for a retraction, which retires
///    the claim), answered by `GroupMembershipRepository::
///    owner_group_control_conn` on the live membership; or, over HTTP, hold
///    `claims:admin`. Otherwise the named refusal
///    [`crate::errors::claim_not_writer`] (or
///    [`crate::errors::claim_not_admin`] for a writer asked for an admin
///    act). The same rule, at WRITER, is then applied to `canonical`: the
///    cascade that follows re-points OTHER writers' edges and BBAs onto the
///    canonical with administrative authority, so a caller may only choose a
///    canonical it could write itself.
/// 3. THE STAMP. Every act a membership admitted runs on the caller's own
///    stamped transaction, the one step 2 read on (D1: "the act keeps the
///    CALLER's authority"), so the authority read and the write see the same
///    state, and the cascade deferral is attributed to the caller. A
///    `claims:admin` caller that writes the owning group does the same. Only a
///    `claims:admin` caller on a claim it does NOT write acts on a transaction
///    stamped from this server's own agent: that is how the tool worked
///    before batch OA1, when `claims:admin` was its scope. No other admission
///    may borrow the server agent's stamp, because that would hand a
///    `claims:write` caller the server agent's write authority over the group;
///    the borrow is granted only by
///    `EpiGraphMcpFull::admin_borrowed_server_identity`, which re-checks
///    `claims:admin` on the token AND a live `claims:admin` grant on the
///    token's client record (migration 111's `ADM02` predicate). Either way
///    the database decides the write: a stamp that cannot write the row is
///    refused and nothing commits. On the borrow, `supersede_claim` answers
///    that refusal with [`BORROW_SERVER_CANNOT_WRITE_GROUP`]
///    ([`borrowed_supersede_refusal`]). The borrow lends the server agent's
///    ROW-LEVEL reach only: the borrow is RECORDED on the borrowed transaction
///    ([`epigraph_db::SecurityEventRepository::record_admin_borrow`],
///    migration 439: the server agent must be the registered 'mcp-server'
///    system agent, the grant is re-checked, the borrow is audited), and that
///    record is the ONLY thing that names the caller to the database
///    (migration 440): the claims trigger takes it as the writer of a
///    successor of the claim, held to the caller's binding (`OPL01`) but not
///    to its own writer scope, so the audited borrow credits the calling admin
///    across humans; it is the claim's `retired_by`; and the supersede act edge
///    is admitted from it. No session setting does any of that, so a caller the
///    database did not record is nobody: the act is then the server agent's
///    own. The record is for `claim` alone: a batch that borrows
///    for further claims on this transaction records each
///    ([`mark_duplicates_onto`]). What the act writes about itself (a mark's
///    `marked_by`, the cascade's trigger) names the CALLER, never the lending
///    agent, which the borrow's audit row names.
///
/// The caller's stamp is its WRITE IDENTITY (batch H-b, D1):
/// `EpiGraphMcpFull::write_identity(auth, viewer)`: the caller's own agent
/// over HTTP (refused for a principal-less caller the listener did not opt in
/// to writes, and for a viewer whose principal is not the token's), this
/// server's own agent on stdio, which is then admitted by ITS membership of
/// the owning group like any other caller.
#[allow(clippy::too_many_arguments)]
async fn begin_claim_act<'p>(
    server: &'p EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    claim: uuid::Uuid,
    canonical: Option<uuid::Uuid>,
    need: epigraph_db::Control,
    tool: &'static str,
    action: &str,
) -> Result<
    (
        epigraph_db::ScopedTx<'p>,
        uuid::Uuid,
        uuid::Uuid,
        Option<BorrowedStamp>,
    ),
    McpError,
> {
    use crate::tools::claims::{require_owner_or_admin, ControlAsk, OwnershipGrant};
    let not_found = |id: uuid::Uuid| invalid_params(format!("claim {id} not found"));

    let caller = server.write_identity(auth, viewer).await?;
    let mut caller_tx = crate::claim_helper::begin_author_stamped_tx(server, caller, tool).await?;
    let (_, owner_group) = ClaimRepository::write_target_of(&mut *caller_tx, viewer, claim)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| not_found(claim))?;
    let canonical_target = match canonical {
        Some(other) => Some((
            other,
            ClaimRepository::write_target_of(&mut *caller_tx, viewer, other)
                .await
                .map_err(internal_error)?
                .ok_or_else(|| not_found(other))?
                .1,
        )),
        None => None,
    };

    let grant = require_owner_or_admin(
        &mut caller_tx,
        auth,
        caller,
        ControlAsk {
            claim,
            owner_group,
            verb: epigraph_db::ControlVerb::Content,
            need,
            action,
        },
    )
    .await?;
    if let Some((other, other_group)) = canonical_target {
        require_owner_or_admin(
            &mut caller_tx,
            auth,
            caller,
            ControlAsk {
                claim: other,
                owner_group: other_group,
                verb: epigraph_db::ControlVerb::Content,
                need: epigraph_db::Control::Writer,
                action: "mark a duplicate onto",
            },
        )
        .await?;
    }
    tracing::info!(tool, claim = %claim, grant = ?grant, "claim act admitted");

    if matches!(grant, OwnershipGrant::OwnerGroup(_))
        || viewer.writable_groups().contains(&owner_group)
    {
        return Ok((caller_tx, caller.agent_id(), caller.agent_id(), None));
    }
    let Some(token) = auth else {
        // Not reachable: `require_owner_or_admin` admits a caller without a
        // membership only through an HTTP token's `claims:admin`. Refused
        // rather than falling through to the server agent's stamp below,
        // which only `claims:admin` may borrow.
        return Err(crate::errors::claim_not_writer(claim, action));
    };
    // The borrow re-checks the token's client record (111's ADM02 predicate)
    // on the caller's own transaction, then that transaction is rolled back:
    // it read, and wrote nothing.
    let server_agent = server
        .admin_borrowed_server_identity(token, &mut caller_tx)
        .await?;
    drop(caller_tx);
    let mut tx = crate::claim_helper::begin_author_stamped_tx(server, server_agent, tool).await?;
    // RECORD the borrow on this transaction, BEFORE any act (migration 439,
    // ownership P5): the maintenance-owned definer re-checks that this
    // transaction's stamp is the registered MCP server agent and that the
    // caller's client still grants `claims:admin` (ADM02, on THIS
    // transaction's clock), and writes the audit row and the record. The
    // record is all that names the caller to the database (migration 440): the
    // claims trigger, `retired_by` and the act edge's guard read it when the
    // act's statements run, for `claim` on this transaction only, so an act
    // written before it, or on a claim it does not name, is the server
    // agent's.
    epigraph_db::SecurityEventRepository::record_admin_borrow(
        &mut tx,
        caller.agent_id(),
        token.client_id,
        claim,
    )
    .await
    .map_err(admin_borrow_record_error)?;
    Ok((
        tx,
        server_agent.agent_id(),
        caller.agent_id(),
        Some(BorrowedStamp {
            owner_group,
            client_id: token.client_id,
            server_agent: server_agent.agent_id(),
        }),
    ))
}

pub async fn mark_duplicate(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: MarkDuplicateParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let dup = parse_uuid(&params.claim_id)?;
    let canon = parse_uuid(&params.canonical_id)?;
    let out = mark_duplicate_pair(
        server,
        viewer,
        auth,
        dup,
        canon,
        params.reason.as_deref(),
        "mark_duplicate",
    )
    .await?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&out).map_err(internal_error)?,
    )]))
}

/// Retire a claim as RETRACTED by a named current claim (backlog 5f0c974a;
/// migration 398): no new content, no `supersedes`; the typed retirement
/// record on the row and a `retracted_by` edge to the retracting claim. The
/// HTTP twin is `POST /api/v1/claims/{id}/retract`.
///
/// 1. The retracting claim is read through the CALLER's viewer first: one it
///    cannot read is `claim <id> not found`, as a missing one. It needs no
///    write authority (the act writes nothing on it); the act refuses it
///    unless it is current and public or written by the stamp (FA04).
/// 2. The retracted claim's gate, authority and stamp are
///    [`begin_claim_act`]'s, at ADMIN: a retraction retires the claim, so it
///    needs an admin of the claim's owning group (or `claims:admin`, through
///    the audited borrow); a writer there is refused
///    [`crate::errors::claim_not_admin`]. The HTTP twin keeps its own rule
///    for now.
/// 3. The act, then the cascade (cause `retraction`): deferred with the act
///    when this server holds no maintenance connection, applied on it
///    otherwise, and filtered to the caller.
pub async fn retract_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RetractClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let claim = parse_uuid(&params.claim_id)?;
    let retracted_by = parse_uuid(&params.retracted_by)?;
    if params.reason.trim().is_empty() {
        return Err(invalid_params(
            "reason is required: say why the claim is retracted".to_string(),
        ));
    }
    if params.reason.len() > MAX_RETRACT_REASON_LENGTH {
        return Err(invalid_params(format!(
            "reason exceeds {MAX_RETRACT_REASON_LENGTH} bytes"
        )));
    }
    if claim == retracted_by {
        return Err(invalid_params(
            "retracted_by cannot equal the retracted claim".to_string(),
        ));
    }
    {
        let mut read = server.read_as(viewer, "retract_claim").await?;
        ClaimRepository::write_target_of(&mut *read, viewer, retracted_by)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| invalid_params(format!("claim {retracted_by} not found")))?;
    }

    let edge_key = server.edge_signing_key().await?;
    // A retraction RETIRES the claim: it needs an ADMIN of the owning group
    // (or `claims:admin`), not a writer (ownership P1).
    let (mut tx, _, caller, _) = begin_claim_act(
        server,
        viewer,
        auth,
        claim,
        None,
        epigraph_db::Control::Admin,
        "retract_claim",
        "retract",
    )
    .await?;
    // Write authority is the STAMP's row security: the caller's own, or on the
    // `claims:admin` borrow the server agent's, whose write authority the
    // borrowed transaction carries (as for supersede and mark_duplicate).
    let act = ClaimRepository::retract_act_conn(
        &mut tx,
        Some(edge_key),
        ClaimId::from_uuid(claim),
        ClaimId::from_uuid(retracted_by),
        "retract_claim",
        &params.reason,
    )
    .await
    .map_err(|e| retract_refusal(claim, e))?;

    let trigger = CascadeTrigger::new(
        CascadeCause::Retraction,
        Some(caller),
        auth.map(OauthPrincipal::from),
        claim,
        Some(retracted_by),
    );
    let (mut session, deferred) = admin_session_or_deferral(server, &mut tx, &trigger).await?;
    tx.commit().await.map_err(internal_error)?;

    // THE CASCADE, with administrative authority on the maintenance
    // connection: the BBAs it invalidates are other writers'. Best-effort and
    // audited, filtered to the caller, as for a supersession.
    let (cascade, belief_cascade) = match (session.as_mut(), deferred) {
        (Some(session), _) => {
            let (conn, v) = session.split();
            admin_cascade::apply_after_retraction(conn, v, viewer, &trigger, claim, retracted_by)
                .await
        }
        (None, status) => (status, CascadeReport::default()),
    };

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&serde_json::json!({
            "retracted_id": act.retracted,
            "retracted_by": act.retracted_by,
            "edge_id": act.edge_id,
            "mode": "retraction",
            "reason": params.reason,
            "cascade": cascade,
            "belief_cascade": belief_cascade,
        }))
        .map_err(internal_error)?,
    )]))
}

/// The longest `reason` `retract_claim` records, in bytes (the HTTP twin's
/// bound for a supersession reason).
const MAX_RETRACT_REASON_LENGTH: usize = 32_768;

/// The answer `retract_claim` gives when the database refuses its act on
/// `claim`: row security's uncoded `42501` (the stamp does not write the
/// claim's owning group) in the HTTP route's words
/// ([`SUPERSEDE_GROUP_WRITE_REFUSED`]); a missing or unreadable claim as not
/// found; the act's own designed refusals (FA04, a retired claim, a retired
/// retraction) as the caller's `INVALID_REQUEST` with their text; anything
/// else through [`crate::errors::db_caller_error`].
fn retract_refusal(claim: uuid::Uuid, e: epigraph_db::DbError) -> McpError {
    match admin_cascade::supersede_act_refusal(&e) {
        ClaimActRefusal::NotWriter => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                tool = "retract_claim",
                claim = %claim,
                error = %e,
                "the database refused the retraction"
            );
            caller_denial(SUPERSEDE_GROUP_WRITE_REFUSED.to_string())
        }
        _ => match e {
            epigraph_db::DbError::NotFound { id, .. } => {
                invalid_params(format!("claim {id} not found"))
            }
            epigraph_db::DbError::Refused { message, .. } => caller_denial(message),
            other => crate::errors::db_caller_error(other),
        },
    }
}

/// The gate `mark_duplicate` applies before it writes `dup` onto `canon`,
/// and nothing else: the caller's authority over both claims, read through
/// the caller ([`begin_claim_act`]). The transaction it opens is rolled back.
/// Returns the principal the act would be stamped as (the caller, or this
/// server's agent on a `claims:admin` borrow) and, on that borrow only, the
/// [`BorrowedStamp`]. [`mark_duplicates_onto`] asks it for every duplicate
/// before it opens its one transaction.
async fn mark_duplicate_preflight(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    dup: uuid::Uuid,
    canon: uuid::Uuid,
    tool: &'static str,
) -> Result<(uuid::Uuid, Option<BorrowedStamp>), McpError> {
    let (tx, actor, _, borrowed) = begin_claim_act(
        server,
        viewer,
        auth,
        dup,
        Some(canon),
        epigraph_db::Control::Writer,
        tool,
        "mark as a duplicate",
    )
    .await?;
    drop(tx);
    Ok((actor, borrowed))
}

/// Several dedup acts onto ONE canonical, all or nothing
/// (`consolidate_claims(mode='identity')`, backlog 635dbfae). Each duplicate
/// gets exactly what [`mark_duplicate_pair`] gives one: the act with its
/// identity edge, then the cascade. Returns one `mark_duplicate` answer per
/// duplicate, in the order given.
///
/// 1. Every pair's gate ([`mark_duplicate_preflight`]) first, each on its own
///    rolled-back transaction, so one pair the caller may not mark refuses
///    the call before anything is written.
/// 2. ONE transaction, stamped as those gates decided, holds every act. All
///    the pairs must share that stamp: a `claims:admin` caller that writes
///    some duplicates' owning groups and not others' would need two stamps,
///    and is refused with nothing written (split the call).
/// 3. Inside it, every duplicate, and the canonical where the stamp can lock
///    it, is locked in id order and re-checked
///    ([`ClaimRepository::lock_dedup_sources_conn`]): a duplicate another
///    writer marked, revised or retired after the gates, or a canonical
///    another writer retired, refuses the whole batch. Any refusal before the
///    commit rolls back every mark; the answer says no source was marked.
/// 4. The administrative session is asked for once, before the commit; with
///    none, each duplicate's cascade deferral is recorded inside the same
///    transaction. After the commit the cascades run one by one on that
///    session, best-effort, as for a single mark.
///
/// A canonical the stamp cannot write (a `claims:admin` caller marking onto
/// a claim it may only read) cannot be locked, since a lock takes the UPDATE
/// policy. Each act still refuses a canonical that is not current when it
/// runs, which rolls the batch back too; only a retirement between the last
/// act and the commit is then not seen, as for a single `mark_duplicate`.
///
/// `dups` must be distinct and must not contain `canon`; the caller checks.
pub(crate) async fn mark_duplicates_onto(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    dups: &[uuid::Uuid],
    canon: uuid::Uuid,
    reason: Option<&str>,
    tool: &'static str,
) -> Result<Vec<serde_json::Value>, McpError> {
    let Some(&first) = dups.first() else {
        return Ok(Vec::new());
    };

    // 1. Every gate, before anything is written; each names its stamp, and
    // whether that stamp is the `claims:admin` borrow.
    let mut stamp: Option<uuid::Uuid> = None;
    let mut borrows: Vec<(uuid::Uuid, BorrowedStamp)> = Vec::new();
    for dup in dups {
        let (actor, borrowed) =
            mark_duplicate_preflight(server, viewer, auth, *dup, canon, tool).await?;
        borrows.extend(borrowed.map(|borrow| (*dup, borrow)));
        match stamp {
            None => stamp = Some(actor),
            Some(s) if s == actor => {}
            Some(_) => {
                return Err(invalid_params(format!(
                    "{tool}: claims {first} and {dup} would be marked under different write \
                     identities (your own for a claim whose owning group you write, this \
                     server's agent through the claims:admin borrow for one you do not), and \
                     the marks are one transaction, which carries one; nothing was written. \
                     Split the call by owning group."
                )))
            }
        }
    }

    // 2. The one transaction. The identity edges are attested at INSERT with
    // the server's key (backlog `dae795f8`), resolved before it opens.
    let edge_key = server.edge_signing_key().await?;
    let (mut tx, actor, caller, first_borrow) = begin_claim_act(
        server,
        viewer,
        auth,
        first,
        Some(canon),
        epigraph_db::Control::Writer,
        tool,
        "mark as a duplicate",
    )
    .await?;
    if stamp != Some(actor) {
        return Err(invalid_params(format!(
            "{tool}: the write identity for claim {first} changed while the call ran (a \
             membership change); nothing was written. Retry."
        )));
    }
    // `begin_claim_act` recorded the borrow of the duplicate it was asked for.
    // The transaction borrows for every other one its gate borrowed for, so
    // each gets its own audit row and record here, before any act: they commit
    // or roll back with the batch.
    for (dup, borrow) in borrows
        .iter()
        .filter(|(dup, _)| *dup != first || first_borrow.is_none())
    {
        epigraph_db::SecurityEventRepository::record_admin_borrow(
            &mut tx,
            caller,
            borrow.client_id,
            *dup,
        )
        .await
        .map_err(admin_borrow_record_error)?;
    }
    let n = dups.len();
    let rolled_back = |e: epigraph_db::DbError| dedup_rollback_error(n, e);

    // 3. Lock and re-check every duplicate, then every act.
    ClaimRepository::lock_dedup_sources_conn(&mut tx, dups, canon)
        .await
        .map_err(rolled_back)?;
    let provenance = DuplicateProvenance::new(tool, DuplicateProvenance::RULE_CALLER_ASSERTED)
        .marked_by(Some(caller))
        .reason(reason);
    for dup in dups {
        ClaimRepository::mark_duplicate_act_attributed_conn(
            &mut tx,
            Some(edge_key),
            ClaimId::from_uuid(*dup),
            ClaimId::from_uuid(canon),
            &provenance,
        )
        .await
        .map_err(rolled_back)?;
    }

    // 4. One administrative session for every cascade, or every deferral
    // recorded with the acts.
    let triggers: Vec<CascadeTrigger> = dups
        .iter()
        .map(|dup| {
            CascadeTrigger::new(
                CascadeCause::Dedup,
                Some(caller),
                auth.map(OauthPrincipal::from),
                *dup,
                Some(canon),
            )
        })
        .collect();
    let (mut session, deferred) = match crate::maintenance::admin_cascade_session(server).await {
        Ok(session) => (Some(session), Vec::new()),
        Err(why) => {
            let mut deferred = Vec::with_capacity(n);
            for trigger in &triggers {
                deferred.push(
                    admin_cascade::record_deferral(&mut *tx, trigger, &why)
                        .await
                        .map_err(rolled_back)?,
                );
            }
            (None, deferred)
        }
    };
    // A failed COMMIT is not a known rollback: the server may have committed
    // before the connection failed, so the answer must not say nothing was
    // marked.
    tx.commit().await.map_err(|e| {
        crate::errors::internal_error_logged(
            format!(
                "{tool}: the commit of the {n} marks failed, and whether they stand is unknown; \
                 re-read the sources before retrying"
            ),
            e,
        )
    })?;

    let mut deferred = deferred.into_iter();
    let mut out = Vec::with_capacity(n);
    for (dup, trigger) in dups.iter().zip(&triggers) {
        let (cascade, belief_cascade) = match session.as_mut() {
            Some(session) => {
                let (conn, v) = session.split();
                admin_cascade::apply_after_dedup(conn, v, viewer, trigger, *dup, canon).await
            }
            None => (
                deferred.next().unwrap_or_default(),
                CascadeReport::default(),
            ),
        };
        out.push(serde_json::json!({
            "duplicate_id": dup,
            "canonical_id": canon,
            "mode": "mark_duplicate",
            "cascade": cascade,
            "belief_cascade": belief_cascade,
        }));
    }
    Ok(out)
}

/// One dedup act, `dup` onto `canon`, and its cascade: the whole of
/// `mark_duplicate`. `tool` is recorded in the identity edge's provenance.
/// Several duplicates onto one canonical go through [`mark_duplicates_onto`]
/// instead, which holds every act in one transaction.
pub(crate) async fn mark_duplicate_pair(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    dup: uuid::Uuid,
    canon: uuid::Uuid,
    reason: Option<&str>,
    tool: &'static str,
) -> Result<serde_json::Value, McpError> {
    let dup_claim_id = ClaimId::from_uuid(dup);

    // THE ACT's gate and stamp (batch OA1), as `supersede_claim` above: the
    // caller must be able to write BOTH the duplicate and the canonical (or
    // hold claims:admin). The act writes the duplicate's row alone, but the
    // cascade re-points other writers' edges and BBAs onto the canonical, so
    // the canonical is the caller's choice to make only where it could write
    // itself. Either one the caller cannot read is reported as not found,
    // exactly like a missing claim.
    // The identity edge is attested at INSERT with the server's key (backlog
    // `dae795f8`), resolved before the act's transaction opens.
    let edge_key = server.edge_signing_key().await?;
    let (mut tx, _, caller, _) = begin_claim_act(
        server,
        viewer,
        auth,
        dup,
        Some(canon),
        epigraph_db::Control::Writer,
        tool,
        "mark as a duplicate",
    )
    .await?;

    let provenance = DuplicateProvenance::new(tool, DuplicateProvenance::RULE_CALLER_ASSERTED)
        .marked_by(Some(caller))
        .reason(reason);
    ClaimRepository::mark_duplicate_act_attributed_conn(
        &mut tx,
        Some(edge_key),
        dup_claim_id,
        ClaimId::from_uuid(canon),
        &provenance,
    )
    .await
    .map_err(mark_refusal)?;

    let trigger = CascadeTrigger::new(
        CascadeCause::Dedup,
        Some(caller),
        auth.map(OauthPrincipal::from),
        dup,
        Some(canon),
    );
    let (mut session, deferred) = admin_session_or_deferral(server, &mut tx, &trigger).await?;
    tx.commit().await.map_err(internal_error)?;

    // THE CASCADE (migration 117), with administrative authority on the
    // maintenance connection: retract the duplicate's colliding edges and drop
    // their BBAs, re-point every other edge onto the canonical, move the BBAs
    // that follow them, and re-derive what changed. Same contract as
    // supersede: audited atomically, filtered to the caller, best-effort (the
    // act's own failure is an error, the cascade's is reported).
    let (cascade, belief_cascade) = match (session.as_mut(), deferred) {
        (Some(session), _) => {
            let (conn, v) = session.split();
            admin_cascade::apply_after_dedup(conn, v, viewer, &trigger, dup, canon).await
        }
        (None, status) => (status, CascadeReport::default()),
    };

    Ok(serde_json::json!({
        "duplicate_id": dup,
        "canonical_id": canon,
        "mode": "mark_duplicate",
        "cascade": cascade,
        "belief_cascade": belief_cascade,
    }))
}

/// The refusal an un-mark gets on a server without the administrative
/// connection: unlike a mark, an un-mark has no deferred form (migration 117's
/// deferral definer accepts no such cause), so nothing is written. It names
/// the operator CLI that runs the un-mark instead (backlog e8113079).
pub const UNMARK_NEEDS_ADMIN_CONNECTION: &str =
    "unmark_duplicate needs this server's administrative (maintenance) connection: an \
     un-mark is the dedup's act and its reversal together and cannot be deferred to the \
     replay; nothing was written. An operator runs it as the `unmark_duplicate` CLI on the \
     maintenance DSN";

pub async fn unmark_duplicate(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: UnmarkDuplicateParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let dup = parse_uuid(&params.claim_id)?;
    let out =
        unmark_duplicate_expecting(server, viewer, auth, dup, UnmarkExpectation::default()).await?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&out).map_err(internal_error)?,
    )]))
}

/// Which mark a caller means to undo (`revert_label_dedup`): the canonical it
/// was marked onto and, when known, the identity edge that mark wrote. A claim
/// marked since onto another claim, or marked again (a new identity edge),
/// is refused with nothing written.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UnmarkExpectation {
    pub canonical: Option<uuid::Uuid>,
    pub identity_edge: Option<uuid::Uuid>,
}

/// What [`unmark_gate`] proved: the claim's canonical, its author and text,
/// and who the un-mark is attributed to.
pub(crate) struct UnmarkGate {
    pub canonical: uuid::Uuid,
    /// The canonical, then each claim that replaced it since, ending with the
    /// current one the duplicate is restored against (operator ruling R-11);
    /// the caller's authority was checked over every one of them. `Err` with
    /// the reason when the duplicate has no dedup identity edge (reported
    /// first, as the act does: R-7), or there is no current canonical (one of
    /// the chain is itself a marked duplicate, or was deprecated): the un-mark
    /// refuses then, and a batch that un-marks that claim first may still
    /// proceed.
    pub chain: Result<Vec<uuid::Uuid>, String>,
    author: uuid::Uuid,
    content: String,
    /// The agent that called. The un-mark is attributed to it on the
    /// `claims:admin` borrow as off it.
    caller: uuid::Uuid,
    /// The borrow this gate's authority rests on, when it is one. The gate's
    /// own record of it rolled back with the gate, so the act that commits
    /// audits it again ([`BorrowedUnmarkAudit`]).
    borrowed: Option<BorrowedStamp>,
}

/// Every check `unmark_duplicate` makes before it writes, and nothing else:
/// the claim and its canonical read through the CALLER (a claim it cannot
/// read is "not found", like a missing one), the expectation, then the same
/// gate as mark_duplicate and the database's own write predicate on the
/// caller's stamped transaction, rolled back. Not a rehearsal of the act:
/// once operator binding is armed, an application session may not clear a
/// `supersedes` at all (migration 153), and the act that commits runs with
/// the reversal on the administrative connection. Read-only, so a caller can
/// prove a batch of un-marks admissible before writing any of it.
pub(crate) async fn unmark_gate(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    dup: uuid::Uuid,
    expected: UnmarkExpectation,
) -> Result<UnmarkGate, McpError> {
    let (canonical, chain, author, content) = {
        let mut tx = crate::claim_helper::begin_author_stamped_tx(
            server,
            server.write_identity(auth, viewer).await?,
            "unmark_duplicate",
        )
        .await?;
        let claim = ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(dup))
            .await
            .map_err(internal_error)?
            .ok_or_else(|| invalid_params(format!("claim {dup} not found")))?;
        let canonical: uuid::Uuid = claim
            .supersedes
            .ok_or_else(|| invalid_params(format!("claim {dup} is not a marked duplicate")))?
            .into();
        if let Some(edge) = expected.identity_edge {
            let live = ClaimRepository::dedup_identity_edge_of(&mut *tx, viewer, dup)
                .await
                .map_err(internal_error)?;
            if live.map(|(id, _)| id) != Some(edge) {
                return Err(invalid_params(format!(
                    "claim {dup} no longer carries the mark with identity edge {edge} (it was \
                     un-marked or marked again since); nothing was written"
                )));
            }
        }
        // A canonical superseded or consolidated since is followed to its
        // current replacement, and the reversal acts on every claim of that
        // chain, so the caller's authority is checked over each below.
        let chain = ClaimRepository::unmark_chain_conn(&mut tx, viewer, dup, canonical)
            .await
            .map_err(internal_error)?;
        (
            canonical,
            chain,
            claim.agent_id.into(),
            claim.content.clone(),
        )
    };
    if let Some(expected) = expected.canonical.filter(|e| *e != canonical) {
        return Err(invalid_params(format!(
            "claim {dup} is now a duplicate of {canonical}, not of {expected}; nothing was \
             written"
        )));
    }
    let (mut tx, _, caller, borrowed) = begin_claim_act(
        server,
        viewer,
        auth,
        dup,
        Some(canonical),
        epigraph_db::Control::Writer,
        "unmark_duplicate",
        "un-mark as a duplicate",
    )
    .await?;
    let may = ClaimRepository::session_may_unmark_conn(
        &mut tx,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
    )
    .await
    .map_err(internal_error)?;
    tx.rollback().await.map_err(internal_error)?;
    if !may {
        return Err(crate::errors::claim_not_writer(
            dup,
            "un-mark as a duplicate",
        ));
    }
    // The same gate over each claim that replaced the canonical: the reversal
    // moves the duplicate's rows off it as off the canonical.
    for replacement in chain.iter().flat_map(|c| c.iter().skip(1)) {
        let (mut tx, _, _, _) = begin_claim_act(
            server,
            viewer,
            auth,
            dup,
            Some(*replacement),
            epigraph_db::Control::Writer,
            "unmark_duplicate",
            "un-mark as a duplicate",
        )
        .await?;
        let may = ClaimRepository::session_may_unmark_conn(
            &mut tx,
            ClaimId::from_uuid(dup),
            ClaimId::from_uuid(*replacement),
        )
        .await
        .map_err(internal_error)?;
        tx.rollback().await.map_err(internal_error)?;
        if !may {
            return Err(crate::errors::claim_not_writer(
                *replacement,
                "un-mark a duplicate onto",
            ));
        }
    }
    Ok(UnmarkGate {
        canonical,
        chain,
        author,
        content,
        caller,
        borrowed,
    })
}

/// The answer the un-mark tools give when the administrative un-mark changed
/// nothing ([`admin_cascade::UnmarkRefusal`]): an act refusal of authority is
/// a denial (`INVALID_REQUEST`), as on every other write tool; any other act
/// refusal, and a mark with no record to reverse, is the caller's to correct
/// (`INVALID_PARAMS`), with its text; a failure is a redacted internal error.
pub(crate) fn unmark_refusal(e: admin_cascade::UnmarkRefusal) -> McpError {
    match e {
        admin_cascade::UnmarkRefusal::Act {
            kind: epigraph_db::RefusalKind::Authority,
            message,
        } => caller_denial(message),
        e @ (admin_cascade::UnmarkRefusal::Act { .. } | admin_cascade::UnmarkRefusal::NoRecord) => {
            invalid_params(e.to_string())
        }
        e @ admin_cascade::UnmarkRefusal::Failed(_) => internal_error(e),
    }
}

/// The audit row of an un-mark admitted by the `claims:admin` borrow, written
/// on the transaction the un-mark commits on.
///
/// The gate ([`unmark_gate`]) borrows, and records the borrow through
/// migration 439's recorder like every other act, so an unregistered server
/// agent (`ABR02`) or a caller without the grant (`ADM02`) is refused there.
/// But the gate rolls back, and the act and its reversal commit on the
/// maintenance connection, which carries no session principal: the recorder
/// refuses it, and nothing here stamps one. That connection holds the
/// authority 439's audit policy leaves to a privileged session, so it writes
/// the audit row itself, after re-checking the registration and the grant on
/// its own transaction. It writes no `admin_borrow_acts` record: a record
/// lends authority to a stamped transaction, and this one borrows none.
struct BorrowedUnmarkAudit {
    caller: uuid::Uuid,
    borrow: BorrowedStamp,
    claim: uuid::Uuid,
}

#[async_trait::async_trait]
impl admin_cascade::UnmarkPrecondition for BorrowedUnmarkAudit {
    async fn check(&self, tx: &mut sqlx::PgConnection) -> Result<(), admin_cascade::UnmarkRefusal> {
        let written = epigraph_db::SecurityEventRepository::audit_admin_borrowed_unmark(
            tx,
            self.caller,
            self.borrow.client_id,
            self.claim,
            self.borrow.server_agent,
        )
        .await
        .map_err(|e| admin_cascade::UnmarkRefusal::Failed(e.to_string()))?;
        if written {
            Ok(())
        } else {
            Err(admin_cascade::UnmarkRefusal::Act {
                kind: epigraph_db::RefusalKind::Authority,
                message: ADMIN_GRANT_GONE.to_string(),
            })
        }
    }
}

/// [`unmark_duplicate`]'s body, for a caller that knows which dedup it means
/// to undo (`revert_label_dedup`, see [`UnmarkExpectation`]). Returns the
/// tool's response object.
pub(crate) async fn unmark_duplicate_expecting(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    dup: uuid::Uuid,
    expected: UnmarkExpectation,
) -> Result<serde_json::Value, McpError> {
    let UnmarkGate {
        canonical,
        chain,
        author,
        content,
        caller,
        borrowed,
    } = unmark_gate(server, viewer, auth, dup, expected).await?;
    let chain =
        chain.map_err(|why| invalid_params(format!("claim {dup} {why}; nothing was written")))?;

    // No administrative connection: refuse before anything is written.
    let mut session = crate::maintenance::admin_cascade_session(server)
        .await
        .map_err(|reason| {
            crate::errors::denied(format!("{UNMARK_NEEDS_ADMIN_CONNECTION} ({reason})"))
        })?;

    let trigger = CascadeTrigger::new(
        CascadeCause::Undedup,
        Some(caller),
        auth.map(OauthPrincipal::from),
        dup,
        Some(canonical),
    );
    let audit = borrowed.map(|borrow| BorrowedUnmarkAudit {
        caller,
        borrow,
        claim: dup,
    });
    let (conn, admin_viewer) = session.split();
    let (outcome, belief_cascade) = admin_cascade::apply_unmark_checked(
        conn,
        admin_viewer,
        viewer,
        &trigger,
        dup,
        canonical,
        Some(&chain),
        audit
            .as_ref()
            .map(|a| a as &dyn admin_cascade::UnmarkPrecondition),
    )
    .await
    .map_err(unmark_refusal)?;

    // Current again: embed post-commit, best-effort (CLAUDE.md's write-path
    // rule), through the claim's author like every other write path.
    let embedded = crate::claim_helper::embed_claim_author_stamped(
        server,
        author,
        dup,
        &content,
        None,
        "unmark_duplicate",
    )
    .await;

    Ok(serde_json::json!({
        "duplicate_id": dup,
        "canonical_id": outcome.canonical_id,
        "current_canonical_id": outcome.current_canonical_id,
        "mode": "unmark_duplicate",
        "embedded": embedded,
        "cascade": outcome.cascade,
        "belief_cascade": belief_cascade,
    }))
}

#[cfg(test)]
mod tests {
    use super::unmark_refusal;
    use epigraph_db::RefusalKind;
    use epigraph_engine::admin_cascade::UnmarkRefusal;
    use rmcp::model::ErrorCode;

    /// An un-mark's act refusal of AUTHORITY is a denial (`INVALID_REQUEST`),
    /// as on every other write tool; its other refusals stay the caller's to
    /// correct (`INVALID_PARAMS`) with their text; a failure is redacted
    /// (backlog dca9ed56: the act's driver errors used to be stringified into
    /// the refusal and sent).
    #[test]
    fn an_unmark_refusal_is_answered_by_its_kind() {
        let act = |kind| UnmarkRefusal::Act {
            kind,
            message: "unmark_duplicate: refused".into(),
        };
        let denial = unmark_refusal(act(RefusalKind::Authority));
        assert_eq!(denial.code, ErrorCode::INVALID_REQUEST, "{denial:?}");
        assert_eq!(denial.message, "unmark_duplicate: refused");
        for kind in [RefusalKind::Input, RefusalKind::State] {
            let e = unmark_refusal(act(kind));
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{kind:?}: {e:?}");
            assert_eq!(e.message, "unmark_duplicate: refused");
        }
        let none = unmark_refusal(UnmarkRefusal::NoRecord);
        assert_eq!(none.code, ErrorCode::INVALID_PARAMS, "{none:?}");
        let failed = unmark_refusal(UnmarkRefusal::Failed(
            "Query failed: canceling statement due to lock timeout".into(),
        ));
        assert_eq!(failed.code, ErrorCode::INTERNAL_ERROR, "{failed:?}");
        assert!(!failed.message.contains("lock timeout"), "{failed:?}");
    }

    /// A refusal that rolls back `mark_duplicates_onto`'s transaction names
    /// its class in `data.kind` (backlog 63e7fa8d): a source
    /// another writer changed (`State`) is `conflict`, as `errors::refused`
    /// names it on every other tool, while the JSON-RPC code stays
    /// `INVALID_PARAMS`; a malformed pair stays `invalid`; an authority
    /// refusal stays the `forbidden` denial. Every message says the batch was
    /// rolled back.
    ///
    /// Red before: the `State` row answered `{"kind": "invalid"}`.
    #[test]
    fn a_rolled_back_dedup_names_its_refusal_class() {
        use super::dedup_rollback_error;
        use epigraph_db::DbError;
        use serde_json::json;
        let rows = [
            (
                RefusalKind::State,
                "mark_duplicate: source s is not current; refusing",
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "conflict", "code": null }),
            ),
            (
                RefusalKind::Input,
                "mark_duplicate: a claim cannot duplicate itself",
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "invalid", "code": null }),
            ),
            (
                RefusalKind::Authority,
                "FA04: canonical c is not public and this session cannot write it",
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "forbidden", "code": "FA04" }),
            ),
        ];
        for (kind, message, code, data) in rows {
            let got = dedup_rollback_error(
                2,
                DbError::Refused {
                    kind,
                    message: message.to_string(),
                },
            );
            assert_eq!(got.code, code, "{kind:?}");
            assert_eq!(
                got.message,
                format!(
                    "{message} (no source was marked: the 2 marks are one transaction, and \
                     this refusal rolled it back)"
                ),
                "{kind:?}"
            );
            assert_eq!(got.data, Some(data), "{kind:?}");
        }
    }

    /// The supersede refusal mappers, pinned byte for byte by refusal kind
    /// (`epigraph_auth::claim_act::ClaimActRefusal`): each row is a database
    /// error as the driver raises it and the exact `McpError` the caller gets.
    mod refusal_table {
        use super::super::{
            borrowed_supersede_refusal, supersede_deferral_refusal, supersede_refusal,
            BorrowedStamp, BORROW_SERVER_CANNOT_WRITE_GROUP,
        };
        use rmcp::model::ErrorCode;
        use std::borrow::Cow;

        #[derive(Debug)]
        struct FakeDbError {
            code: &'static str,
            message: String,
        }
        impl std::fmt::Display for FakeDbError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.message)
            }
        }
        impl std::error::Error for FakeDbError {}
        impl sqlx::error::DatabaseError for FakeDbError {
            fn message(&self) -> &str {
                &self.message
            }
            fn code(&self) -> Option<Cow<'_, str>> {
                Some(Cow::Borrowed(self.code))
            }
            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }
            fn kind(&self) -> sqlx::error::ErrorKind {
                sqlx::error::ErrorKind::Other
            }
        }

        fn db(code: &'static str, message: &str) -> epigraph_db::DbError {
            epigraph_db::DbError::QueryFailed {
                source: sqlx::Error::Database(Box::new(FakeDbError {
                    code,
                    message: message.to_string(),
                })),
            }
        }

        const RLS: &str = "new row violates row-level security policy for table \"claims\"";
        const NO_EXECUTE: &str = "permission denied for function epigraph_record_cascade_deferral";
        const GROUP_WRITE: &str =
            "no write authority over the group that owns this claim; nothing was written";

        fn not_recorded(claim: uuid::Uuid) -> String {
            format!(
                "CX03: the supersession of claim {claim} cannot be recorded: the session acting on \
                 it does not write the group that owns the claim; nothing was written"
            )
        }

        /// The redacted `INTERNAL_ERROR` text a fault gets: whatever it is, it is
        /// not the driver's message.
        fn assert_redacted_fault(got: &crate::errors::McpError, secret: &str, row: &str) {
            assert_eq!(got.code, ErrorCode::INTERNAL_ERROR, "{row}: {got:?}");
            assert!(!got.message.contains(secret), "{row}: {got:?}");
            assert!(!got.message.contains(GROUP_WRITE), "{row}: {got:?}");
        }

        /// The ACT: CX03, row security's uncoded 42501 (not writer), a coded
        /// 42501 (unlisted, then a reviewed supersede code), CX03's text on
        /// another SQLSTATE, an uncoded fault, and two repo refusals.
        #[test]
        fn every_act_refusal_kind_maps_to_its_exact_answer() {
            let c = uuid::Uuid::new_v4();
            let rows: [(&str, epigraph_db::DbError, ErrorCode, String); 7] = [
                (
                    "cx03",
                    db("42501", "CX03: not recorded as one this session made"),
                    ErrorCode::INVALID_REQUEST,
                    not_recorded(c),
                ),
                (
                    "not writer: row security",
                    db("42501", RLS),
                    ErrorCode::INVALID_REQUEST,
                    GROUP_WRITE.to_string(),
                ),
                (
                    "not writer: uncoded engine 42501",
                    db("42501", "permission denied for table claims"),
                    ErrorCode::INVALID_REQUEST,
                    GROUP_WRITE.to_string(),
                ),
                (
                    "coded denial, unlisted: keeps its code as INTERNAL_ERROR",
                    db("42501", "ZZ99: a probe refusal"),
                    ErrorCode::INTERNAL_ERROR,
                    "ZZ99: a probe refusal".to_string(),
                ),
                (
                    "coded denial, a reviewed supersede code",
                    db("42501", "SR09: a reviewed refusal"),
                    ErrorCode::INVALID_REQUEST,
                    "SR09: a reviewed refusal".to_string(),
                ),
                (
                    "other: CX03's text on another SQLSTATE is not the CX03 denial",
                    db("P0001", "CX03: raised elsewhere"),
                    ErrorCode::INTERNAL_ERROR,
                    "CX03: raised elsewhere".to_string(),
                ),
                (
                    "other: a write row security hid",
                    epigraph_db::DbError::WriteRefused {
                        entity: "claim".into(),
                        id: c,
                        action: "supersede".into(),
                    },
                    ErrorCode::INVALID_REQUEST,
                    format!(
                        "supersede of claim {c} was refused: this session may read it but not \
                         supersede it; nothing was changed"
                    ),
                ),
            ];
            for (row, e, code, message) in rows {
                let got = supersede_refusal(c, e);
                assert_eq!(got.code, code, "{row}: {got:?}");
                assert_eq!(got.message, message, "{row}");
                // No designed body: only the kind (a denial, or a fault) and
                // the message's refusal code (backlog 63e7fa8d).
                let kind = if code == ErrorCode::INVALID_REQUEST {
                    "forbidden"
                } else {
                    "internal"
                };
                assert_eq!(
                    got.data,
                    Some(serde_json::json!({
                        "kind": kind,
                        "code": crate::errors::refusal_code(&message),
                    })),
                    "{row}"
                );
            }

            // An uncoded fault on another SQLSTATE stays a redacted fault.
            let fault = supersede_refusal(c, db("XX000", "internal driver detail"));
            assert_redacted_fault(&fault, "internal driver detail", "other: uncoded fault");
        }

        /// The DEFERRAL: CX03 is the act's own denial, byte for byte; any other
        /// refusal (the missing EXECUTE grant's uncoded 42501 included) is a
        /// fault, never the group-write denial.
        #[test]
        fn every_deferral_refusal_kind_maps_to_its_exact_answer() {
            let c = uuid::Uuid::new_v4();
            let cx03 = supersede_deferral_refusal(c, db("42501", "CX03: not recorded"));
            assert_eq!(cx03.code, ErrorCode::INVALID_REQUEST, "{cx03:?}");
            assert_eq!(cx03.message, not_recorded(c));
            assert_eq!(
                cx03.message,
                supersede_refusal(c, db("42501", "CX03: from the act")).message,
                "CX03 reads the same whichever statement raised it"
            );

            let grant = supersede_deferral_refusal(c, db("42501", NO_EXECUTE));
            assert_redacted_fault(&grant, NO_EXECUTE, "deploy fault: missing EXECUTE");

            let coded = supersede_deferral_refusal(c, db("42501", "ZZ99: a probe refusal"));
            assert_eq!(coded.code, ErrorCode::INTERNAL_ERROR, "{coded:?}");
            assert_eq!(coded.message, "ZZ99: a probe refusal");

            let other = supersede_deferral_refusal(c, db("XX000", "internal driver detail"));
            assert_redacted_fault(&other, "internal driver detail", "deploy fault: uncoded");
        }

        /// The `claims:admin` BORROW (backlog bafff75d): a group-write refusal
        /// of the borrowed stamp (row security's refusal, or CX03) is the coded
        /// borrow denial naming the claim and its owning group, and it keeps
        /// the off-borrow group-write words a client may already match; every
        /// other kind reads exactly as it does off the borrow. (An engine
        /// privilege 42501 is classified by `ClaimActRefusal::of_act`, shared
        /// with HTTP and the off-borrow answer; it is not pinned here.)
        #[test]
        fn a_borrowed_act_refused_for_the_group_is_the_coded_borrow_denial() {
            let c = uuid::Uuid::new_v4();
            let g = uuid::Uuid::new_v4();
            let borrow = BorrowedStamp {
                owner_group: g,
                client_id: uuid::Uuid::nil(),
                server_agent: uuid::Uuid::nil(),
            };
            for (row, message) in [
                ("row security", RLS),
                ("cx03", "CX03: not recorded as one this session made"),
            ] {
                let got = borrowed_supersede_refusal(c, borrow, db("42501", message));
                assert_eq!(got.code, ErrorCode::INVALID_REQUEST, "{row}: {got:?}");
                assert!(
                    got.message
                        .starts_with(&format!("{BORROW_SERVER_CANNOT_WRITE_GROUP}: ")),
                    "{row}: {got:?}"
                );
                for needle in [
                    c.to_string(),
                    g.to_string(),
                    "custodial-supersede".to_string(),
                    GROUP_WRITE.to_string(),
                ] {
                    assert!(got.message.contains(&needle), "{row}: {needle}: {got:?}");
                }
                assert!(!got.message.contains(message), "{row}: {got:?}");
                assert_eq!(
                    got.data,
                    Some(serde_json::json!({
                        "error": "borrow_server_cannot_write_group",
                        "claim_id": c,
                        "owner_group_id": g,
                        "retryable": false,
                    })),
                    "{row}"
                );
            }
            for (row, sqlstate, message) in [
                ("coded denial", "42501", "SR09: a reviewed refusal"),
                ("unlisted coded denial", "42501", "ZZ99: a probe refusal"),
                ("uncoded fault", "XX000", "internal driver detail"),
            ] {
                let borrowed = borrowed_supersede_refusal(c, borrow, db(sqlstate, message));
                let plain = supersede_refusal(c, db(sqlstate, message));
                assert_eq!(borrowed.code, plain.code, "{row}: {borrowed:?}");
                assert_eq!(borrowed.message, plain.message, "{row}");
                assert_eq!(borrowed.data, plain.data, "{row}");
            }
        }
    }
}
