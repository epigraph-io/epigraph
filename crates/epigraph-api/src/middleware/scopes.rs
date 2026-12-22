//! Scope and authority guards called from route handlers.
//!
//! The standard way for a handler to require a scope is a `RequireScope*`
//! extractor in its signature (`RequireScopeWrite`, `RequireScopeAdmin`, ...,
//! defined with `require_scope_extractor!` in [`crate::middleware::bearer`]).
//! An extractor rejects a wrong-scope request with 403 before any body
//! extractor runs, so a scope failure is never a 422 (issue #128), and the
//! gate is visible in the handler's signature.
//!
//! [`check_scopes`] is the inline form, for a scope with no extractor yet or a
//! check that must run after the body is read. New handlers should not add
//! one: `tests/inline_scope_check_ratchet.rs` holds the per-file count of
//! inline `check_scopes(` and `has_scope(` calls under `src/routes/`, so the
//! count can only fall. There is no route-layer scope middleware: bearer
//! authentication is the router layer, and scope is checked per handler.
//!
//! The other guards here ([`require_owner_or_admin`],
//! [`require_claim_act_authority`]) decide per-row authority, which a
//! request-level extractor cannot. Both key a claim's control on its OWNER
//! GROUP (ownership P1), never on its author.

use crate::errors::ApiError;
use crate::middleware::bearer::AuthContext;

/// Check that the request's AuthContext has all required scopes.
/// Call this from route handlers as a guard.
pub fn check_scopes(auth: &AuthContext, required: &[&str]) -> Result<(), ApiError> {
    epigraph_auth::check_scopes(auth, required).map_err(|reason| ApiError::Forbidden { reason })
}

/// One REST claim-control question: may the caller perform `action` on
/// `claim`, owned by `owner_group`, a write of kind `verb`, at level `need`?
///
/// `owner_group` is the claim's `owner_group_id` as the CALLER's viewer read it
/// (`ClaimRepository::write_target_of`), so a claim the caller cannot read was
/// already answered 404 and a refusal here concerns a visible claim. The MCP
/// tools ask the same question (`epigraph-mcp` `tools::claims::ControlAsk`).
#[cfg(feature = "db")]
#[derive(Clone, Copy, Debug)]
pub struct ClaimControlAsk<'a> {
    /// The claim acted on (named in the refusal).
    pub claim: uuid::Uuid,
    /// Its owning group.
    pub owner_group: uuid::Uuid,
    /// [`epigraph_db::ControlVerb::Label`] for a write of labels only,
    /// [`epigraph_db::ControlVerb::Content`] for anything else.
    pub verb: epigraph_db::ControlVerb,
    /// [`epigraph_db::Control::Writer`] to edit, [`epigraph_db::Control::Admin`]
    /// to retire.
    pub need: epigraph_db::Control,
    /// The verb the refusal names ("edit", "patch", "relabel", "retract").
    pub action: &'a str,
}

/// What admitted a caller to a claim-control act, and what it holds over the
/// owning group.
#[cfg(feature = "db")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimControlGrant {
    /// The arm of the shared rule ([`epigraph_auth::claim_act::claim_act_arm_at`])
    /// that admitted the caller.
    pub arm: epigraph_auth::claim_act::ClaimActArm,
    /// The control the caller holds over the owning group, as
    /// [`epigraph_db::GroupMembershipRepository::owner_group_control_conn`]
    /// answered it on the act's transaction (`None`: none).
    pub held: Option<epigraph_db::Control>,
}

#[cfg(feature = "db")]
impl ClaimControlGrant {
    /// Whether the write must go through the AUDITED ADMIN PATH (migration
    /// 111's `epigraph_admin_patch_claim`): the caller was admitted by
    /// `claims:admin` alone and does not itself write the owning group, so its
    /// own stamp carries no write authority there and no other stamp is ever
    /// borrowed (batch H-b, D2).
    #[must_use]
    pub fn takes_admin_path(self) -> bool {
        self.arm == epigraph_auth::claim_act::ClaimActArm::Admin
            && !epigraph_db::Control::Writer.admits(self.held)
    }
}

/// The level a gate asks of the shared rule, in the auth crate's terms.
#[cfg(feature = "db")]
fn group_control(c: epigraph_db::Control) -> epigraph_auth::claim_act::GroupControl {
    match c {
        epigraph_db::Control::Writer => epigraph_auth::claim_act::GroupControl::Writer,
        epigraph_db::Control::Admin => epigraph_auth::claim_act::GroupControl::Admin,
    }
}

/// The decision, given what the caller holds: the shared rule's arm, or the
/// coded refusal. Pure, so the unit tests below pin it without a database.
///
/// A caller that holds some control but less than `need` (a writer asked to
/// retire) is refused [`ApiError::ClaimNotAdmin`] (`not_claim_admin`); every
/// other refused caller [`ApiError::ClaimNotWritable`] (`not_claim_writer`).
#[cfg(feature = "db")]
fn decide(
    auth: &AuthContext,
    held: Option<epigraph_db::Control>,
    ask: ClaimControlAsk<'_>,
) -> Result<ClaimControlGrant, ApiError> {
    if let Some(arm) = epigraph_auth::claim_act::claim_act_arm_at(
        auth,
        held.map(group_control),
        group_control(ask.need),
    ) {
        return Ok(ClaimControlGrant { arm, held });
    }
    Err(
        if ask.need == epigraph_db::Control::Admin && held.is_some() {
            ApiError::ClaimNotAdmin {
                claim_id: ask.claim,
                message: epigraph_auth::claim_act::not_claim_admin_message(ask.claim, ask.action),
            }
        } else {
            ApiError::ClaimNotWritable {
                claim_id: ask.claim,
                message: epigraph_auth::claim_act::not_claim_writer_message(ask.claim, ask.action),
            }
        },
    )
}

/// Per-claim authorization for every REST route that controls an existing
/// claim (`PUT` / `PATCH /api/v1/claims/:id`, `PATCH .../labels`,
/// `POST .../retract`; ownership P1: teams own, writers get credit).
///
/// Control of a claim is control of its OWNER GROUP, never authorship. The
/// caller is admitted when
///
/// 1. [`epigraph_db::GroupMembershipRepository::owner_group_control_conn`],
///    asked for the viewer's principal on `conn`, answers at least
///    `ask.need`: a live `writer` (direct or role-derived) or `admin` (direct)
///    of the owning group that the transaction's stamp also writes, and for a
///    [`epigraph_db::ControlVerb::Label`] verb also a writer through migration
///    392's operator-team grant; or
/// 2. the token holds `claims:admin` ([`ClaimActArm::Admin`]); its write into
///    a group the caller does not write goes through the audited admin path
///    ([`ClaimControlGrant::takes_admin_path`]) or is refused by the database.
///
/// [`ClaimActArm::Admin`]: epigraph_auth::claim_act::ClaimActArm::Admin
///
/// The arms are the shared rule's
/// ([`epigraph_auth::claim_act::claim_act_arm_at`]), so REST and MCP cannot
/// drift apart. An author that no longer writes the owning group, and the
/// author's operator or delegate with no membership, hold nothing. A
/// principal-less viewer holds nothing either.
///
/// `conn` MUST be the act's own transaction, stamped from `viewer` (the
/// predicate answers only for the session principal): the gate and the write
/// the database then checks see the same state. The answer does not depend on
/// the database login: on a session that bypasses row security the caller is
/// admitted exactly as on the application role, and this gate is then the
/// only owner-group check the write meets.
///
/// # Errors
/// [`ApiError::ClaimNotWritable`] / [`ApiError::ClaimNotAdmin`] as
/// [`decide`] says, nothing written; [`ApiError::InternalError`] when the
/// predicate's read fails (the gate does not decide on an answer it did not
/// get).
#[cfg(feature = "db")]
pub async fn require_owner_or_admin(
    conn: &mut sqlx::PgConnection,
    auth: &AuthContext,
    viewer: &epigraph_db::Viewer,
    ask: ClaimControlAsk<'_>,
) -> Result<ClaimControlGrant, ApiError> {
    let held = match viewer.principal() {
        Some(caller) => epigraph_db::GroupMembershipRepository::owner_group_control_conn(
            conn,
            caller,
            ask.owner_group,
            ask.verb,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!(
                "could not read the caller's control of claim {}: {e}",
                ask.claim
            ),
        })?,
        None => None,
    };
    let decided = decide(auth, held, ask);
    if decided.is_err() {
        tracing::info!(
            claim = %ask.claim,
            owner_group = %ask.owner_group,
            caller = ?viewer.principal(),
            verb = ?ask.verb,
            need = ask.need.as_str(),
            held = held.map(epigraph_db::Control::as_str),
            action = ask.action,
            "claim control refused"
        );
    }
    decided
}

/// The authority gate for a claim-retiring ACT, `supersede` and
/// `mark_duplicate` (batch OA1, operator decision D1; the rule itself is
/// [`epigraph_auth::claim_act::claim_act_arm`], shared with MCP).
///
/// The caller must already have read `target` THROUGH ITS OWN VIEWER and
/// answered a claim it cannot read with 404; this gate is only ever asked about
/// a claim the caller can see. `viewer_principal` and `writable_groups` are
/// that viewer's. A refusal is [`ApiError::ClaimNotWritable`] (`403`,
/// `not_owner`, rule `not_claim_writer`).
///
/// # Errors
/// [`ApiError::ClaimNotWritable`] when no arm admits the caller.
pub fn require_claim_act_authority(
    auth: &AuthContext,
    viewer_principal: Option<uuid::Uuid>,
    writable_groups: &[uuid::Uuid],
    target: epigraph_auth::claim_act::ClaimActTarget,
    claim_id: uuid::Uuid,
    action: &str,
) -> Result<epigraph_auth::claim_act::ClaimActArm, ApiError> {
    epigraph_auth::claim_act::claim_act_arm(auth, viewer_principal, writable_groups, target)
        .ok_or_else(|| ApiError::ClaimNotWritable {
            claim_id,
            message: epigraph_auth::claim_act::not_claim_writer_message(claim_id, action),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::ClientType;
    use uuid::Uuid;

    fn make_auth(
        scopes: &[&str],
        client_id: Uuid,
        owner_id: Option<Uuid>,
        agent_id: Option<Uuid>,
    ) -> AuthContext {
        AuthContext {
            client_id,
            agent_id,
            owner_id,
            client_type: ClientType::Service,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    #[cfg(feature = "db")]
    fn ask(need: epigraph_db::Control) -> ClaimControlAsk<'static> {
        ClaimControlAsk {
            claim: Uuid::new_v4(),
            owner_group: Uuid::new_v4(),
            verb: epigraph_db::ControlVerb::Content,
            need,
            action: "edit",
        }
    }

    #[cfg(feature = "db")]
    fn writer_token() -> AuthContext {
        make_auth(
            &["claims:write"],
            Uuid::new_v4(),
            None,
            Some(Uuid::new_v4()),
        )
    }

    #[cfg(feature = "db")]
    fn admin_token() -> AuthContext {
        make_auth(
            &["claims:write", "claims:admin"],
            Uuid::new_v4(),
            None,
            Some(Uuid::new_v4()),
        )
    }

    #[cfg(feature = "db")]
    use epigraph_auth::claim_act::ClaimActArm;
    #[cfg(feature = "db")]
    use epigraph_db::Control;

    /// A live writer of the owning group edits; an admin of it too.
    #[cfg(feature = "db")]
    #[test]
    fn owner_group_control_admits_an_edit() {
        for held in [Control::Writer, Control::Admin] {
            let g = decide(&writer_token(), Some(held), ask(Control::Writer)).expect("admitted");
            assert_eq!(g.arm, ClaimActArm::GroupWriter);
            assert!(!g.takes_admin_path(), "{held:?} writes on its own stamp");
        }
    }

    /// Holding nothing over the owning group is refused `not_claim_writer`,
    /// whoever wrote the claim: nothing about authorship reaches the decision.
    #[cfg(feature = "db")]
    #[test]
    fn no_control_is_refused_not_claim_writer() {
        for need in [Control::Writer, Control::Admin] {
            match decide(&writer_token(), None, ask(need)) {
                Err(ApiError::ClaimNotWritable { .. }) => {}
                other => panic!("{need:?} with no control: {other:?}"),
            }
        }
    }

    /// Retiring needs an admin: a writer is refused `not_claim_admin`, an
    /// admin is admitted as the group-admin arm.
    #[cfg(feature = "db")]
    #[test]
    fn retiring_needs_an_owner_group_admin() {
        match decide(&writer_token(), Some(Control::Writer), ask(Control::Admin)) {
            Err(ApiError::ClaimNotAdmin { .. }) => {}
            other => panic!("a writer asked to retire: {other:?}"),
        }
        let g = decide(&writer_token(), Some(Control::Admin), ask(Control::Admin))
            .expect("an admin retires");
        assert_eq!(g.arm, ClaimActArm::GroupAdmin);
    }

    /// `claims:admin` is admitted whatever it holds, and takes the audited
    /// admin path only when it does not itself write the owning group.
    #[cfg(feature = "db")]
    #[test]
    fn claims_admin_takes_the_admin_path_only_outside_its_groups() {
        let outside = decide(&admin_token(), None, ask(Control::Writer)).expect("admitted");
        assert_eq!(outside.arm, ClaimActArm::Admin);
        assert!(outside.takes_admin_path());
        let inside =
            decide(&admin_token(), Some(Control::Writer), ask(Control::Writer)).expect("admitted");
        assert_eq!(inside.arm, ClaimActArm::Admin);
        assert!(
            !inside.takes_admin_path(),
            "a writing admin uses its own stamp"
        );
        decide(&admin_token(), Some(Control::Writer), ask(Control::Admin))
            .expect("claims:admin retires a claim it only writes");
    }
}
