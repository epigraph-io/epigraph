//! Who may perform a claim ACT: `supersede`, `mark_duplicate`, `retract` and
//! the other claim-control verbs (batch OA1, operator decision D1; ownership
//! P1, backlog 2e2c3ec3: control is the claim's OWNER GROUP, never its author).
//!
//! D1 splits a retirement in two. The ACT (retire the claim, insert its
//! replacement or point it at its canonical) is the caller's own write, so it
//! needs the caller's own write authority over the claim and nothing more. The
//! CASCADE that follows (re-pointing and retracting other writers' edges,
//! moving their edge-keyed BBAs, re-deriving belief) is administrative and runs
//! on the maintenance connection, deferred to the replay timer (W10/W12). So
//! the act is gated at `claims:write` plus the authority rule below, not at
//! `claims:admin`: an owner may retire their own claim without holding an
//! administrative scope, and `claims:admin` remains the arm for any claim.
//!
//! This module holds the one decision both transports (HTTP
//! `POST /api/v1/claims/:id/supersede` and `/dedup`, MCP `supersede_claim` and
//! `mark_duplicate`) make, so the two cannot drift apart. It is pure: the
//! caller reads the claim's author and owning group THROUGH ITS OWN VIEWER
//! first, and answers a claim that viewer cannot read exactly like a missing
//! one, before asking this function anything. A refusal from here therefore
//! only ever concerns a claim the caller could already see, so it is no
//! existence oracle.
//!
//! # The rule is the caller's own write authority
//!
//! Without `claims:admin`, a caller is admitted only when its viewer can WRITE
//! the group that owns the claim (`admin` or `writer` membership, live). That
//! is exactly the `WITH CHECK` of `claims_tenancy` (migration 077:
//! `owner_group_id = ANY(epigraph_writable_groups())`), so the pre-check and
//! the database agree, and the refusal carries a name instead of a raw row
//! security error. Authorship alone admits nothing: an author whose membership
//! in the owning group was revoked, or downgraded to `reader`, no longer
//! writes that claim, and must not be able to retire or rewrite it, and a
//! live writer of the owning group controls the claim whoever wrote it.
//!
//! Some acts need more than a writer: retiring a claim as retracted needs an
//! ADMIN of the owning group. [`claim_act_arm_at`] takes the control the
//! caller holds over the owning group (the transport reads it from the live
//! membership on the act's own transaction) and the level the act requires,
//! and answers [`ClaimActArm::GroupWriter`] / [`ClaimActArm::GroupAdmin`];
//! [`not_claim_admin_message`] is the refusal of a writer where an admin is
//! required.
//!
//! Every non-admin act then runs on a transaction stamped with the CALLER's
//! viewer, the one the gate read ran on. Only [`ClaimActArm::Admin`] may act
//! on a claim the caller does not write (on MCP, on the server agent's stamp,
//! as before batch OA1, when `claims:admin` was the tool's scope).

use crate::AuthContext;
use uuid::Uuid;

/// The rule name a refused claim act carries in its machine-readable body,
/// next to `"error": "not_owner"` (the edge write contract of migration 120
/// uses the same key with its own rules).
pub const NOT_CLAIM_WRITER_RULE: &str = "not_claim_writer";

/// The rule name a claim act carries when it needs an ADMIN of the owning
/// group and the caller is only a writer there (and lacks `claims:admin`).
pub const NOT_CLAIM_ADMIN_RULE: &str = "not_claim_admin";

/// The control a caller holds over a claim's owning group, as the transport
/// read it from the live membership: a `Writer` may edit, an `Admin` may also
/// retire. Ordered: `Admin` satisfies a `Writer` requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GroupControl {
    /// A live `writer` (direct or role-derived) of the owning group.
    Writer,
    /// A live direct `admin` of the owning group.
    Admin,
}

/// The two facts the decision reads about the target claim, as the caller's
/// viewer returned them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimActTarget {
    /// `claims.agent_id`: the claim's author.
    pub author: Uuid,
    /// `claims.owner_group_id`: the group that owns the row.
    pub owner_group: Uuid,
}

/// Why a caller was admitted to a claim act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimActArm {
    /// The token holds `claims:admin`: any claim the caller can read.
    Admin,
    /// The caller writes the group that owns the claim (`admin` or `writer`),
    /// whoever authored it, and the act needs no more than a writer.
    GroupWriter,
    /// The caller is an admin of the group that owns the claim, and the act
    /// needs one.
    GroupAdmin,
}

impl ClaimActArm {
    /// A stable label for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "claims_admin",
            Self::GroupWriter => "group_writer",
            Self::GroupAdmin => "group_admin",
        }
    }
}

/// May this authenticated caller perform a writer-level claim act on
/// `target`?
///
/// `writable_groups` comes from the caller's resolved viewer
/// (`Viewer::writable_groups()`), never from the token alone: group membership
/// is live state, and a token's scopes say nothing about it.
/// `_viewer_principal` is no longer consulted (authorship admits nothing) and
/// is kept so the HTTP twin's call sites stay unchanged.
///
/// [`ClaimActArm::Admin`] for a `claims:admin` token; otherwise `None` unless
/// `writable_groups` holds the claim's owning group, and then
/// [`ClaimActArm::GroupWriter`]. A transport must not add arms of its own: any
/// admission here that is not `Admin` is one the caller's own stamp can carry
/// out, and the transport runs it on that stamp.
///
/// There is deliberately no arm comparing the token's `owner_id` or
/// `client_id` with the claim's author. Those are `oauth_clients.id` values
/// and `claims.agent_id` is an `agents.id`; equating the two is a type
/// confusion that a colliding id would turn into a silent grant.
#[must_use]
pub fn claim_act_arm(
    auth: &AuthContext,
    _viewer_principal: Option<Uuid>,
    writable_groups: &[Uuid],
    target: ClaimActTarget,
) -> Option<ClaimActArm> {
    let control = writable_groups
        .contains(&target.owner_group)
        .then_some(GroupControl::Writer);
    claim_act_arm_at(auth, control, GroupControl::Writer)
}

/// May this authenticated caller, holding `control` over the claim's owning
/// group, perform an act that requires `required`?
///
/// [`ClaimActArm::Admin`] for a `claims:admin` token whatever it holds; else
/// [`ClaimActArm::GroupAdmin`] when the act requires an admin and the caller
/// is one, [`ClaimActArm::GroupWriter`] when the act requires a writer and the
/// caller holds at least that; else `None`. `control` is the live membership
/// the transport read on the act's own transaction (authorship is not part of
/// it).
#[must_use]
pub fn claim_act_arm_at(
    auth: &AuthContext,
    control: Option<GroupControl>,
    required: GroupControl,
) -> Option<ClaimActArm> {
    if auth.has_scope("claims:admin") {
        return Some(ClaimActArm::Admin);
    }
    match (control, required) {
        (Some(held), GroupControl::Writer) if held >= GroupControl::Writer => {
            Some(ClaimActArm::GroupWriter)
        }
        (Some(GroupControl::Admin), GroupControl::Admin) => Some(ClaimActArm::GroupAdmin),
        _ => None,
    }
}

/// The human-readable refusal for a claim act the caller may not perform.
#[must_use]
pub fn not_claim_writer_message(claim_id: Uuid, action: &str) -> String {
    format!(
        "cannot {action} claim {claim_id}: the caller holds no admin or writer membership in \
         the group that owns it (authorship alone is not write authority) and lacks \
         claims:admin; nothing was written"
    )
}

/// The human-readable refusal for a claim act that needs an ADMIN of the
/// owning group, asked by a caller that is at most a writer there.
#[must_use]
pub fn not_claim_admin_message(claim_id: Uuid, action: &str) -> String {
    format!(
        "cannot {action} claim {claim_id}: this act needs an admin of the group that owns it, \
         the caller holds no admin membership there (a writer may edit the claim but not \
         retire it) and lacks claims:admin; nothing was written"
    )
}

/// The code migration 120's cascade-deferral definer
/// (`epigraph_record_cascade_deferral`) opens its message with when the
/// deferral does not name a committed act of the session's own: for a
/// supersede, the session does not write the claims' owning group.
pub const CASCADE_DEFERRAL_REFUSAL_CODE: &str = "CX03";

/// Whether a database refusal, by its SQLSTATE and message, is the
/// cascade-deferral definer's CX03 (SQLSTATE `42501`, message opening
/// `CX03:`). [`ClaimActRefusal`] asks this one question for both transports'
/// supersede refusal mappers, so CX03 is recognised by the same rule on MCP
/// and HTTP; each then answers it as its own error type with
/// [`supersede_not_recorded_message`]. Taking the two strings, not a database
/// error, keeps this crate free of the database layer.
#[must_use]
pub fn is_cascade_deferral_refusal(sqlstate: Option<&str>, message: &str) -> bool {
    sqlstate == Some("42501")
        && message
            .strip_prefix(CASCADE_DEFERRAL_REFUSAL_CODE)
            .is_some_and(|rest| rest.starts_with(':'))
}

/// The caller-facing text both transports answer a supersede's CX03 with
/// (supersede SPEC K5): the definer's own words ("not recorded as one this
/// session made") describe its check, not the caller's remedy, so the denial
/// names what it means for a supersession, keeping the code.
#[must_use]
pub fn supersede_not_recorded_message(claim_id: Uuid) -> String {
    format!(
        "{CASCADE_DEFERRAL_REFUSAL_CODE}: the supersession of claim {claim_id} cannot be \
         recorded: the session acting on it does not write the group that owns the claim; \
         nothing was written"
    )
}

/// Whether `message` opens with a database refusal code: two to five ASCII
/// capitals, two digits and a colon (`CX03:`, `OPL01:`, `TEN01:`). Row
/// security's own refusal ("new row violates row-level security policy ...")
/// and an engine refusal such as "permission denied for function ..." carry
/// no code. The grammar is the code SHAPE, not a reviewed list: whether a
/// coded refusal's text may be sent is each transport's own question.
#[must_use]
pub fn is_coded_refusal(message: &str) -> bool {
    let b = message.as_bytes();
    let caps = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
    (2..=5).contains(&caps)
        && b.len() > caps + 2
        && b[caps].is_ascii_digit()
        && b[caps + 1].is_ascii_digit()
        && b[caps + 2] == b':'
}

/// What a database refusal of a claim act means, decided once for both
/// transports (HTTP `POST /api/v1/claims/:id/supersede`, MCP
/// `supersede_claim`). Each transport only maps a kind onto its own error
/// type; neither re-inspects the SQLSTATE or the message.
///
/// The kinds read the database's `(SQLSTATE, message)` pair, not a database
/// error type, which keeps this crate free of the database layer. An error
/// that is not a database error at all is `(None, "")`: [`Self::Other`] for an
/// act, [`Self::DeployFault`] for a deferral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimActRefusal {
    /// Migration 120's cascade-deferral definer refused: SQLSTATE `42501`,
    /// message opening `CX03:` ([`is_cascade_deferral_refusal`]). On the
    /// supersede path the act runs first in the same transaction, so the only
    /// reachable reason is that the session does not write the claim's group;
    /// both transports answer it with [`supersede_not_recorded_message`].
    Cx03,
    /// Row security refused the act: an UNCODED `42501` (`claims_tenancy`'s
    /// `WITH CHECK`; the session's stamp does not write the claim's owner
    /// group). The caller's denial, with the group-write words.
    NotWriter,
    /// A `42501` whose message opens with a refusal code other than CX03
    /// ([`is_coded_refusal`]): a definer's own named refusal. It keeps its
    /// code where the transport may send its text; it is never rewritten to
    /// the uncoded group-write denial on a transport that may send it.
    CodedDenial,
    /// A cascade DEFERRAL failed for a reason other than CX03: the server's
    /// fault (e.g. a missing `EXECUTE` grant on the definer, an uncoded
    /// `42501` that is NOT row security refusing the caller), never a denial.
    DeployFault,
    /// Anything else an act raised: the transport's general mapping of a
    /// database error decides.
    Other,
}

impl ClaimActRefusal {
    /// Classify the database's refusal of a supersede ACT
    /// (`supersede_act_conn`): [`Self::Cx03`], then [`Self::NotWriter`] or
    /// [`Self::CodedDenial`] for any other `42501`, else [`Self::Other`].
    /// Never [`Self::DeployFault`].
    #[must_use]
    pub fn of_act(sqlstate: Option<&str>, message: &str) -> Self {
        if is_cascade_deferral_refusal(sqlstate, message) {
            Self::Cx03
        } else if sqlstate == Some("42501") {
            if is_coded_refusal(message) {
                Self::CodedDenial
            } else {
                Self::NotWriter
            }
        } else {
            Self::Other
        }
    }

    /// Classify the database's refusal of a supersede's cascade DEFERRAL
    /// (`epigraph_record_cascade_deferral`): [`Self::Cx03`], the same denial
    /// the act's own CX03 is, or else [`Self::DeployFault`]. Not
    /// [`Self::of_act`]: an uncoded `42501` here is a deploy fault, not row
    /// security refusing the caller, so it must not read as the group-write
    /// denial.
    #[must_use]
    pub fn of_deferral(sqlstate: Option<&str>, message: &str) -> Self {
        if is_cascade_deferral_refusal(sqlstate, message) {
            Self::Cx03
        } else {
            Self::DeployFault
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientType;

    fn auth(client: Uuid, owner: Option<Uuid>, scopes: &[&str]) -> AuthContext {
        AuthContext {
            client_id: client,
            agent_id: None,
            owner_id: owner,
            client_type: ClientType::Human,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: crate::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    fn target() -> ClaimActTarget {
        ClaimActTarget {
            author: Uuid::new_v4(),
            owner_group: Uuid::new_v4(),
        }
    }

    /// The CX03 predicate both transports share: the code at the very start,
    /// followed by a colon, on SQLSTATE 42501 and no other.
    #[test]
    fn the_cascade_deferral_refusal_is_cx03_on_42501_only() {
        assert!(is_cascade_deferral_refusal(
            Some("42501"),
            "CX03: the act is not recorded as one this session made"
        ));
        assert!(is_cascade_deferral_refusal(Some("42501"), "CX03:"));
        for (code, message) in [
            // Another SQLSTATE with the same text.
            (Some("P0001"), "CX03: the act"),
            (None, "CX03: the act"),
            // Not at the start, no colon, another code, lower case.
            (Some("42501"), " CX03: leading space"),
            (Some("42501"), "CX03 no colon"),
            (Some("42501"), "CX031: a longer code"),
            (Some("42501"), "CX04: a sibling code"),
            (Some("42501"), "cx03: lower case"),
            // Row security's uncoded refusal.
            (
                Some("42501"),
                "new row violates row-level security policy for table \"claims\"",
            ),
            (Some("42501"), ""),
        ] {
            assert!(
                !is_cascade_deferral_refusal(code, message),
                "{code:?} {message:?} is not CX03"
            );
        }
    }

    /// The refusal-code grammar: two to five capitals, two digits, a colon.
    #[test]
    fn a_coded_refusal_is_exactly_the_code_grammar() {
        for msg in [
            "CX03: the act",
            "OPL01: unbound",
            "ABCDE12: five capitals",
            "AB12:",
            "SR09: a reviewed supersede code",
        ] {
            assert!(is_coded_refusal(msg), "{msg:?} is coded");
        }
        for msg in [
            "A12: one capital",
            "ABCDEF12: six capitals",
            "FA4: one digit",
            "FA123: three digits",
            "FA04 no colon",
            "FA04",
            " CX03: leading space",
            "cx03: lower case",
            "new row violates row-level security policy for table \"claims\"",
            "permission denied for function epigraph_record_cascade_deferral",
            "",
        ] {
            assert!(!is_coded_refusal(msg), "{msg:?} is not coded");
        }
    }

    /// Every refusal kind of a supersede ACT, by `(SQLSTATE, message)`.
    #[test]
    fn a_supersede_act_refusal_is_classified_once() {
        use ClaimActRefusal::{CodedDenial, Cx03, NotWriter, Other};
        let rls = "new row violates row-level security policy for table \"claims\"";
        for (code, message, want) in [
            (
                Some("42501"),
                "CX03: not recorded as one this session made",
                Cx03,
            ),
            (Some("42501"), rls, NotWriter),
            (
                Some("42501"),
                "permission denied for table claims",
                NotWriter,
            ),
            (Some("42501"), "", NotWriter),
            (Some("42501"), "TEN01: a reviewed refusal", CodedDenial),
            (Some("42501"), "ZZ99: an unreviewed refusal", CodedDenial),
            // CX03's text on another SQLSTATE is not CX03, and not 42501.
            (Some("P0001"), "CX03: the act", Other),
            (Some("P0001"), rls, Other),
            (Some("55000"), "SR09: a state refusal", Other),
            (None, "CX03: the act", Other),
            // Not a database error at all.
            (None, "", Other),
        ] {
            assert_eq!(
                ClaimActRefusal::of_act(code, message),
                want,
                "{code:?} {message:?}"
            );
        }
    }

    /// A DEFERRAL is CX03 or a fault: never the act's group-write denial.
    #[test]
    fn a_cascade_deferral_refusal_is_cx03_or_a_deploy_fault() {
        use ClaimActRefusal::{Cx03, DeployFault};
        for (code, message, want) in [
            (
                Some("42501"),
                "CX03: not recorded as one this session made",
                Cx03,
            ),
            // The missing EXECUTE grant: uncoded 42501, a fault here.
            (
                Some("42501"),
                "permission denied for function epigraph_record_cascade_deferral",
                DeployFault,
            ),
            (Some("42501"), "ZZ99: a coded refusal", DeployFault),
            (Some("P0001"), "CX03: the act", DeployFault),
            (None, "", DeployFault),
        ] {
            assert_eq!(
                ClaimActRefusal::of_deferral(code, message),
                want,
                "{code:?} {message:?}"
            );
        }
    }

    #[test]
    fn a_bystander_with_claims_write_is_refused() {
        let t = target();
        let a = auth(Uuid::new_v4(), Some(Uuid::new_v4()), &["claims:write"]);
        // A writable group that is not the claim's, and a principal that is
        // not its author: every arm has something to look at and must say no.
        let refused = claim_act_arm(&a, Some(Uuid::new_v4()), &[Uuid::new_v4()], t);
        assert_eq!(refused, None);
    }

    /// The author who writes the owning group is admitted as a writer of it,
    /// no differently from any other writer: authorship is not an arm.
    #[test]
    fn the_author_who_writes_the_owning_group_is_admitted_as_its_writer() {
        let t = target();
        let a = auth(Uuid::new_v4(), Some(Uuid::new_v4()), &["claims:write"]);
        assert_eq!(
            claim_act_arm(&a, Some(t.author), &[t.owner_group], t),
            Some(ClaimActArm::GroupWriter)
        );
    }

    /// An act that needs an admin admits only an admin of the owning group
    /// (or `claims:admin`); a writer, or nothing, is refused. A writer-level
    /// act admits either level.
    #[test]
    fn an_admin_level_act_needs_a_group_admin_or_claims_admin() {
        use GroupControl::{Admin, Writer};
        let w = auth(Uuid::new_v4(), Some(Uuid::new_v4()), &["claims:write"]);
        assert_eq!(claim_act_arm_at(&w, Some(Writer), Admin), None);
        assert_eq!(claim_act_arm_at(&w, None, Admin), None);
        assert_eq!(
            claim_act_arm_at(&w, Some(Admin), Admin),
            Some(ClaimActArm::GroupAdmin)
        );
        assert_eq!(
            claim_act_arm_at(&w, Some(Writer), Writer),
            Some(ClaimActArm::GroupWriter)
        );
        assert_eq!(
            claim_act_arm_at(&w, Some(Admin), Writer),
            Some(ClaimActArm::GroupWriter)
        );
        assert_eq!(claim_act_arm_at(&w, None, Writer), None);
        let a = auth(
            Uuid::new_v4(),
            Some(Uuid::new_v4()),
            &[crate::CLAIMS_ADMIN_SCOPE],
        );
        assert_eq!(claim_act_arm_at(&a, None, Admin), Some(ClaimActArm::Admin));
    }

    #[test]
    fn the_admin_refusal_names_the_claim_and_the_missing_authority() {
        let id = Uuid::new_v4();
        let m = not_claim_admin_message(id, "retract");
        assert!(m.contains(&id.to_string()), "{m}");
        assert!(m.contains("admin of the group"), "{m}");
        assert!(m.contains(crate::CLAIMS_ADMIN_SCOPE), "{m}");
        assert!(m.contains("nothing was written"), "{m}");
    }

    /// Authorship is not write authority: an author whose membership in the
    /// owning group was revoked or downgraded (so the group is not in its
    /// writable set) is refused, exactly as a bystander is.
    #[test]
    fn an_author_who_does_not_write_the_owning_group_is_refused() {
        let t = target();
        let a = auth(Uuid::new_v4(), Some(Uuid::new_v4()), &["claims:write"]);
        assert_eq!(claim_act_arm(&a, Some(t.author), &[], t), None);
        assert_eq!(
            claim_act_arm(&a, Some(t.author), &[Uuid::new_v4()], t),
            None
        );
    }

    #[test]
    fn a_writer_of_the_owning_group_is_admitted() {
        let t = target();
        let a = auth(Uuid::new_v4(), Some(Uuid::new_v4()), &["claims:write"]);
        assert_eq!(
            claim_act_arm(
                &a,
                Some(Uuid::new_v4()),
                &[Uuid::new_v4(), t.owner_group],
                t
            ),
            Some(ClaimActArm::GroupWriter)
        );
    }

    #[test]
    fn claims_admin_is_admitted_for_a_claim_it_neither_wrote_nor_writes() {
        let t = target();
        let a = auth(Uuid::new_v4(), Some(Uuid::new_v4()), &["claims:admin"]);
        assert_eq!(
            claim_act_arm(&a, Some(Uuid::new_v4()), &[], t),
            Some(ClaimActArm::Admin)
        );
    }

    /// The token's `owner_id` / `client_id` (`oauth_clients.id` values) are
    /// never compared with the claim's author (an `agents.id`): a token whose
    /// owner or client id equals the author's id admits nothing on its own.
    #[test]
    fn a_token_owner_or_client_id_equal_to_the_author_admits_nothing() {
        let t = target();
        let with_owner = auth(Uuid::new_v4(), Some(t.author), &["claims:write"]);
        assert_eq!(claim_act_arm(&with_owner, None, &[], t), None);
        let ownerless = auth(t.author, None, &["claims:write"]);
        assert_eq!(claim_act_arm(&ownerless, None, &[], t), None);
    }

    #[test]
    fn the_refusal_names_the_claim_and_the_missing_authority() {
        let id = Uuid::new_v4();
        let m = not_claim_writer_message(id, "supersede");
        assert!(m.contains(&id.to_string()), "{m}");
        assert!(m.contains("claims:admin"), "{m}");
        assert!(m.contains("nothing was written"), "{m}");
    }
}
