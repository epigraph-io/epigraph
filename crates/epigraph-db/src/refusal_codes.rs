//! The registry of database refusal codes: the ONE place a code a migration
//! raises is recognised, and where each is given its answer (backlog
//! d9ff9949, split 2/2 of ad2c7b0e).
//!
//! # One lookup
//!
//! [`lookup`] reads a driver error and returns the [`RefusalCode`] it
//! carries, whichever way it carries it ([`Carrier`]):
//!
//! * a custom SQLSTATE that IS the code (`RVK01`, `OPL02`, `TGP04`, `ELV06`);
//! * a message that opens `CODE: ` (`VIS03: ...`), under whatever SQLSTATE the
//!   raise chose, or under one named SQLSTATE (`RT07` only as `42501`).
//!
//! A custom SQLSTATE is read first. The [`Answer`] says what the code becomes
//! and so what each transport answers; [`Answer::kind`] is its
//! [`RefusalKind`] when it has one. Nothing outside this file matches a code
//! (`tests/refusal_code_matches_ratchet.rs`): a repo converts its definers'
//! refusals with `DbError::from_definer`, `From<sqlx::Error>` asks [`lookup`]
//! for the codes it answers for every caller, and a route that answers a code
//! itself compares [`route_code`] with this file's constant. The two
//! exceptions are `CX03`, recognised in `epigraph-auth` (which does not depend
//! on this crate), and `SLP04`, recognised by the client `epigraph-privatize`
//! in the server's answer (its source names no database type). Both are
//! registered here as well; the ratchet names them.
//!
//! # The HTTP-disclosed lists
//!
//! The refusal codes migration 176 gave to designed database refusals that an
//! API or MCP caller can reach (backlog e2c22c7c, ruling R-25) stay database
//! errors ([`Answer::Disclosed`]).
//!
//! A designed refusal's MESSAGE opens with its code (`GRM05: ...`); its
//! SQLSTATE is the one it had before 176, so callers that branch on the
//! SQLSTATE answer as before. The MCP layer sends any message that opens with
//! a code (`epigraph_mcp::errors::internal_error`). The HTTP layer sends the
//! message only for a code listed here, each reviewed for what its text
//! discloses (`From<DbError> for ApiError`): an older coded refusal whose text
//! nobody reviewed for the HTTP body stays the redacted 500.
//!
//! Migration 359 gives the same treatment to the three `*_require_tenancy`
//! trigger bodies 176 left out, and its codes (`TEN03`..`TEN06`) join the
//! list. `tests/caller_refusal_codes_restatement.rs` pins that this list is
//! exactly the set of codes 176 and 359 introduce.
//!
//! The supersede architecture's refusal codes (`SR01`..`SR13`, SPEC section
//! 7.2) follow 176's pattern but are not 176's, so they live in a second
//! reviewed list, [`SUPERSEDE_REFUSAL_CODES`], each code added by the
//! migration that first raises it. [`caller_refusal_code`] consults both, and
//! only them: a code [`REGISTRY`] answers otherwise is never disclosed by that
//! HTTP arm.

use crate::errors::{DbError, RefusalKind};

/// SQLSTATE `RVK01`: `epigraph_ensure_personal_group` refused because the agent
/// holds only REVOKED membership rows of its personal group (migration 105).
///
/// A custom class on purpose: `RV` is outside the standard's reserved `0-4` /
/// `A-H` classes and outside every class PostgreSQL itself raises, so no
/// server-side error can be mistaken for this refusal.
pub const PERSONAL_MEMBERSHIP_REVOKED: &str = "RVK01";

/// SQLSTATE `RVK02`: `epigraph_ensure_personal_group` refused because the group
/// under the agent's canonical personal did_key is not the agent's own — not
/// `kind = 'personal'`, or created by another agent (a squat). Migration 105.
/// Same class as [`PERSONAL_MEMBERSHIP_REVOKED`], for the same reason.
pub const PERSONAL_GROUP_NOT_OWNED: &str = "RVK02";

/// SQLSTATE `OPL01`: a claim write named an author that is not bound to a human
/// operator (migration 122). Raised by `epigraph_require_bound_author`, which the
/// `claims_require_tenancy_then_operator_binding` trigger and
/// `ClaimRepository::default_decl_for_author` both call, once the database is
/// armed. Same custom-class reasoning as [`PERSONAL_MEMBERSHIP_REVOKED`].
pub const OPERATOR_LINK_REQUIRED: &str = "OPL01";

/// SQLSTATE `OPL02`: a live-linked agent was named on a row owned by a group its
/// OPERATOR holds no writer/admin membership in, or given a writer/admin row in
/// such a group (migration 122 section 1b). Every agent writes only where its
/// own human writes; admin access is the only thing that crosses groups.
pub const OPERATOR_SCOPE_REFUSED: &str = "OPL02";

/// SQLSTATE `ROL01`: a claim was written or attributed by an agent attached to
/// a role (`role_agents`, migration 166) while no human holds that role, or
/// while the agent's linked human is not the holder. Raised by
/// `epigraph_require_role_holder`, which the claims trigger's operator-binding
/// checks call once the database is armed; the valve does not relieve it.
pub const ROLE_HOLDER_REQUIRED: &str = "ROL01";

/// SQLSTATE `ELV01` (migration 124): the principal of an enrollment may no
/// longer hold a passkey.
pub const ELV01: &str = "ELV01";
/// SQLSTATE `ELV02` (migration 125): the ticket definer refuses the elevation.
pub const ELV02: &str = "ELV02";
/// SQLSTATE `ELV03` (migrations 124, 125, 130): the ceremony's subject is not
/// in a state the step admits (the act confirm answers it as not live).
pub const ELV03: &str = "ELV03";
/// SQLSTATE `ELV04` (migration 124): the enrollment ticket is not live.
pub const ELV04: &str = "ELV04";
/// SQLSTATE `ELV06` (migration 125): the elevation ticket is not live, or its
/// refresh family is already elevated.
pub const ELV06: &str = "ELV06";
/// SQLSTATE `ELV07` (migration 130): an admin act proposed by a request that
/// is not elevated.
pub const ELV07: &str = "ELV07";
/// SQLSTATE `ELV08` (migration 130): the admin act is not live and started.
pub const ELV08: &str = "ELV08";
/// SQLSTATE `CUS04` (migration 123): the custodial act's assignment has ended.
pub const CUS04: &str = "CUS04";

/// `ADM02: ` as `42501` (migrations 111, 112, 237, 252): the token carries
/// `claims:admin`, but its client record grants no live `claims:admin` to the
/// principal. The agent-key routes answer it on the admin audit write.
pub const ADM02: &str = "ADM02";
/// `ABR01: ` as `22004` (migration 439): a `claims:admin` borrow is
/// recorded with its caller, the caller's client and the claim. Unreachable
/// from [`crate::SecurityEventRepository::record_admin_borrow`] (it binds
/// three `Uuid`s); listed so a raw caller's NULL reads as the definer's.
pub const ABR01: &str = "ABR01";
/// `ABR02: ` as `42501` (migration 439): the session principal recording a
/// `claims:admin` borrow is not the registered 'mcp-server' system agent (an
/// operator has not registered the MCP server's agent, or the borrow is not
/// on the server's stamp).
pub const ABR02: &str = "ABR02";

/// `SGR02: ` as `42501` (migration 498): the token carries
/// `claims:revoke-signature`, but its client record holds no live grant of it
/// for the session's principal.
pub const REVOKE_SIGNATURE_GRANT_REFUSED: &str = "SGR02";

/// `AK02: ` as `42501` (migrations 161, 162, 163, 239): a `signing` (or
/// `identity-legacy`) agent key is attested state, changed only by the host's
/// identity registration or a maintenance session.
pub const AK02: &str = "AK02";
/// `AK03: ` as `42501` (migration 239): the key's agent is not the stamped
/// principal, and the database does not hold the caller to be an admin.
pub const AK03: &str = "AK03";

/// SQLSTATE `AID06` (migrations 161, 268, 276): the prompt history of an
/// agent is readable only by its operator and by an admin. The prompt-history
/// routes answer it as the not-found every other miss gets.
pub const PROMPT_HISTORY_REFUSED: &str = "AID06";

/// `LIC05: ` as `42501` (migration 365): the write would make a level-2
/// paragraph claim public, and the paper whose ingest created it has no
/// licence that permits republishing its text. Answered for every caller as
/// an authority refusal ([`Answer::Guard`]).
pub const PARAGRAPH_LICENCE_REFUSED: &str = "LIC05";

/// `DCR01: ` (migration 407, raised as `42501`): a `decomposes_to` edge would
/// attach above a claim that is the ROOT of its tree for some reader (no
/// in-force PUBLIC `decomposes_to` in-edge from a current PUBLIC claim; a
/// private parent does not count, even one the session can read), and the
/// session does not write that claim's group. Judged only when the edge is
/// written, moved or revived. Answered for every caller as
/// an authority refusal (`From<sqlx::Error>`; HTTP 403), with the database's
/// words (the ids are in DETAIL).
pub const DECOMPOSES_TO_ROOT_ATTACH_REFUSED: &str = "DCR01";

/// `AGS01: ` as `42501` (migration 370): once `agent_scope_arming` is armed,
/// an agent wrote through a door (claims, evidence, edges, labels, share or
/// publicize) for a group where it holds no live declared scope of that
/// action class (356's `agent_scopes`), or under another isolation level than
/// READ COMMITTED. Raised from triggers on every write path, so the REST and
/// MCP error mappings answer it (403, and a coded caller error), not a route.
pub const AGENT_SCOPE_REFUSED: &str = "AGS01";

/// `AUT02: ` as `42501` (migration 391): an application session inserted an
/// `AUTHORED` edge from an agent that is not its principal, an agent it
/// operates through a live binding, the target claim's own recorded author,
/// or a supersession's actor in the act that wrote the successor. Raised by a
/// trigger any edge INSERT can reach, so it is answered for every caller as an
/// authority refusal ([`Answer::Guard`]).
pub const AUTHORED_SOURCE_REFUSED: &str = "AUT02";

/// `CVF01: ` as `42501` (migration 433): `claim_versions` is frozen history,
/// and an application session inserted a row (possible only once a later
/// grant restores the INSERT privilege 433 revokes; until then the privilege
/// check refuses first). Raised by a trigger, so it is answered for every
/// caller as an authority refusal ([`Answer::Guard`]).
pub const CLAIM_VERSIONS_FROZEN: &str = "CVF01";

/// `EVS01: ` as `42501` (migration 477): a plaintext evidence row of the claim's
/// own group, inserted under, re-pointed to or re-owned under a sealed claim. Raised by a
/// trigger any evidence write can reach, and about the claim's state rather than
/// the caller's authority ([`Answer::Guard`]). MCP `update_with_evidence` answers
/// the same code before the row is written, and says how to give the evidence
/// without text.
pub const EVIDENCE_UNDER_SEAL_REFUSED: &str = "EVS01";

/// `EVS02: ` as `42501` (migration 477): an owner change of a sealed claim to a
/// group that holds a plaintext evidence row on it. Raised by a trigger, about
/// the claim's state rather than the caller's authority ([`Answer::Guard`]).
pub const SEALED_CLAIM_OWNER_REFUSED: &str = "EVS02";

/// `COR02: ` as `42501` (migration 438): a session inserted, re-labelled or
/// re-pointed a `CORROBORATED` edge that is not its own principal ->
/// claim in that spelling (or, unstamped, is not privileged). Raised by a
/// trigger any edge write can reach, so it is answered for every caller as an
/// authority refusal ([`Answer::Guard`]). `COR01` is the application's own
/// refusal of the name on the generic writers.
pub const CORROBORATED_SOURCE_REFUSED: &str = "COR02";

/// `LNK01: ` as `42501` (migration 482): a session inserted a link between two
/// public claims whose SOURCE claim belongs to a group it does not write (the
/// link would be that group's), or a workflow edit asked for one that is not
/// the plan's own order or nesting (migration 523's body of the plan link
/// definer). Raised by a trigger any edge INSERT can reach,
/// so it is answered for every caller as an authority refusal
/// ([`Answer::Guard`]); [`DbError::is_source_claim_link_refusal`] names it for
/// a batch writer that leaves out the one link and goes on.
pub const SOURCE_CLAIM_LINK_REFUSED: &str = "LNK01";

/// `PRV02: ` as `42501` (migration 547, `epigraph_claims_block_widening`): an
/// UPDATE would make a claim public that carries ciphertext. Raised by a trigger
/// any write of a claim can reach, and about the claim's state rather than the
/// caller's authority ([`Answer::Guard`]).
pub const SEALED_CLAIM_WIDENING_REFUSED: &str = "PRV02";

/// Whether an `LNK01` text is migration 523's about a protected plan: a live one
/// of the source claim's team, or of another team under the plan's name, runs
/// both claims, and the link is not an order or a nesting it already has (or it
/// is too large to tell). A step's removal leaves such a link
/// out and still reports every other `LNK01`.
#[must_use]
pub fn is_plan_order_text(message: &str) -> bool {
    message.starts_with(
        "LNK01: a live plan of the source claim's team, or of another team under this plan's \
         name, runs both claims, ",
    )
}

/// `WFO08: ` as `22023` (migrations 414, 435, 482 and 505): a workflow edit asked
/// the plan definers for a membership or a link they do not write (a claim
/// outside the plan, or a new link in a relationship not on 505's list, which
/// the text names with the accepted ones). The caller's payload to fix, so it
/// is answered as an input refusal ([`Answer::Guard`]);
/// [`DbError::is_plan_shape_refusal`] names it.
pub const PLAN_SHAPE_REFUSED: &str = "WFO08";

/// `AGS02: ` (migrations 356 and 370, SQLSTATE `55000`): the agent-scope
/// guard and maintenance verbs refuse a scope row (a human or role node as
/// the agent, a back-dated `valid_from`, a role attachment that is not live).
/// Reached only on a maintenance session; the operator CLI's `agent-scopes`
/// verbs answer it themselves ([`Answer::Route`]).
pub const AGENT_SCOPE_GUARD_REFUSED: &str = "AGS02";

/// `WEX01: ` (no SQLSTATE; raised by the repo layer, not by a migration):
/// `patch_edge` / `delete_edge` (HTTP and MCP) on a public `executes` edge
/// whose source is a PUBLIC workflow. Since migration 413 such an edge is no
/// longer world-owned, so row security alone would let whoever owns it
/// rewrite or retract a public plan's membership after that writer's
/// authority over the workflow has lapsed. A public plan's membership
/// changes only through `delete_step` / `add_step`, which check live
/// workflow authority. `EdgeRepository::update_valid_to_and_properties` and
/// `EdgeRepository::retract_by_id` (the one mutation path both transports
/// call) build it as `DbError::Refused` of kind authority: HTTP 403, MCP a
/// coded `INVALID_REQUEST` (`data.code` = `WEX01`). Nothing is written.
pub const PUBLIC_PLAN_EXECUTES_REFUSED: &str = "WEX01";

/// `WEX02: ` (no SQLSTATE; raised by the repo layer, not by a migration):
/// `patch_edge` / `delete_edge` (HTTP and MCP) on an `executes` edge of a
/// workflow that `WEX01` does not refuse outright (a group-private plan, or a
/// public plan whose step was restricted into a group), by a caller that is
/// not a live ADMIN of the WORKFLOW row's owner group (ruling a0d4b610): the
/// edge's own group decides nothing. Built where `WEX01` is, as
/// `DbError::Refused` of kind authority: HTTP 403, MCP a coded
/// `INVALID_REQUEST` (`data.code` = `WEX02`). Nothing is written.
pub const PLAN_EXECUTES_NEEDS_ADMIN: &str = "WEX02";

/// `WSE01: ` (no SQLSTATE; raised by the repo layer, not by a migration): the
/// generic `POST /api/v1/edges` asked to write an edge whose SOURCE is a
/// workflow (operator ruling 2026-12-07, option a). Since migration 413 such
/// an edge is owned by the source workflow's group, and every edge from a
/// workflow is written only through the workflow tools (`ingest_workflow`,
/// `add_step`, `link_hierarchical`, `link_alternative`), which check the
/// caller's authority over the workflow; the generic route checks none.
/// Built by [`crate::workflow_source_edge_refusal`] as `DbError::Refused` of
/// kind authority: HTTP 403 with this code. Nothing is written.
pub const WORKFLOW_SOURCE_EDGE_REFUSED: &str = "WSE01";

/// How a refusal carries its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// The message opens with `CODE: `. When `sqlstate` is set, the error's
    /// SQLSTATE must also be that one.
    Prefix { sqlstate: Option<&'static str> },
    /// The SQLSTATE is the code itself (a custom class).
    Sqlstate,
}

/// What a coded refusal becomes, and so what each transport answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// `DbError::MembershipRevoked`, for every caller (`From<sqlx::Error>`).
    /// HTTP 403, MCP `INVALID_REQUEST`.
    MembershipRevoked,
    /// `DbError::PersonalGroupNotOwned`, for every caller. HTTP 403, MCP
    /// `INVALID_REQUEST`.
    PersonalGroupNotOwned,
    /// `DbError::OperatorLinkRequired`, for every caller. HTTP 403, MCP
    /// `INVALID_REQUEST`.
    OperatorLinkRequired,
    /// `DbError::OperatorScopeRefused`, for every caller. HTTP 403, MCP
    /// `INVALID_REQUEST`.
    OperatorScopeRefused,
    /// `DbError::RoleHolderRequired`, for every caller. HTTP 403, MCP
    /// `INVALID_REQUEST`.
    RoleHolderRequired,
    /// `DbError::Refused` (state) with the text
    /// `errors::retracted_bba_rewrite_message` builds (only the row id is
    /// read from the database, from DETAIL), for every caller. HTTP 409, MCP
    /// the tool error.
    RetractedBbaRewrite,
    /// `DbError::Refused { kind, message }` with the database's text, made by
    /// the repo that calls the family's definer (`DbError::from_definer`);
    /// any other caller gets the ordinary conversion. HTTP by kind (input
    /// 400, authority 403, state 409), MCP the message as written.
    Refused(RefusalKind),
    /// `DbError::Refused { kind, message }` with the database's text, for
    /// every caller (`From<sqlx::Error>`): a guard trigger's refusal, which
    /// any statement that writes the guarded row can reach, so no one repo
    /// converts it. HTTP by kind (input 400, authority 403, state 409), MCP
    /// the message as written.
    Guard(RefusalKind),
    /// `DbError::NotFound` for the target the calling repo names, so the
    /// refusal reads as a missing row.
    NotFound,
    /// Stays a database error: the route or tool that calls the definer
    /// answers it itself (compare [`route_code`] with the code's constant).
    /// Anywhere else it is the redacted 500.
    Route,
    /// Stays a database error whose message the HTTP layer sends, answered by
    /// its SQLSTATE ([`CALLER_REFUSAL_CODES`], [`SUPERSEDE_REFUSAL_CODES`];
    /// [`caller_refusal_code`]). MCP sends the coded message.
    Disclosed,
}

impl Answer {
    /// The [`RefusalKind`] the answer is, when it is one: the typed denials
    /// are authority refusals, RT07 a state refusal, a site refusal its own
    /// kind. `None` for a not-found, a route's own answer, or a disclosed
    /// database error (answered by its SQLSTATE).
    #[must_use]
    pub const fn kind(self) -> Option<RefusalKind> {
        match self {
            Self::MembershipRevoked
            | Self::PersonalGroupNotOwned
            | Self::OperatorLinkRequired
            | Self::OperatorScopeRefused
            | Self::RoleHolderRequired => Some(RefusalKind::Authority),
            Self::RetractedBbaRewrite => Some(RefusalKind::State),
            Self::Refused(kind) | Self::Guard(kind) => Some(kind),
            Self::NotFound | Self::Route | Self::Disclosed => None,
        }
    }
}

/// One registered refusal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalCode {
    /// The code, e.g. `VIS03`.
    pub code: &'static str,
    /// How a raised refusal carries it.
    pub carrier: Carrier,
    /// What it becomes.
    pub answer: Answer,
}

const fn prefix(code: &'static str, answer: Answer) -> RefusalCode {
    RefusalCode {
        code,
        carrier: Carrier::Prefix { sqlstate: None },
        answer,
    }
}

const fn sqlstate(code: &'static str, answer: Answer) -> RefusalCode {
    RefusalCode {
        code,
        carrier: Carrier::Sqlstate,
        answer,
    }
}

const fn in_42501(code: &'static str, answer: Answer) -> RefusalCode {
    RefusalCode {
        code,
        carrier: Carrier::Prefix {
            sqlstate: Some("42501"),
        },
        answer,
    }
}

const AUTHORITY: Answer = Answer::Refused(RefusalKind::Authority);
const INPUT: Answer = Answer::Refused(RefusalKind::Input);
const STATE: Answer = Answer::Refused(RefusalKind::State);

/// Every code with an answer of its own. The two HTTP-disclosed lists below
/// are the rest of the registry ([`Answer::Disclosed`]).
#[rustfmt::skip]
pub const REGISTRY: &[RefusalCode] = &[
    // Migration 105: personal-group provisioning.
    sqlstate(PERSONAL_MEMBERSHIP_REVOKED, Answer::MembershipRevoked),
    sqlstate(PERSONAL_GROUP_NOT_OWNED, Answer::PersonalGroupNotOwned),
    // Migration 122: operator binding.
    sqlstate(OPERATOR_LINK_REQUIRED, Answer::OperatorLinkRequired),
    sqlstate(OPERATOR_SCOPE_REFUSED, Answer::OperatorScopeRefused),
    // Migration 166: a role's agent with no live holder of its own.
    sqlstate(ROLE_HOLDER_REQUIRED, Answer::RoleHolderRequired),
    // Migration 184, re-raised by 251 and 274: a
    // write to the key of a retracted BBA. Only as 42501.
    RefusalCode {
        code: "RT07",
        carrier: Carrier::Prefix { sqlstate: Some("42501") },
        answer: Answer::RetractedBbaRewrite,
    },
    // Migrations 206 and 209: claim visibility acts. VIS04 and VIS06: a
    // claim (or the default's row) changed under the act; nothing was
    // changed and a retry classifies the new state.
    prefix("VIS01", AUTHORITY), prefix("VIS02", AUTHORITY), prefix("VIS03", INPUT),
    prefix("VIS04", STATE), prefix("VIS05", AUTHORITY), prefix("VIS06", STATE),
    // Migration 207: the bug-report intake.
    prefix("BUG01", AUTHORITY), prefix("BUG02", AUTHORITY), prefix("BUG03", STATE),
    prefix("BUG04", INPUT), prefix("BUG05", INPUT), prefix("BUG06", AUTHORITY),
    prefix("BUG07", AUTHORITY), prefix("BUG08", STATE),
    // Migration 208: the authorship countersign.
    prefix("CSG01", AUTHORITY), prefix("CSG02", AUTHORITY),
    // Migration 263: person team groups and invitations. TGP08 reads as a
    // missing target.
    sqlstate("TGP01", AUTHORITY), sqlstate("TGP02", AUTHORITY), sqlstate("TGP03", INPUT),
    sqlstate("TGP04", STATE), sqlstate("TGP05", STATE), sqlstate("TGP06", STATE),
    sqlstate("TGP07", STATE), sqlstate("TGP08", Answer::NotFound), sqlstate("TGP09", INPUT),
    // Migration 310: the profile visibility setter.
    prefix("PVS01", AUTHORITY), prefix("PVS02", INPUT), prefix("PVS04", STATE),
    prefix("PVS05", AUTHORITY),
    // Migrations 124, 125 and 130: the passkey and elevation ceremonies and
    // admin acts, each answered by the route that calls the definer.
    sqlstate(ELV01, Answer::Route), sqlstate(ELV02, Answer::Route),
    sqlstate(ELV03, Answer::Route), sqlstate(ELV04, Answer::Route),
    sqlstate(ELV06, Answer::Route), sqlstate(ELV07, Answer::Route),
    sqlstate(ELV08, Answer::Route),
    // Migration 123: a custodial act's ended assignment.
    sqlstate(CUS04, Answer::Route),
    // The agent-key definers' refusals (migrations 161 to 163 and 239) and
    // the admin grant check (111, 112, 237, 252), all as 42501.
    in_42501(AK02, Answer::Route), in_42501(AK03, Answer::Route),
    in_42501(ADM02, Answer::Route),
    // Migration 439: the claims:admin borrow's recorder, answered by the MCP
    // borrow that calls it (`begin_claim_act`).
    RefusalCode {
        code: ABR01,
        carrier: Carrier::Prefix { sqlstate: Some("22004") },
        answer: Answer::Route,
    },
    in_42501(ABR02, Answer::Route),
    // Migration 498: the claim-signature revocation's grant check, answered
    // by its one route.
    in_42501(REVOKE_SIGNATURE_GRANT_REFUSED, Answer::Route),
    // Migrations 161, 268 and 276: the prompt history's reader.
    sqlstate(PROMPT_HISTORY_REFUSED, Answer::Route),
    // Migration 120's cascade-deferral definer, answered by the supersede
    // route and tool. Recognised by `epigraph_auth::claim_act::
    // is_cascade_deferral_refusal`, which takes a SQLSTATE and a message so
    // that `epigraph-auth` stays free of the database layer; listed here so
    // the registry knows every code a caller answers (the ratchet ties the
    // two: tests/refusal_code_matches_ratchet.rs).
    in_42501("CX03", Answer::Route),
    // No migration: the unseal route refuses to open a claim whose ledger rows
    // are too large to seal again in one request (409, nothing opened).
    // `epigraph-privatize` recognises the code in the server's answer (the
    // ratchet ties the two, as for CX03).
    prefix("SLP04", Answer::Route),
    // Migration 365: a level-2 paragraph claim of a paper whose licence does
    // not permit retention is not made public, by any statement (the
    // publicize act, a public ingest's record). Only as 42501.
    in_42501(PARAGRAPH_LICENCE_REFUSED, Answer::Guard(RefusalKind::Authority)),
    // Migration 407: a decomposes_to edge onto another group's root claim.
    // Converted for every caller by `From<sqlx::Error>` (the one code of
    // this table it answers by name), since any edge writer reaches it.
    prefix(DECOMPOSES_TO_ROOT_ATTACH_REFUSED, AUTHORITY),
    // Migration 377: `papers.source_digest` is set once. Answered by
    // `PaperRepository::set_source_digest_if_null`, whose guarded UPDATE
    // never meets it unless another writer moves the column.
    sqlstate("PSD01", STATE),
    // Migration 370: the declared agent scope arm of the write doors, as
    // 42501, answered by the REST and MCP error mappings (any write path can
    // reach it).
    in_42501(AGENT_SCOPE_REFUSED, Answer::Route),
    // Migration 391: an AUTHORED edge from an agent the session does not
    // write as, by any statement. Only as 42501.
    in_42501(AUTHORED_SOURCE_REFUSED, Answer::Guard(RefusalKind::Authority)),
    // Migration 433: an INSERT into the frozen `claim_versions`, by any
    // statement. Only as 42501.
    in_42501(CLAIM_VERSIONS_FROZEN, Answer::Guard(RefusalKind::Authority)),
    // Migration 477: evidence of the claim's own group under a sealed claim.
    // Only as 42501.
    in_42501(EVIDENCE_UNDER_SEAL_REFUSED, Answer::Guard(RefusalKind::State)),
    // Migration 477: a sealed claim moved to a group that holds plaintext on it.
    // Only as 42501.
    in_42501(SEALED_CLAIM_OWNER_REFUSED, Answer::Guard(RefusalKind::State)),
    // Migration 547 (restating 238): a sealed claim is not made public.
    in_42501(SEALED_CLAIM_WIDENING_REFUSED, Answer::Guard(RefusalKind::State)),
    // Migration 438: the same for a CORROBORATED edge. Only as 42501.
    in_42501(CORROBORATED_SOURCE_REFUSED, Answer::Guard(RefusalKind::Authority)),
    // Migration 482: a link from a public claim of a group the session does
    // not write, by any statement. Only as 42501.
    in_42501(SOURCE_CLAIM_LINK_REFUSED, Answer::Guard(RefusalKind::Authority)),
    // Migrations 414, 435, 482 and 505: what the plan definers do not write. Only
    // as 22023.
    RefusalCode {
        code: PLAN_SHAPE_REFUSED,
        carrier: Carrier::Prefix { sqlstate: Some("22023") },
        answer: Answer::Guard(RefusalKind::Input),
    },
    // Migrations 356 and 370: the agent-scope guard's refusal, answered by
    // the operator CLI that calls the maintenance verbs (`agent-scopes`).
    prefix(AGENT_SCOPE_GUARD_REFUSED, Answer::Route),
    // Migration 371: the agent identity link verbs and their table's guard
    // (AIL09, reached by no application session).
    prefix("AIL01", AUTHORITY), prefix("AIL02", INPUT), prefix("AIL03", INPUT),
    prefix("AIL04", INPUT), prefix("AIL05", INPUT), prefix("AIL06", STATE),
    prefix("AIL07", INPUT), prefix("AIL08", STATE), prefix("AIL09", STATE),
    // Migration 413's guard, raised by the repo layer (no database body
    // raises it): the generic edge patch / retraction of a PUBLIC plan's
    // `executes` edge. An authority refusal on both transports.
    prefix(PUBLIC_PLAN_EXECUTES_REFUSED, AUTHORITY),
    // The generic edge route's refusal of a workflow source (ruling
    // 2026-12-07, option a), raised by the repo layer: an authority refusal.
    prefix(WORKFLOW_SOURCE_EDGE_REFUSED, AUTHORITY),
    // Migration 417: the candidate-state guard on claims and edges (backlog
    // d24e7189), a trigger any write of the row can reach. CND01 an insert
    // already decided, CND02 a decision's stamp written by hand, CND03 a
    // decision on a row that is not a candidate, CND04 a decision with no
    // principal, CND05 a rejection without a reason.
    prefix("CND01", Answer::Guard(RefusalKind::Input)),
    prefix("CND02", Answer::Guard(RefusalKind::Input)),
    prefix("CND03", Answer::Guard(RefusalKind::State)),
    prefix("CND04", Answer::Guard(RefusalKind::Authority)),
    prefix("CND05", Answer::Guard(RefusalKind::Input)),
    // Migration 422: the promoted hypothesis's BBA move. BPB04, a moved row
    // that would collide with one `research_validity` already holds, is a
    // state refusal answered by `MassFunctionRepository::promote_hypothesis_bbas`
    // (its family's one caller); BPB01 to BPB03 stay database errors.
    prefix("BPB04", STATE),
    // Migration 471: resolution claims. RSV01 to RSV05 are answered by
    // `ResolutionRepository`, the definers' one caller. The rest are raised by
    // triggers on `claims` and `challenges`, which any caller can reach.
    prefix("RSV01", AUTHORITY), prefix("RSV02", AUTHORITY), prefix("RSV03", STATE),
    prefix("RSV04", STATE), prefix("RSV05", AUTHORITY),
    in_42501("RSV06", Answer::Guard(RefusalKind::Authority)),
    in_42501("RSV07", Answer::Guard(RefusalKind::Authority)),
    prefix("RSV08", Answer::Guard(RefusalKind::State)),
    prefix("RSV09", Answer::Guard(RefusalKind::State)),
    // Migration 476: an author record changed while a publicize or a share ran.
    // Nothing was changed; a retry reads the new state. Its other codes are a
    // maintenance session's.
    RefusalCode {
        code: "AGM12",
        carrier: Carrier::Prefix { sqlstate: Some("40001") },
        answer: Answer::Guard(RefusalKind::State),
    },
];

/// A family of codes one definer (or one migration's definers) raises, and
/// the repo that calls it converts ([`Answer::Refused`], [`Answer::NotFound`]).
/// A repo converts only its own family, so a code of another family reached
/// through its statement stays the ordinary conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `VISnn`, migrations 206 and 209: claim visibility acts.
    Vis,
    /// `PVSnn`, migration 310: the profile visibility setter.
    Pvs,
    /// `CSGnn`, migration 208: the authorship countersign.
    Csg,
    /// `BUGnn`, migration 207: the bug-report intake.
    Bug,
    /// `TGPnn`, migration 263: person team groups and invitations.
    Tgp,
    /// `PSDnn`, migration 377: the set-once `papers.source_digest`.
    Psd,
    /// `AILnn`, migration 371: the agent identity links.
    Ail,
    /// `BPBnn`, migration 422: the promoted hypothesis's BBA move.
    Bpb,
    /// `RSVnn`, migration 471: resolution claims.
    Resolution,
}

impl Family {
    const fn letters(self) -> &'static str {
        match self {
            Self::Vis => "VIS",
            Self::Pvs => "PVS",
            Self::Csg => "CSG",
            Self::Bug => "BUG",
            Self::Tgp => "TGP",
            Self::Psd => "PSD",
            Self::Ail => "AIL",
            Self::Bpb => "BPB",
            Self::Resolution => "RSV",
        }
    }

    /// `true` when `code` is this family's: its letters, then digits only.
    #[must_use]
    pub fn holds(self, code: &str) -> bool {
        code.strip_prefix(self.letters())
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }
}

/// The code `message` opens with, `"CODE: ..."`.
pub(crate) fn message_code(message: &str) -> Option<&str> {
    message.split_once(": ").map(|(code, _)| code)
}

/// The registered refusal a database error carries: its custom SQLSTATE when
/// that is a registered code, else the code its message opens with when that
/// is registered as a prefix (under the SQLSTATE the entry names, if any),
/// else a code of the two HTTP-disclosed lists.
#[must_use]
pub fn lookup(db: &(dyn sqlx::error::DatabaseError + 'static)) -> Option<RefusalCode> {
    let sqlstate = db.code();
    let sqlstate = sqlstate.as_deref();
    if let Some(found) = REGISTRY
        .iter()
        .find(|c| c.carrier == Carrier::Sqlstate && Some(c.code) == sqlstate)
    {
        return Some(*found);
    }
    let code = message_code(db.message())?;
    REGISTRY
        .iter()
        .find(|c| match c.carrier {
            Carrier::Prefix { sqlstate: want } => {
                c.code == code && want.is_none_or(|w| Some(w) == sqlstate)
            }
            Carrier::Sqlstate => false,
        })
        .copied()
        .or_else(|| caller_refusal_code(db.message()).map(|c| prefix(c, Answer::Disclosed)))
}

/// The registered refusal a message opens with, for a code carried by its
/// prefix under any SQLSTATE (no driver error at hand).
#[must_use]
pub fn lookup_message(message: &str) -> Option<RefusalCode> {
    let code = message_code(message)?;
    REGISTRY
        .iter()
        .find(|c| c.code == code && c.carrier == (Carrier::Prefix { sqlstate: None }))
        .copied()
        .or_else(|| caller_refusal_code(message).map(|c| prefix(c, Answer::Disclosed)))
}

/// The registered refusal of `family` a database error carries ([`lookup`],
/// kept to that family): what a repo that calls the family's definer
/// converts.
#[must_use]
pub fn lookup_in(
    db: &(dyn sqlx::error::DatabaseError + 'static),
    family: Family,
) -> Option<RefusalCode> {
    lookup(db).filter(|c| family.holds(c.code))
}

/// The route-answered code ([`Answer::Route`]) a definer raised, read from a
/// `DbError::QueryFailed`'s driver error: what a route compares with
/// [`ELV04`] and the like to choose its own answer.
#[must_use]
pub fn route_code(e: &DbError) -> Option<&'static str> {
    let DbError::QueryFailed { source } = e else {
        return None;
    };
    lookup(source.as_database_error()?)
        .filter(|c| c.answer == Answer::Route)
        .map(|c| c.code)
}

/// The guard trigger's code ([`Answer::Guard`]) a `DbError` carries, whether
/// the repo converted the driver error (`DbError::Refused`) or kept it
/// (`DbError::QueryFailed`). A guard refuses a state of the rows, so the same
/// statement is refused again: a job that meets one stops instead of retrying.
#[must_use]
pub fn guard_code(e: &DbError) -> Option<&'static str> {
    let is_guard = |c: &RefusalCode| matches!(c.answer, Answer::Guard(_));
    match e {
        DbError::QueryFailed { source } => lookup(source.as_database_error()?).filter(is_guard),
        DbError::Refused { message, .. } => {
            let code = message_code(message)?;
            REGISTRY
                .iter()
                .find(|c| c.code == code && is_guard(c))
                .copied()
        }
        _ => None,
    }
    .map(|c| c.code)
}

/// Every refusal code migration 176 introduced, and the ones migration 359
/// added when it restated the `*_require_tenancy` bodies.
#[rustfmt::skip]
pub const CALLER_REFUSAL_CODES: &[&str] = &[
    // epigraph_admin_act_args (130): an admin act's kind and arguments.
    "AAR01", "AAR02", "AAR03", "AAR04", "AAR05", "AAR06",
    "AAR07", "AAR08", "AAR09", "AAR10", "AAR11",
    // epigraph_propose_admin_act (130): passkey.register names the proposer.
    "AAR12",
    // epigraph_owner_immutable_guard (115), epigraph_writer_owner_guard (114).
    "TEN01", "TEN02",
    // 108, 109 and 164's guards on groups and group_memberships.
    "GRM01", "GRM02", "GRM03", "GRM04", "GRM05", "GRM06",
    // epigraph_no_public_sealed (081).
    "PRV01",
    // epigraph_agents_refuse_registered_system_key (148).
    "AGK01",
    // Migration 359, the *_require_tenancy trigger bodies (216's text). Each
    // message names a table and the fix; row ids are in DETAIL.
    // epigraph_claims_require_tenancy: an undeclared INSERT INTO claims (23502).
    "TEN03",
    // epigraph_derived_require_tenancy: a claim_id that names no claim (23503,
    // answered as the caller's input refusal), and an undeclared row with
    // claim_id NULL (23502).
    "TEN04", "TEN05",
    // epigraph_root_require_tenancy: an undeclared INSERT into a root (23502).
    "TEN06",
    // Migration 450, the edges triggers. Neither message names an id.
    // epigraph_edges_record_declaration: a declaration that needs a third
    // owning group (23514). epigraph_edges_declared_guard: an UPDATE that
    // would widen a declared edge (42501).
    "TEN07", "TEN08",
    // Migration 470, epigraph_edges_declared_guard: a re-point whose new
    // endpoints leave no room for the edge's declared groups (23514). The
    // message names no id.
    "TEN09",
    // The same function: an UPDATE naming a group that is neither declared for
    // the edge nor an endpoint's (23514). The message names no id.
    "TEN10",
    // Migration 544. epigraph_edges_no_widening: an application session's
    // UPDATE that would make a private edge public (42501).
    // epigraph_edges_tenancy: an INSERT of an edge stated private, between
    // public ends, that names no owning group (23514). Neither names an id.
    "TEN11", "TEN12",
];

/// The supersede architecture's caller-reachable refusal codes (SPEC section
/// 7.2), each reviewed for what its message discloses (row ids go in DETAIL).
/// The SQLSTATE of each is the class its HTTP answer follows: `42501` -> 403,
/// `55000` -> 409.
#[rustfmt::skip]
pub const SUPERSEDE_REFUSAL_CODES: &[&str] = &[
    // Migration 446: a non-privileged session changes or clears the retirement
    // record of an already retired claim (42501), or a statement leaves a
    // record on a claim that is current after it (55000). Each names only the
    // claim the statement itself wrote.
    "SR02", "SR04",
    // Migration 194 (H10): delete a retracted BBA outside the purge definer.
    "SR09",
];

/// The code `message` opens with, `"CODE: ..."`, when `list` names it.
fn listed_code(message: &str, list: &'static [&'static str]) -> Option<&'static str> {
    let (code, _) = message.split_once(": ")?;
    list.iter().copied().find(|c| *c == code)
}

/// The [`CALLER_REFUSAL_CODES`] or [`SUPERSEDE_REFUSAL_CODES`] entry `message`
/// opens with (`"GRM05: ..."` gives `Some("GRM05")`), or `None`.
#[must_use]
pub fn caller_refusal_code(message: &str) -> Option<&'static str> {
    listed_code(message, CALLER_REFUSAL_CODES)
        .or_else(|| listed_code(message, SUPERSEDE_REFUSAL_CODES))
}

/// The [`SUPERSEDE_REFUSAL_CODES`] entry `message` opens with, or `None`.
#[must_use]
pub fn supersede_refusal_code(message: &str) -> Option<&'static str> {
    listed_code(message, SUPERSEDE_REFUSAL_CODES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::fake_db::error;

    fn db(code: &'static str, message: &str) -> Option<RefusalCode> {
        let e = error(code, message);
        lookup(e.as_database_error().expect("a database error"))
    }

    #[test]
    fn each_code_is_registered_once_and_never_in_a_disclosed_list() {
        let mut seen = std::collections::BTreeSet::new();
        for c in REGISTRY {
            assert!(seen.insert(c.code), "{} registered twice", c.code);
            assert!(!CALLER_REFUSAL_CODES.contains(&c.code), "{}", c.code);
            assert!(!SUPERSEDE_REFUSAL_CODES.contains(&c.code), "{}", c.code);
            // The HTTP arm that sends a QueryFailed message stays exactly the
            // two reviewed lists: a registry code never widens it.
            assert_eq!(
                caller_refusal_code(&format!("{}: x", c.code)),
                None,
                "{}",
                c.code
            );
        }
    }

    #[test]
    fn a_sqlstate_code_is_read_from_the_sqlstate_and_a_prefix_code_from_the_message() {
        let tgp = db("TGP04", "TGP04: x").expect("TGP04");
        assert_eq!(
            (tgp.code, tgp.answer),
            ("TGP04", Answer::Refused(RefusalKind::State))
        );
        // A SQLSTATE-carried code is not recognised by its message alone.
        assert_eq!(db("P0001", "TGP04: x"), None);
        assert_eq!(db("P0001", "ELV04: x"), None);
        // A prefix code under any SQLSTATE, but only as `CODE: ` at the start.
        for state in ["42501", "22023", "P0001"] {
            assert_eq!(
                db(state, "VIS03: x").map(|c| c.answer),
                Some(Answer::Refused(RefusalKind::Input))
            );
        }
        for message in [
            "VIS03 x",
            "VIS03:x",
            "x VIS03: x",
            "vis03: x",
            "VIS07: x",
            "PVS03: x",
        ] {
            assert_eq!(db("42501", message), None, "{message:?}");
        }
        // RT07 only as 42501.
        assert_eq!(
            db("42501", "RT07: m").map(|c| c.answer),
            Some(Answer::RetractedBbaRewrite)
        );
        assert_eq!(db("P0001", "RT07: m"), None);
        // The custom SQLSTATE wins over the message.
        assert_eq!(db("OPL02", "VIS01: x").map(|c| c.code), Some("OPL02"));
        // The reviewed lists are part of the one lookup.
        assert_eq!(
            db("42501", "GRM05: x").map(|c| (c.code, c.answer)),
            Some(("GRM05", Answer::Disclosed))
        );
        assert_eq!(
            db("55000", "SR09: x").map(|c| (c.code, c.answer)),
            Some(("SR09", Answer::Disclosed))
        );
        assert_eq!(
            lookup_message("BUG05: x").map(|c| c.answer),
            Some(Answer::Refused(RefusalKind::Input))
        );
        assert_eq!(lookup_message("RT07: m"), None, "RT07 needs its SQLSTATE");
        assert_eq!(
            lookup_message("OPL01: x"),
            None,
            "OPL01 is carried by its SQLSTATE"
        );
    }

    #[test]
    fn a_guard_code_is_read_from_either_form_of_the_error() {
        for code in [
            EVIDENCE_UNDER_SEAL_REFUSED,
            SEALED_CLAIM_OWNER_REFUSED,
            SEALED_CLAIM_WIDENING_REFUSED,
        ] {
            let message = format!("{code}: x");
            let kept = DbError::QueryFailed {
                source: error("42501", &message),
            };
            assert_eq!(guard_code(&kept), Some(code));
            assert_eq!(guard_code(&error("42501", &message).into()), Some(code));
        }
        let refused = |message: &str| DbError::Refused {
            kind: RefusalKind::State,
            message: message.to_string(),
        };
        assert_eq!(guard_code(&refused("the pair already holds one")), None);
        assert_eq!(guard_code(&refused("VIS04: x")), None, "not a guard's");
        for (state, message) in [("40P01", "deadlock detected"), ("55000", "EVS02: x")] {
            let e = DbError::QueryFailed {
                source: error(state, message),
            };
            assert_eq!(guard_code(&e), None, "{state} {message}");
        }
    }

    #[test]
    fn a_family_holds_only_its_own_codes() {
        assert!(Family::Vis.holds("VIS01") && Family::Tgp.holds("TGP08"));
        for (family, code) in [
            (Family::Vis, "PVS01"),
            (Family::Bug, "BUG"),
            (Family::Bug, "BUGGY"),
            (Family::Csg, "CSG0x"),
        ] {
            assert!(!family.holds(code), "{family:?} {code}");
        }
        let e = error("P0001", "PVS01: x");
        let db = e.as_database_error().expect("db");
        assert_eq!(lookup_in(db, Family::Pvs).map(|c| c.code), Some("PVS01"));
        assert_eq!(lookup_in(db, Family::Vis), None);
    }

    #[test]
    fn a_route_code_is_a_registered_route_answer_on_a_query_failure() {
        let q = |code, message| DbError::QueryFailed {
            source: error(code, message),
        };
        assert_eq!(route_code(&q("ELV04", "ELV04: x")), Some(ELV04));
        assert_eq!(route_code(&q("CUS04", "x")), Some(CUS04));
        // Registered, but not a route's; or not registered.
        assert_eq!(route_code(&q("TGP01", "TGP01: x")), None);
        assert_eq!(route_code(&q("ELV05", "x")), None);
        assert_eq!(route_code(&q("22004", "x")), None);
        // Only a QueryFailed carries the driver's SQLSTATE.
        assert_eq!(route_code(&DbError::from(error("RVK01", "x"))), None);
    }

    /// The agent-key, admin-grant, prompt-history and cascade-deferral codes
    /// a route answers itself: each only as its definer raises it.
    #[test]
    fn the_route_answered_key_grant_history_and_deferral_codes() {
        let q = |code, message| DbError::QueryFailed {
            source: error(code, message),
        };
        assert_eq!(route_code(&q("42501", "AK02: x")), Some(AK02));
        assert_eq!(route_code(&q("42501", "AK03: x")), Some(AK03));
        assert_eq!(route_code(&q("42501", "ADM02: x")), Some(ADM02));
        assert_eq!(
            route_code(&q("42501", "SGR02: x")),
            Some(REVOKE_SIGNATURE_GRANT_REFUSED)
        );
        assert_eq!(route_code(&q("42501", "CX03: x")), Some("CX03"));
        assert_eq!(
            route_code(&q("AID06", "AID06: x")),
            Some(PROMPT_HISTORY_REFUSED)
        );
        for (state, message) in [
            // Not 42501: another refusal that happens to open the same way.
            ("P0001", "AK02: x"),
            ("55000", "ADM02: x"),
            ("P0001", "CX03: x"),
            // The code is the SQLSTATE, not the text.
            ("42501", "AID06: x"),
            // Not at the start, or not followed by ": ".
            ("42501", "permission denied: AK02: x"),
            ("42501", "AK02 x"),
            // A plain role-privilege refusal.
            (
                "42501",
                "permission denied for function epigraph_agent_key_rotate",
            ),
        ] {
            assert_eq!(route_code(&q(state, message)), None, "{state} {message:?}");
        }
    }

    #[test]
    fn each_answer_has_the_kind_its_transports_answer_by() {
        assert_eq!(
            Answer::OperatorScopeRefused.kind(),
            Some(RefusalKind::Authority)
        );
        assert_eq!(Answer::RetractedBbaRewrite.kind(), Some(RefusalKind::State));
        assert_eq!(
            Answer::Refused(RefusalKind::Input).kind(),
            Some(RefusalKind::Input)
        );
        for a in [Answer::NotFound, Answer::Route, Answer::Disclosed] {
            assert_eq!(a.kind(), None, "{a:?}");
        }
    }

    #[test]
    fn only_a_listed_code_at_the_start_is_recognised() {
        assert_eq!(caller_refusal_code("GRM05: the roster"), Some("GRM05"));
        assert_eq!(caller_refusal_code("AGK01: agents: x"), Some("AGK01"));
        for other in [
            // An older code no one reviewed for the HTTP body.
            "FA07: duplicate x is bound",
            "CR04: x is not a resolution status",
            // Listed, but not at the start, or not followed by ": ".
            "x GRM05: the roster",
            "GRM05 the roster",
            "GRM05:the roster",
            "grm05: the roster",
            "",
        ] {
            assert_eq!(caller_refusal_code(other), None, "{other:?}");
        }
    }

    #[test]
    fn a_supersede_code_is_recognised_by_both_and_kept_out_of_176s_list() {
        assert_eq!(caller_refusal_code("SR09: a retracted x"), Some("SR09"));
        assert_eq!(supersede_refusal_code("SR09: a retracted x"), Some("SR09"));
        assert!(!CALLER_REFUSAL_CODES.contains(&"SR09"));
        // Migration 446's two.
        assert_eq!(caller_refusal_code("SR02: claim x"), Some("SR02"));
        assert_eq!(caller_refusal_code("SR04: claim x"), Some("SR04"));
        // A 176 code is a caller code but not a supersede code.
        assert_eq!(supersede_refusal_code("GRM05: the roster"), None);
        for other in [
            "SR99: unlisted",
            "SR10: not yet raised",
            "x SR09: y",
            "SR09 y",
            "sr09: y",
        ] {
            assert_eq!(caller_refusal_code(other), None, "{other:?}");
            assert_eq!(supersede_refusal_code(other), None, "{other:?}");
        }
    }

    #[test]
    fn the_source_digest_refusal_is_a_state_refusal_of_its_own_family() {
        let psd = db("PSD01", "PSD01: x").expect("PSD01");
        assert_eq!(psd.answer, Answer::Refused(RefusalKind::State));
        assert!(Family::Psd.holds("PSD01"));
        assert!(!Family::Tgp.holds("PSD01"));
        // Carried by its SQLSTATE only.
        assert_eq!(db("P0001", "PSD01: x"), None);
    }
}
