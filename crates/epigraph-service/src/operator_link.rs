//! The stdio startup's operator link (migration 107): record, once, that a
//! process's signer agent is operated by the operator it was started with.
//!
//! Moved here from the MCP crate (backlog ac09c8d7, a step of 93e01896) with
//! the refusal text the operator CLI's `link` command mirrors, so neither
//! front end reaches the other for it. The MCP server's startup calls
//! [`self_link`] on its [`Ctx`] (which the MCP server derefs to) and logs the
//! [`SelfLink`] it returns under its own target, so the startup log reads as it
//! did before the move.
//!
//! # Trust basis
//!
//! The env var (`EPIGRAPH_OPERATOR_ID`) DECLARES the operator; the DSN
//! AUTHORIZES the link. `epigraph_link_operator` is EXECUTE-able by
//! `epigraph_maintenance` (and superusers) only. Under operator decision D9 a
//! request-serving process (every per-agent stdio process included) holds only
//! an `epigraph_app` DSN, where that call fails with `42501`. So the link is
//! recorded OUT OF BAND, by the host, on a maintenance connection, BEFORE the
//! process starts: `epigraph-operator link --agent-model <m>
//! --agent-system-prompt-hash <h> --operator <human> --apply` (or `--agent
//! <id>`). [`self_link`] then reads the ACTOR record first and, when it already
//! names the declared operator, returns without calling the link function at
//! all, so a correctly declared agent on an app DSN is never stranded. Only
//! when no such live link exists does it call the link function, which records
//! it on a maintenance DSN and, on an app DSN, fails with `42501`:
//! [`self_link`] returns that error, naming the command above, and the caller
//! treats it as FATAL: a declared operator the process cannot record is never
//! silently dropped.

use epigraph_db::{AgentRepository, OperatorLinkOutcome};
use uuid::Uuid;

use crate::Ctx;

/// The startup refusal text for a failed [`self_link`], naming the cause an
/// operator can act on.
///
/// `epigraph_link_operator` resolves the operator's personal group through
/// migration 105's `epigraph_ensure_personal_group` (107 section 3), so two of
/// its refusals are that definer's: `RVK01` (the OPERATOR's own membership of
/// its own group is only revoked) and `RVK02` (the group under the operator's
/// personal did_key is not the operator's own). Both are deliberate refusals,
/// not faults, and each gets its own text. So does migration 149's link guard
/// (the signer is the agent of an allowlisted HTTP OAuth client, which a link
/// would make stdio-only). Everything else keeps the EXECUTE-grant hint,
/// because on a stdio host the usual cause is an `epigraph_app` DSN (`42501`).
pub fn link_refusal_text(agent: Uuid, operator: Uuid, e: &epigraph_db::DbError) -> String {
    link_refusal_text_for(agent, operator, None, e)
}

/// The stable fragment of migration 149's link-guard message
/// (`epigraph_operator_links_refuse_allowlisted_agent`); the guard's SQLSTATE
/// (55000) is shared with other link refusals, so the text decides.
const ALLOWLIST_LINK_REFUSAL: &str = "on the author-binding allowlist";

/// [`link_refusal_text`] for a process that knows its LLM identity
/// (`--agent-model` + prompt hash): the printed fix then names that identity
/// (`epigraph-operator link --agent-model <m> --agent-system-prompt-hash <h>`),
/// which also records the agent's LLM provenance properties, where the
/// `--agent <id>` form would link a row an app DSN could not annotate (review
/// C5).
pub fn link_refusal_text_for(
    agent: Uuid,
    operator: Uuid,
    llm: Option<(&str, &str)>,
    e: &epigraph_db::DbError,
) -> String {
    let fix = match llm {
        Some((model, hash)) => format!(
            "`epigraph-operator link --agent-model {model} --agent-system-prompt-hash {hash} \
             --operator {operator} --apply`"
        ),
        None => format!("`epigraph-operator link --agent {agent} --operator {operator} --apply`"),
    };
    match e {
        epigraph_db::DbError::MembershipRevoked { message } => format!(
            "refused to record agent {agent} as operated by {operator}: the operator's OWN \
             membership of its personal group is REVOKED (migration 105, RVK01), and agents are \
             not linked into a group its owner was revoked from. Restoring that membership is an \
             operator action. Database: {message}"
        ),
        epigraph_db::DbError::PersonalGroupNotOwned { message } => format!(
            "refused to record agent {agent} as operated by {operator}: the group carrying the \
             operator's personal did_key is not the operator's own (migration 105, RVK02: a \
             squatted key). An operator must inspect and remove the squatting group. \
             Database: {message}"
        ),
        allowlisted if allowlisted.to_string().contains(ALLOWLIST_LINK_REFUSAL) => format!(
            "refused to record agent {agent} as operated by {operator}: this signer agent is \
             also the agent of an OAuth client on the author-binding allowlist (migration 149), \
             and a link would make it stdio-only, ending that client's HTTP access. Revoke the \
             allowance first (`epigraph-operator revoke-author-binding-client --client <id> \
             --reason <text> --apply`), or run this stdio process under a different key. \
             Database: {allowlisted}"
        ),
        other => format!(
            "could not record agent {agent} as operated by {operator} \
             (epigraph_link_operator is EXECUTE-able by epigraph_maintenance only; on an \
             epigraph_app DSN the host records the link on a maintenance connection BEFORE \
             starting this process: {fix} with EPIGRAPH_OPERATOR_MAINTENANCE_DSN set): {other}"
        ),
    }
}

/// What [`self_link`] found or recorded.
#[derive(Debug, Clone)]
pub struct SelfLink {
    /// This process's signer agent.
    pub agent: Uuid,
    /// The link's state, as `epigraph_link_operator` reported it, or as
    /// synthesised from the already-recorded acting link.
    pub outcome: OperatorLinkOutcome,
    /// `true` when an acting link to the declared operator was already
    /// recorded (out of band, on a maintenance connection) and the link
    /// function was NOT called.
    pub already_recorded: bool,
}

impl SelfLink {
    /// What the outcome means for this process ([`LinkStatus::of`]).
    #[must_use]
    pub fn status(&self) -> LinkStatus {
        LinkStatus::of(&self.outcome)
    }
}

/// Record `operator` as the operator of `ctx`'s own signer agent. Resolves
/// (and on first boot creates) the signer agent first.
///
/// A revoked link is REPORTED, not repaired: the membership stays revoked, and
/// [`SelfLink::status`] says so; the process then authors into its own
/// personal group. Logging the outcome is the caller's: the MCP server logs it
/// under its own target, which its default log filter keeps.
///
/// # Errors
/// The agent could not be resolved, or `epigraph_link_operator` refused, most
/// importantly `42501 permission denied` on an `epigraph_app` DSN, and 105's
/// `RVK01` / `RVK02` on the operator's own personal group
/// ([`link_refusal_text`]). The caller exits on any error: a declared operator
/// that cannot be recorded must be loud.
pub async fn self_link(ctx: &Ctx, operator: Uuid) -> Result<SelfLink, String> {
    let agent = ctx
        .agent_id()
        .await
        .map_err(|e| format!("could not resolve this process's signer agent: {e:?}"))?;
    let mut conn =
        ctx.pool.acquire().await.map_err(|e| {
            format!("could not acquire a connection to record the operator link: {e}")
        })?;
    // A live link the host already recorded on a maintenance connection (D9:
    // this process may hold only an app DSN, where the link function is 42501).
    // Read through the SAME actor read the authoring path uses; a link to a
    // DIFFERENT operator is not accepted here and falls through to the link
    // call, which refuses it by name.
    if let Some(outcome) = recorded_live_link(&mut conn, agent, operator).await? {
        return Ok(SelfLink {
            agent,
            outcome,
            already_recorded: true,
        });
    }
    let outcome = AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .map_err(|e| {
            let llm = ctx
                .llm_identity
                .as_ref()
                .map(|(m, h)| (m.as_str(), h.as_str()));
            link_refusal_text_for(agent, operator, llm, &e)
        })?;
    Ok(SelfLink {
        agent,
        outcome,
        already_recorded: false,
    })
}

/// The outcome of an ACTING link to `operator` that is already recorded for
/// `agent`, or `None`. Read with `epigraph_operator_actor`, which an
/// `epigraph_app` session may call, so it answers on the DSN a D9 process holds.
/// An acting link is, by that read's definition, not retired, with a live
/// writer/admin membership in the operator's own group, so the synthesised
/// outcome reports exactly that and claims nothing was created.
///
/// # Errors
/// The read fails (fail closed: a process that cannot ask does not start).
async fn recorded_live_link(
    conn: &mut sqlx::PgConnection,
    agent: Uuid,
    operator: Uuid,
) -> Result<Option<OperatorLinkOutcome>, String> {
    let actor = AgentRepository::operator_actor(conn, agent)
        .await
        .map_err(|e| {
            format!(
                "could not read whether agent {agent} already acts for operator {operator} \
                 (is migration 107 applied?): {e}"
            )
        })?;
    Ok(actor
        .filter(|link| link.operator_id == operator)
        .map(|link| OperatorLinkOutcome {
            operator_group_id: link.operator_group_id,
            group_created: false,
            membership_created: false,
            membership_live: true,
            edge_created: false,
            link_live: true,
            link_retired: false,
        }))
}

/// What a [`self_link`] outcome means for this process, as the startup log
/// states it.
///
/// Keyed on [`OperatorLinkOutcome::link_live`] — the answer of the same
/// `epigraph_operator_actor` read the authoring and ownership paths use — and NOT
/// on `membership_live`. A live membership is necessary, not sufficient: with
/// its role changed to `reader` the membership is live and the link is not,
/// and logging "authors into the operator's group" then would be false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStatus {
    /// The link is live: this agent authors into the operator's group.
    Live,
    /// The agent's link record is RETIRED (migration 107 section 7) and is never
    /// promoted to an acting link.
    Retired,
    /// The agent's membership was revoked and deliberately not restored.
    Revoked,
    /// The membership is live but the link is not (its role is no longer
    /// `writer`/`admin`).
    NotLive,
}

impl LinkStatus {
    /// Classify one outcome. Pure, so every arm is unit-testable.
    #[must_use]
    pub fn of(outcome: &OperatorLinkOutcome) -> Self {
        if outcome.link_live {
            Self::Live
        } else if outcome.link_retired {
            Self::Retired
        } else if !outcome.membership_live {
            Self::Revoked
        } else {
            Self::NotLive
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LinkStatus;
    use epigraph_db::OperatorLinkOutcome;
    use uuid::Uuid;

    fn outcome(membership_live: bool, link_live: bool) -> OperatorLinkOutcome {
        OperatorLinkOutcome {
            operator_group_id: Uuid::nil(),
            group_created: false,
            membership_created: false,
            membership_live,
            edge_created: false,
            link_live,
            link_retired: false,
        }
    }

    #[test]
    fn a_retired_link_is_reported_as_retired_not_revoked() {
        let retired = OperatorLinkOutcome {
            link_retired: true,
            ..outcome(false, false)
        };
        assert_eq!(LinkStatus::of(&retired), LinkStatus::Retired);
    }

    #[test]
    fn a_live_membership_that_is_not_a_live_link_is_not_reported_as_live() {
        // The review's probe: role set to 'reader', then re-link. The
        // membership is live, the link is not, and the log must say so.
        assert_eq!(LinkStatus::of(&outcome(true, false)), LinkStatus::NotLive);
        assert_eq!(LinkStatus::of(&outcome(true, true)), LinkStatus::Live);
        assert_eq!(LinkStatus::of(&outcome(false, false)), LinkStatus::Revoked);
    }

    #[test]
    fn the_personal_group_refusals_name_their_cause_not_the_grant() {
        let (a, o) = (Uuid::new_v4(), Uuid::new_v4());
        let revoked = super::link_refusal_text(
            a,
            o,
            &epigraph_db::DbError::MembershipRevoked {
                message: "m".into(),
            },
        );
        assert!(
            revoked.contains("RVK01") && !revoked.contains("EXECUTE-able"),
            "{revoked}"
        );
        let squat = super::link_refusal_text(
            a,
            o,
            &epigraph_db::DbError::PersonalGroupNotOwned {
                message: "m".into(),
            },
        );
        assert!(
            squat.contains("RVK02") && !squat.contains("EXECUTE-able"),
            "{squat}"
        );
        let other = super::link_refusal_text(
            a,
            o,
            &epigraph_db::DbError::QueryFailed {
                source: sqlx::Error::RowNotFound,
            },
        );
        assert!(other.contains("EXECUTE-able"), "{other}");
        assert!(other.contains(&format!("--agent {a}")), "{other}");
        // Review C5: an LLM identity is told the form that records its
        // provenance, not the bare `--agent <id>` one.
        let llm = super::link_refusal_text_for(
            a,
            o,
            Some(("model-m", "abcd")),
            &epigraph_db::DbError::QueryFailed {
                source: sqlx::Error::RowNotFound,
            },
        );
        assert!(
            llm.contains("--agent-model model-m --agent-system-prompt-hash abcd")
                && !llm.contains(&format!("--agent {a}")),
            "{llm}"
        );
    }

    /// Migration 149's link guard refuses to link the agent of an allowlisted
    /// OAuth client (a link would make it stdio-only). A stdio process on such
    /// a signer is told THAT, and the remedy, not the EXECUTE-grant hint.
    #[test]
    fn an_allowlisted_signers_link_refusal_names_the_allowlist_not_the_grant() {
        let (a, o) = (Uuid::new_v4(), Uuid::new_v4());
        let text = super::link_refusal_text(
            a,
            o,
            &epigraph_db::DbError::QueryFailed {
                source: sqlx::Error::Protocol(format!(
                    "agent {a} is the agent of OAuth client c, which is on the author-binding \
                     allowlist; a linked agent is stdio-only"
                )),
            },
        );
        assert!(
            text.contains("revoke-author-binding-client") && !text.contains("EXECUTE-able"),
            "{text}"
        );
    }
}
