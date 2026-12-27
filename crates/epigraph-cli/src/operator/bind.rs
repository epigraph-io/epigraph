//! `link`: record a LIVE operator link for one agent, on the maintenance DSN
//! (migration 107's `epigraph_link_operator`), so the agent is BOUND to a human
//! operator (migration 122) and its claims are admitted once the database is
//! armed.
//!
//! # Why this command exists
//!
//! Under operator decision D9 a request-serving process holds only an
//! `epigraph_app` DSN, and `epigraph_link_operator` is EXECUTE-able by the
//! maintenance role only, so a stdio agent can no longer record its own link at
//! startup (it gets 42501). The host records it here, BEFORE it starts the
//! agent; the agent's startup then finds the live link and starts without
//! calling the link function (`epigraph_service::operator_link::self_link`).
//!
//! # Naming the agent
//!
//! * `--agent <uuid>`: an existing agent.
//! * `--agent-model <m> --agent-system-prompt-hash <h>`: the identity a stdio
//!   `epigraph-mcp` derives from the same pair
//!   (`epigraph_crypto::keypair_from_llm_agent_prehashed`). A host can therefore
//!   link a fleet agent before its first start: if no agent carries that public
//!   key yet, this creates it exactly as `epigraph-mcp` would (display name
//!   `mcp-agent`, then the LLM provenance properties), so the process adopts
//!   the same row. A changed prompt file is a changed hash, i.e. a NEW agent
//!   that needs its own link: run this at every spawn, it is idempotent.
//! * `--identity-pubkey <hex>`: a KEYED identity (agent identity lineage design
//!   D1), which cannot be recomputed from (model, prompt hash) without the
//!   host's secret, named by its identity PUBLIC key. The agent must already
//!   exist: the host's registration creates it (with its signing key, which
//!   `epigraph-mcp` refuses to start without), so this never creates one.
//!
//! # Refusals of its own, before anything is written
//!
//! * the OPERATOR must be a human operator (`epigraph_is_human_operator`,
//!   migration 122 arm (a)): a live link to anything else would not bind the
//!   agent to a human at all;
//! * the AGENT must hold no un-revoked OAuth client: an agent with any operator
//!   link is refused a token and a viewer over HTTP (operated agents are
//!   stdio-only, migration 107), so linking an HTTP principal would silently
//!   cut it off. That is an operator decision, not something a link command
//!   decides by side effect.
//!
//! Every other refusal is the link function's (a self-link, a second operator,
//! a two-hop chain, a shared-signer fingerprint, 105's RVK01/RVK02), reported
//! with its own text. A dry run (the default) runs the whole thing, agent
//! creation included, in one transaction and rolls it back.
//!
//! # Writer rows in another human's groups (review SEC-9)
//!
//! A link makes the agent write only where its operator writes (migration
//! 122 section 1b), but a `writer`/`admin` row the agent ALREADY holds in a
//! group the operator does not write survives the link, and lets it write
//! evidence, edges and beliefs there. Every such row (other than the agent's
//! own personal group) is printed as a `FOREIGN-WRITE` line with its role, and
//! `--revoke-foreign-writes` revokes them in the same transaction as the link,
//! through the guard every other removal uses
//! (`GroupMembershipRepository::revoke_member_unless_last_admin_conn`): a
//! group's last admin row is KEPT and reported (in a personal group for good:
//! no command gives it another admin), the group is marked for re-keying, and
//! one `security_events` row names what was revoked and kept.
//! Not a refusal: any application session can enrol an unlinked agent as a
//! writer in its own group, so refusing on these rows would let any session
//! strand a new agent.

use anyhow::{bail, Context};
use chrono::Utc;
use epigraph_db::{
    AgentRepository, GroupMembershipRepository, OperatorLinkOutcome, RevokeOutcome,
    SecurityEventRepository, SecurityEventRow,
};
use sqlx::PgConnection;
use uuid::Uuid;

/// How the agent is named on the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentSpec {
    /// An existing agent id.
    Id(Uuid),
    /// A stdio `epigraph-mcp` identity: `(model, lowercase-hex BLAKE3 hash)`.
    Llm { model: String, prompt_hash: String },
    /// A registered identity, by its identity public key (design D1).
    IdentityPubkey([u8; 32]),
}

impl AgentSpec {
    /// Build from the four optional flags, refusing every combination but
    /// exactly one naming.
    ///
    /// # Errors
    /// None or several namings; a model without a hash (or the reverse); an
    /// empty model; a hash that is not 64 lowercase hex characters (what
    /// `blake3::Hash::to_hex` renders, and so what `epigraph-mcp` seeds with);
    /// an identity public key that is not 64 hex characters.
    pub fn from_flags(
        agent: Option<Uuid>,
        model: Option<String>,
        prompt_hash: Option<String>,
        identity_pubkey: Option<String>,
    ) -> anyhow::Result<Self> {
        if let Some(key) = identity_pubkey {
            if agent.is_some() || model.is_some() || prompt_hash.is_some() {
                bail!(
                    "name the agent ONE way: --identity-pubkey alone, or --agent <uuid>, or \
                     --agent-model together with --agent-system-prompt-hash"
                );
            }
            let key = key.trim();
            let mut bytes = [0u8; 32];
            if key.len() != 64 || hex::decode_to_slice(key, &mut bytes).is_err() {
                bail!("--identity-pubkey must be the agent's 32-byte identity public key as 64 hex characters");
            }
            return Ok(Self::IdentityPubkey(bytes));
        }
        match (agent, model, prompt_hash) {
            (Some(id), None, None) => Ok(Self::Id(id)),
            (None, Some(model), Some(prompt_hash)) => {
                if model.trim().is_empty() {
                    bail!("--agent-model is empty");
                }
                if prompt_hash.len() != 64
                    || !prompt_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    bail!(
                        "--agent-system-prompt-hash must be the 64-character lowercase-hex \
                         BLAKE3 hash epigraph-mcp seeds its identity with"
                    );
                }
                Ok(Self::Llm {
                    model: model.trim().to_string(),
                    prompt_hash,
                })
            }
            (None, None, None) => bail!(
                "name the agent: --agent <uuid>, --agent-model with --agent-system-prompt-hash, \
                 or --identity-pubkey"
            ),
            _ => bail!(
                "name the agent ONE way: --agent <uuid>, or --agent-model together with \
                 --agent-system-prompt-hash"
            ),
        }
    }

    /// The agent's public key (`agents.public_key`): for an unkeyed LLM
    /// identity, the key a stdio `epigraph-mcp` derives and signs with; for a
    /// keyed identity, its identity key (which signs nothing).
    #[must_use]
    pub fn public_key(&self) -> Option<[u8; 32]> {
        match self {
            Self::Id(_) => None,
            Self::IdentityPubkey(key) => Some(*key),
            Self::Llm { model, prompt_hash } => Some(
                epigraph_crypto::keypair_from_llm_agent_prehashed(model, prompt_hash).public_key(),
            ),
        }
    }
}

/// What `link` did (or, in a dry run, would have done).
#[derive(Debug)]
pub struct BindOutcome {
    pub agent: Uuid,
    /// The agent row was created by this run (an LLM identity seen for the
    /// first time).
    pub agent_created: bool,
    pub link: OperatorLinkOutcome,
    /// Groups (other than the agent's own personal group) in which the agent
    /// holds a live writer/admin row and the operator does not write.
    pub foreign_writes: Vec<ForeignWrite>,
}

/// One live writer/admin row in a group the operator does not write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignWrite {
    pub group: Uuid,
    /// The group is somebody else's personal group.
    pub personal: bool,
    pub role: String,
    pub state: ForeignState,
}

/// What became of a [`ForeignWrite`] row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForeignState {
    /// Not asked to revoke it.
    Kept,
    /// Revoked in this transaction (rolled back in a dry run).
    Revoked,
    /// Kept although asked: it is the group's last admin row.
    LastAdmin,
}

impl ForeignWrite {
    /// The operator-facing `FOREIGN-WRITE` line.
    #[must_use]
    pub fn describe(&self, agent: Uuid, apply: bool) -> String {
        let state = match (self.state, apply) {
            (ForeignState::Revoked, true) => "REVOKED",
            (ForeignState::Revoked, false) => "WOULD BE REVOKED",
            (ForeignState::Kept, _) => "KEPT (pass --revoke-foreign-writes to revoke it)",
            // The team-group verbs add no admin to a personal group and change
            // no role in it (migration 235), so there is nothing to advise.
            (ForeignState::LastAdmin, _) if self.personal => {
                "KEPT (the group's last admin, never revoked here; no command makes a member of a \
                 personal group its admin, so the row stays)"
            }
            (ForeignState::LastAdmin, _) => {
                "KEPT (the group's last admin, never revoked here; make another member an admin \
                 first, then re-run)"
            }
        };
        format!(
            "FOREIGN-WRITE\tagent={agent}\tgroup={}\ta writer/admin row in a group its operator \
             does not write: {state}\trole={}",
            self.group, self.role
        )
    }
}

/// The groups, other than `agent`'s own personal group, in which `agent` holds
/// a live writer/admin row that `operator` does not write: migration 122's
/// `foreign_write_authority` predicate, the one the legacy tie skips on. Every
/// row reads [`ForeignState::Kept`]; [`revoke_foreign_writes`] changes that.
///
/// # Errors
/// A failed read.
pub async fn foreign_writes(
    conn: &mut PgConnection,
    agent: Uuid,
    operator: Uuid,
) -> anyhow::Result<Vec<ForeignWrite>> {
    let rows: Vec<(Uuid, bool, String)> = sqlx::query_as(
        "SELECT m.group_id, g.kind = 'personal', m.role::text \
           FROM group_memberships m JOIN groups g ON g.id = m.group_id \
          WHERE m.agent_id = $1 AND m.revoked_at IS NULL AND m.role IN ('writer', 'admin') \
            AND NOT (g.kind = 'personal' AND g.created_by_agent_id = $1) \
            AND NOT public.epigraph_operator_writes_group($2, m.group_id) \
          ORDER BY m.group_id",
    )
    .bind(agent)
    .bind(operator)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(group, personal, role)| ForeignWrite {
            group,
            personal,
            role,
            state: ForeignState::Kept,
        })
        .collect())
}

/// Revoke `rows` of `agent` in the caller's transaction, each through the
/// last-admin guard, and set each row's state. Writes ONE audit row when
/// anything was revoked. The guard takes the operator-link advisory lock
/// before any row lock, as the link and allow definers do, so the lock order
/// is the same whichever ran first in this transaction.
///
/// # Errors
/// A failed statement; the caller's transaction is then unusable.
pub async fn revoke_foreign_writes(
    conn: &mut PgConnection,
    command: &str,
    agent: Uuid,
    operator: Uuid,
    rows: &mut [ForeignWrite],
) -> anyhow::Result<()> {
    for row in rows.iter_mut() {
        row.state = match GroupMembershipRepository::revoke_member_unless_last_admin_conn(
            &mut *conn, row.group, agent,
        )
        .await
        .with_context(|| format!("revoking agent {agent}'s row in group {}", row.group))?
        {
            RevokeOutcome::Revoked => ForeignState::Revoked,
            RevokeOutcome::LastAdmin => ForeignState::LastAdmin,
            RevokeOutcome::NotAMember => bail!(
                "agent {agent}'s row in group {} ended while this command ran; nothing was \
                 changed, re-run it",
                row.group
            ),
        };
    }
    let listed = |state: ForeignState| -> Vec<serde_json::Value> {
        rows.iter()
            .filter(|r| r.state == state)
            .map(|r| serde_json::json!({ "group_id": r.group, "role": r.role }))
            .collect()
    };
    let revoked = listed(ForeignState::Revoked);
    if revoked.is_empty() {
        return Ok(());
    }
    let session_user: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *conn)
        .await?;
    let by = super::client_scope::Operator::of_this_process(session_user);
    let (client_addr, application_name) =
        SecurityEventRepository::connection_origin_conn(&mut *conn)
            .await
            .context("reading the connection's origin")?;
    let event = SecurityEventRow {
        id: Uuid::new_v4(),
        event_type: "operator.foreign_writes_revoked".to_string(),
        agent_id: Some(agent),
        success: Some(true),
        details: serde_json::json!({
            "tool": "epigraph-operator",
            "command": command,
            "operator": {
                "session_user": by.session_user,
                "os_user": by.os_user,
                "os_user_source": "environment (SUDO_USER, USER, LOGNAME): advisory, \
                                   settable by the caller",
                "process_uid": by.process_uid,
                "process_user": by.process_user,
                "login_uid": by.login_uid,
                "login_user": by.login_user,
                "client_addr": client_addr,
                "application_name": application_name,
            },
            "agent_id": agent,
            "operator_agent_id": operator,
            "revoked": revoked,
            "kept_last_admin": listed(ForeignState::LastAdmin),
        }),
        ip_address: client_addr,
        user_agent: None,
        correlation_id: None,
        created_at: Utc::now(),
    };
    SecurityEventRepository::log_conn(&mut *conn, &event)
        .await
        .context("writing the audit row")?;
    Ok(())
}

/// Resolve (and, for a first-seen LLM identity, create) the agent, on `conn`.
async fn resolve_agent(conn: &mut PgConnection, spec: &AgentSpec) -> anyhow::Result<(Uuid, bool)> {
    match spec {
        AgentSpec::Id(id) => {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)")
                    .bind(id)
                    .fetch_one(&mut *conn)
                    .await?;
            if !exists {
                bail!("agent {id} does not exist");
            }
            Ok((*id, false))
        }
        AgentSpec::IdentityPubkey(key) => {
            match AgentRepository::get_by_public_key(&mut *conn, key).await? {
                Some(a) => Ok((a.id.as_uuid(), false)),
                None => bail!(
                    "no agent has the identity public key {}: a keyed identity is created by the \
                     host's registration (with its signing key), never by this command; register \
                     it first",
                    hex::encode(key)
                ),
            }
        }
        AgentSpec::Llm { .. } => {
            let key = spec.public_key().expect("an LLM spec has a key");
            if let Some(a) = AgentRepository::get_by_public_key(&mut *conn, &key).await? {
                return Ok((a.id.as_uuid(), false));
            }
            // The row `EpiGraphMcpFull::agent_id` created on first boot when
            // `--agent-model` was a signer. Its key is derived from public
            // inputs, so it is stored as `seed-derived`: an identifier, whose
            // key `public_key_if_signer` refuses (backlog bfc2eff8;
            // epigraph-mcp now refuses to sign with it).
            let agent = epigraph_core::Agent::new(key, Some("mcp-agent".to_string()));
            let created = AgentRepository::create_seed_derived_conn(&mut *conn, &agent)
                .await
                .context("creating the agent row for this LLM identity")?;
            Ok((created.id.as_uuid(), true))
        }
    }
}

/// The two refusals this command adds (see the module doc). Read-only.
///
/// # Errors
/// A refusal, or a failed read.
async fn refuse(conn: &mut PgConnection, agent: Uuid, operator: Uuid) -> anyhow::Result<()> {
    let human: bool = sqlx::query_scalar("SELECT public.epigraph_is_human_operator($1)")
        .bind(operator)
        .fetch_one(&mut *conn)
        .await
        .context("asking whether the operator is a human operator (is migration 122 applied?)")?;
    if !human {
        bail!(
            "operator {operator} is not a human operator: a human operator needs BOTH a live \
             row in the human_operators registry and an active human OAuth client (register \
             one with `epigraph-operator register-human-operator --agent <id> --client <its human \
             OAuth client id> --reason <text> --apply`). A live \
             link to it would not bind agent {agent} to a human; refusing."
        );
    }
    let clients: Vec<(String, String)> = sqlx::query_as(
        "SELECT client_type::text, status::text FROM oauth_clients \
          WHERE agent_id = $1 AND status <> 'revoked' ORDER BY created_at",
    )
    .bind(agent)
    .fetch_all(&mut *conn)
    .await?;
    if !clients.is_empty() {
        bail!(
            "agent {agent} is the principal of {} un-revoked OAuth client(s) ({:?}). An agent with \
             any operator link is refused a token and a viewer over HTTP (operated agents are \
             stdio-only, migration 107), so linking it would cut its HTTP access off. Decide that \
             first (docs/tenancy.md, \"Operator binding\"); refusing.",
            clients.len(),
            clients
        );
    }
    Ok(())
}

/// Resolve the agent, apply the refusals, and record the live link, in ONE
/// transaction that is committed under `apply` and rolled back otherwise. Under
/// `apply` a newly created LLM agent then gets its provenance properties
/// (best effort, as `epigraph-mcp` does it).
///
/// # Errors
/// A refusal (this module's or the link function's), or a failed statement.
pub async fn run(
    pool: &sqlx::PgPool,
    conn: &mut PgConnection,
    spec: &AgentSpec,
    operator: Uuid,
    revoke_foreign: bool,
    apply: bool,
) -> anyhow::Result<BindOutcome> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let (agent, agent_created) = resolve_agent(&mut tx, spec).await?;
    refuse(&mut tx, agent, operator).await?;
    let mut foreign = foreign_writes(&mut tx, agent, operator).await?;
    if revoke_foreign {
        revoke_foreign_writes(&mut tx, "link", agent, operator, &mut foreign).await?;
    }
    let link = AgentRepository::link_operator(&mut tx, agent, operator)
        .await
        .map_err(|e| anyhow::anyhow!("{}", super::link::refusal_text(operator, &e)))?;
    if apply {
        tx.commit().await?;
        // Recorded whether this run created the row or found it: a process on
        // an app DSN may have created the row itself and been unable to record
        // the properties (review C5). The properties derive from the same
        // (model, hash) pair as the key, and the write merges, so re-recording
        // is idempotent.
        if let AgentSpec::Llm { model, prompt_hash } = spec {
            if let Err(e) =
                AgentRepository::set_llm_properties(pool, agent, model, prompt_hash).await
            {
                eprintln!(
                    "warning: agent {agent} is linked, but its LLM provenance properties were \
                     not recorded: {e}"
                );
            }
        }
    } else {
        tx.rollback().await?;
    }
    Ok(BindOutcome {
        agent,
        agent_created,
        link,
        foreign_writes: foreign,
    })
}

/// One `FOREIGN-WRITE` line per group in [`BindOutcome::foreign_writes`].
#[must_use]
pub fn describe_foreign(o: &BindOutcome, apply: bool) -> Vec<String> {
    o.foreign_writes
        .iter()
        .map(|w| w.describe(o.agent, apply))
        .collect()
}

/// One line for the operator. A link that is not LIVE after the call (the
/// agent's link is retired, or its membership was revoked and is never revived)
/// is reported as NOT BOUND BY A LIVE LINK, which the binary treats as a failure.
#[must_use]
pub fn describe(o: &BindOutcome, operator: Uuid, apply: bool) -> String {
    let verb = if apply { "" } else { "WOULD BE " };
    let created = if o.agent_created {
        " (agent created for this identity)"
    } else {
        ""
    };
    if o.link.link_live {
        format!(
            "{verb}LINKED-LIVE\tagent={}\toperator={operator}\toperator_group={}\t\
             membership_created={}{created}",
            o.agent, o.link.operator_group_id, o.link.membership_created
        )
    } else if o.link.link_retired {
        format!(
            "NOT-LIVE\tagent={}\toperator={operator}\tthe agent's link is RETIRED, and a retired \
             identity is never promoted; this agent cannot write once binding is armed",
            o.agent
        )
    } else {
        format!(
            "NOT-LIVE\tagent={}\toperator={operator}\tthe agent's membership in the operator's \
             group is revoked or not writer/admin, and it is never revived here",
            o.agent
        )
    }
}

#[cfg(test)]
mod tests {
    use super::AgentSpec;
    use uuid::Uuid;

    #[test]
    fn exactly_one_naming_is_accepted() {
        let id = Uuid::new_v4();
        let h = "ab".repeat(32);
        assert_eq!(
            AgentSpec::from_flags(Some(id), None, None, None).unwrap(),
            AgentSpec::Id(id)
        );
        assert!(matches!(
            AgentSpec::from_flags(None, Some(" m ".into()), Some(h.clone()), None).unwrap(),
            AgentSpec::Llm { ref model, .. } if model == "m"
        ));
        for (a, m, p) in [
            (None, None, None),
            (Some(id), Some("m".to_string()), Some(h.clone())),
            (None, Some("m".to_string()), None),
            (None, None, Some(h.clone())),
            (None, Some(" ".to_string()), Some(h.clone())),
            (None, Some("m".to_string()), Some("AB".repeat(32))),
            (None, Some("m".to_string()), Some("ab".repeat(31))),
        ] {
            assert!(
                AgentSpec::from_flags(a, m.clone(), p.clone(), None).is_err(),
                "{a:?} {m:?} {p:?} must be refused"
            );
        }
    }

    #[test]
    fn an_llm_identity_derives_the_key_epigraph_mcp_signs_with() {
        let h = "cd".repeat(32);
        let spec =
            AgentSpec::from_flags(None, Some("model-x".into()), Some(h.clone()), None).unwrap();
        assert_eq!(
            spec.public_key().unwrap(),
            epigraph_crypto::keypair_from_llm_agent_prehashed("model-x", &h).public_key()
        );
    }

    /// `--identity-pubkey` names the agent alone: it parses to the exact key,
    /// and is refused with any other naming or when it is not 32 hex bytes.
    #[test]
    fn an_identity_pubkey_names_the_agent_alone() {
        let key = "5d".repeat(32);
        let spec = AgentSpec::from_flags(None, None, None, Some(format!(" {key}\n"))).unwrap();
        assert_eq!(spec, AgentSpec::IdentityPubkey([0x5d; 32]));
        assert_eq!(spec.public_key(), Some([0x5d; 32]));
        let id = Uuid::new_v4();
        let h = "ab".repeat(32);
        for (a, m, p, k) in [
            (Some(id), None, None, Some(key.clone())),
            (
                None,
                Some("m".to_string()),
                Some(h.clone()),
                Some(key.clone()),
            ),
            (None, None, Some(h.clone()), Some(key.clone())),
            (None, None, None, Some("5d".repeat(31))),
            (None, None, None, Some("zz".repeat(32))),
        ] {
            assert!(
                AgentSpec::from_flags(a, m.clone(), p.clone(), k.clone()).is_err(),
                "{a:?} {m:?} {p:?} {k:?} must be refused"
            );
        }
    }
}
