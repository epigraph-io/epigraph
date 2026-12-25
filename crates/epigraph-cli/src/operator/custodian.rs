//! `grant-role` / `end-role-assignment` / `list-role-assignments`: the
//! platform roles of migration 123's catalog (`role:platform-custodian`,
//! `role:auditor`, and any non-elevating role migration 165's
//! `define-group-role` adds), held by registered humans through timestamped
//! assignments.
//!
//! Every write goes through 123's maintenance-only definers
//! (`epigraph_grant_role`, `epigraph_end_role_assignment`), whose table
//! triggers enforce the rules (CUS01 agents never hold a role, CUS02
//! append-only, CUS03 the grantor rule) and write one `platform.` audit row
//! per change. This module runs each call in one transaction, committed under
//! `--apply` and rolled back otherwise (its audit row and its OCCUPIES
//! projection with it), so a dry run prints exactly what the definer did.
//!
//! The window is always explicit: a grant names `--valid-to` or says
//! `--open-ended`, never neither. `valid_from` is now unless given, and never in
//! the past (the table refuses a back-dated grant).
//!
//! # `custodial-supersede`: the custodian's edit of the platform corpus
//!
//! The one write path for a claim the platform owns (the world-owned legacy
//! corpus, whose authors are retired or unbound identities by construction):
//! on the maintenance DSN, in ONE transaction, the supersede act
//! (`ClaimRepository::supersede_act_conn`: retire, restate in the inherited
//! owner group with the custodian as the successor's author (ownership P3:
//! the writer is the author), the `supersedes` edge, and the actor's
//! `AUTHORED` edge on the successor), a `supersede` deferral of the administrative cascade
//! (`epigraph_engine::admin_cascade::record_deferral`, migration 120's
//! `epigraph_record_cascade_deferral`, naming the actor), and
//! `epigraph_record_custodial_act` against a NAMED live custodian assignment
//! of a NAMED human actor (CUS04 otherwise, which rolls the act back). So no
//! revision lands unrecorded and no record names an authority that did not
//! hold. It replaces the hand-run SQL sequence the operator-binding runbook
//! carried for this.
//!
//! The cascade is the one every supersede owes (SPEC section 3.1): the edge
//! migration (strengthening edges follow the successor; `contradicts` /
//! `refutes` stay, and so does `executes` when the old claim is not public),
//! the belief re-derivation downstream of it, and its audit rows. It runs from
//! the deferral, in `replay_deferred_cascades` (`admin_cascade::replay_deferred`
//! -> `apply_after_supersede`), the same path a request-serving process's
//! deferred supersede takes, so it is never run twice and never skipped. The
//! act does NOT migrate the edges itself: the cascade's later steps key on the
//! edges its own migration moves, and an act that had already moved them would
//! leave the cascade nothing to act on. The deferral passes 120's privileged
//! arm (the maintenance session is a member of `epigraph_maintenance`), which
//! attributes it to the named actor; the act record names the deferral
//! (`cascade_deferral_event_id`).
//!
//! Once the act has committed (`--apply` only), the successor is embedded,
//! best-effort, on the same maintenance session through its bypass viewer
//! (`store_embedding_if_unsealed`, as `unmark_duplicate` re-embeds a restored
//! claim): the retirement nulled the predecessor's vector, so without it the
//! live claim is invisible to recall until a backfill runs (backlog 5fd3e2b4).
//! With no embedder configured, or a provider failure, the report says
//! `embedded: false` and the backfill fills it later; the act stands.
//!
//! # `--act`: executing a confirmed admin act (migration 130)
//!
//! Once the acting custodian holds a live passkey (the grantor of a grant;
//! any live custodian, for an end, which names no actor; the actor of a
//! supersede), the database refuses the write without a CONFIRMED admin act
//! (`ELV10`): proposed while elevated, confirmed by that person's passkey over
//! the act's exact args. `--act <id>` names it. The verb recomputes the act's
//! canonical args and digest from ITS OWN FLAGS (`epigraph_db::admin_act`) and
//! refuses before writing when the act is not that act (another kind, not
//! confirmed, executed already, expired, other args, another actor): exit 1,
//! nothing written. The database then recomputes the args from the write
//! itself and consumes the act inside it, so the act is spent exactly when the
//! write commits (a dry run rolls the consumption back with the write).

use chrono::{DateTime, Utc};
use epigraph_db::visibility::Viewer;
use epigraph_db::{admin_act, AdminActRepository, RoleAssignmentRepository, RoleAssignmentRow};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

/// The shape of a catalog key (123's `platform_roles_key_shape`). Which keys
/// EXIST is the catalog's answer, read by [`catalog_roles`] on the connection:
/// 123 seeds two, and migration 165's `define-group-role` adds more at runtime.
#[must_use]
pub fn is_role_key(role: &str) -> bool {
    let Some(rest) = role.strip_prefix("role:") else {
        return false;
    };
    let mut chars = rest.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Every key in the role catalog, sorted.
///
/// # Errors
/// The read failed.
pub async fn catalog_roles(conn: &mut PgConnection) -> anyhow::Result<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT key FROM public.platform_roles ORDER BY key")
            .fetch_all(&mut *conn)
            .await?,
    )
}

/// The validated window of a grant: `valid_to` `None` is open-ended, and
/// only an explicit `--open-ended` produces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub valid_from: Option<DateTime<Utc>>,
    pub valid_to: Option<DateTime<Utc>>,
}

impl Window {
    /// Exactly one of `valid_to` / `open_ended`, and a role key of the
    /// catalog's shape (whether the catalog holds it is [`grant`]'s check, on
    /// the connection).
    ///
    /// # Errors
    /// Neither or both window flags; a `valid_to` not after `valid_from` (or
    /// not in the future); a role that is not a `role:<key>`.
    pub fn from_flags(
        role: &str,
        valid_from: Option<DateTime<Utc>>,
        valid_to: Option<DateTime<Utc>>,
        open_ended: bool,
    ) -> anyhow::Result<Self> {
        if !is_role_key(role) {
            anyhow::bail!("--role {role} is not a platform role key (role:<lowercase-key>)");
        }
        match (valid_to, open_ended) {
            (None, false) => anyhow::bail!(
                "name the end of the assignment: --valid-to <RFC3339>, or --open-ended to grant \
                 it with no end (it is then ended only by end-role-assignment)"
            ),
            (Some(_), true) => anyhow::bail!("--valid-to and --open-ended are exclusive"),
            (Some(to), false) => {
                let from = valid_from.unwrap_or_else(Utc::now);
                if to <= from {
                    anyhow::bail!(
                        "--valid-to {to} is not after the start of the assignment {from}"
                    );
                }
            }
            (None, true) => {}
        }
        Ok(Self {
            valid_from,
            valid_to,
        })
    }
}

/// Why admin act `act` cannot authorize a write of `kind` whose args are
/// `args`, on the authority of `actor` (`None`: the write names no actor), or
/// `None` when the act, read on the maintenance connection, can. The early,
/// explained refusal (module docs); the database decides again in the write.
///
/// # Errors
/// The read failed.
pub async fn act_refusal(
    conn: &mut PgConnection,
    act: Uuid,
    kind: &str,
    args: &serde_json::Value,
    actor: Option<Uuid>,
) -> anyhow::Result<Option<String>> {
    Ok(match AdminActRepository::get(conn, act).await? {
        None => Some(format!("no admin act {act}")),
        Some(row) => row.refusal_for(kind, args, actor, Utc::now()),
    })
}

/// The canonical args of the `role.grant` act these grant flags execute.
#[must_use]
pub fn grant_act_args(role: &str, holder: Uuid, window: Window, reason: &str) -> serde_json::Value {
    admin_act::role_grant_args(role, holder, window.valid_from, window.valid_to, reason)
}

/// The canonical args of the `role.end` act these end flags execute.
#[must_use]
pub fn end_act_args(assignment: Uuid, reason: &str) -> serde_json::Value {
    admin_act::role_end_args(assignment, reason)
}

/// Grant `role` to `holder` in one transaction (committed under `apply`),
/// on the confirmed admin act `act` when given (its proposer is `granted_by`,
/// which is then required). Returns the assignment as written.
///
/// # Errors
/// The role is not in the catalog; the table's guards refused it (CUS01 a
/// holder that is not a registered human, CUS02 a back-dated start, CUS03 the
/// grantor rule, ELV10 a grantor
/// holding a passkey with no act, ELV08 / ELV09 an act that does not
/// authorize this grant), or a statement failed.
#[allow(clippy::too_many_arguments)]
pub async fn grant(
    conn: &mut PgConnection,
    role: &str,
    holder: Uuid,
    window: Window,
    granted_by: Option<Uuid>,
    reason: &str,
    act: Option<Uuid>,
    apply: bool,
) -> anyhow::Result<RoleAssignmentRow> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let catalog = catalog_roles(&mut tx).await?;
    if !catalog.iter().any(|k| k == role) {
        anyhow::bail!("--role {role} is not a platform role; the catalog holds {catalog:?}");
    }
    let id = match act {
        None => {
            RoleAssignmentRepository::grant(
                &mut tx,
                role,
                holder,
                window.valid_from,
                window.valid_to,
                granted_by,
                reason,
            )
            .await?
        }
        Some(act) => {
            let Some(granted_by) = granted_by else {
                anyhow::bail!(
                    "a grant on a confirmed act names its grantor: --granted-by <the act's \
                     proposer>"
                );
            };
            RoleAssignmentRepository::grant_on_act(
                &mut tx,
                role,
                holder,
                window.valid_from,
                window.valid_to,
                granted_by,
                reason,
                act,
            )
            .await?
        }
    };
    let row = RoleAssignmentRepository::get(&mut tx, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("assignment {id} not readable after its grant"))?;
    if apply {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(row)
}

/// End `assignment` now, in one transaction (committed under `apply`), on
/// the confirmed admin act `act` when given. Returns whether this call ended
/// it and the row as it stands.
///
/// # Errors
/// The assignment does not exist, the table's guard refused it (ELV10 an end
/// with no act while a live custodian holds a passkey, ELV08 / ELV09 an act
/// that does not authorize this end), or a statement failed.
pub async fn end(
    conn: &mut PgConnection,
    assignment: Uuid,
    reason: &str,
    act: Option<Uuid>,
    apply: bool,
) -> anyhow::Result<(bool, RoleAssignmentRow)> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    if RoleAssignmentRepository::get(&mut tx, assignment)
        .await?
        .is_none()
    {
        anyhow::bail!("no role assignment {assignment}; nothing was changed");
    }
    let ended = match act {
        None => RoleAssignmentRepository::end(&mut tx, assignment, reason).await?,
        Some(act) => RoleAssignmentRepository::end_on_act(&mut tx, assignment, reason, act).await?,
    };
    let row = RoleAssignmentRepository::get(&mut tx, assignment)
        .await?
        .ok_or_else(|| anyhow::anyhow!("assignment {assignment} vanished"))?;
    if apply {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok((ended, row))
}

/// One tab-separated line per assignment.
#[must_use]
pub fn describe(row: &RoleAssignmentRow) -> String {
    let fmt = |t: Option<DateTime<Utc>>| t.map_or_else(|| "-".to_string(), |t| t.to_rfc3339());
    format!(
        "{}\trole={}\tholder={}\tvalid_from={}\tvalid_to={}\tgranted_by={}\tgranted_via={}\t\
         revoked_at={}\treason={:?}",
        row.id,
        row.role,
        row.holder_person_id
            .map_or_else(|| "-".to_string(), |h| h.to_string()),
        row.valid_from.to_rfc3339(),
        fmt(row.valid_to),
        row.granted_by
            .map_or_else(|| "-".to_string(), |g| g.to_string()),
        row.granted_via,
        fmt(row.revoked_at),
        row.reason,
    )
}

/// A custodial supersede, as the operator asked for it.
#[derive(Debug, Clone)]
pub struct SupersedeRequest {
    pub claim: Uuid,
    pub content: String,
    pub truth: f64,
    pub assignment: Uuid,
    pub actor: Uuid,
    pub reason: String,
    /// Admit a claim the world group does not own (OQ-8: the platform corpus
    /// is the default scope).
    pub allow_owned: bool,
    /// A confirmed `claim.custodial_supersede` admin act (migration 130):
    /// required once the actor holds a passkey (ELV10 otherwise).
    pub act: Option<Uuid>,
    pub apply: bool,
}

/// What a custodial supersede did (or, on a dry run, would have done).
#[derive(Debug, Clone)]
pub struct SupersedeReport {
    pub old: Uuid,
    pub new: Uuid,
    /// The successor's author: the custodian who wrote it (ownership P3).
    pub author: Uuid,
    /// The retired claim's author, which the predecessor keeps.
    pub predecessor_author: Uuid,
    pub owner: Uuid,
    /// The `cascade.deferred` row the act's transaction wrote: the replay runs
    /// the edge migration and the belief cascade from it.
    pub cascade_deferral: Uuid,
    pub act_event: Uuid,
    /// The admin act the supersede executed, when one was named.
    pub admin_act: Option<Uuid>,
    pub applied: bool,
    /// Whether the committed successor was embedded (never on a dry run).
    /// `false` when no embedder is configured or the provider or the store
    /// failed: the embedding backfill fills it later.
    pub embedded: bool,
}

/// The three outcomes, mapped to the binary's exit codes 0 / 1 / 2.
#[derive(Debug)]
pub enum SupersedeOutcome {
    /// Committed (`--apply`) or rolled back (dry run) after a complete act.
    Done(SupersedeReport),
    /// Refused before anything was written (exit 1).
    Refused(String),
    /// The act ran but did not leave what it must; rolled back (exit 2).
    Invariant(String),
}

/// Run one custodial supersede (module docs).
///
/// `conn` and `viewer` are one maintenance session's halves
/// (`MaintenanceSession::split`): the act runs on `conn`, and the committed
/// successor's embedding is stored through `viewer` with `embedder`, when one
/// is configured.
///
/// # Errors
/// A statement failed or the database refused (CUS04 for an assignment that
/// is not a live custodian assignment of `actor`, OPL0x from the binding
/// trigger, CX0x from the cascade deferral); the transaction is rolled back
/// and nothing is written.
pub async fn custodial_supersede(
    conn: &mut PgConnection,
    viewer: &Viewer,
    embedder: Option<&dyn epigraph_embeddings::EmbeddingService>,
    req: &SupersedeRequest,
) -> anyhow::Result<SupersedeOutcome> {
    use epigraph_core::{ClaimId, TruthValue};
    use epigraph_db::ClaimRepository;

    let Ok(truth) = TruthValue::new(req.truth) else {
        return Ok(SupersedeOutcome::Refused(format!(
            "--truth {} is not a truth value in [0, 1]",
            req.truth
        )));
    };
    if req.content.trim().is_empty() || req.reason.trim().is_empty() {
        return Ok(SupersedeOutcome::Refused(
            "the revised content and a reason are required".to_string(),
        ));
    }
    let old: Option<(Uuid, Uuid, bool, f64, Vec<u8>)> = sqlx::query_as(
        "SELECT agent_id, owner_group_id, COALESCE(is_current, true), truth_value, content_hash \
           FROM claims WHERE id = $1",
    )
    .bind(req.claim)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((author, owner, current, old_truth, old_hash)) = old else {
        return Ok(SupersedeOutcome::Refused(format!(
            "no claim {}; nothing was changed",
            req.claim
        )));
    };
    if !current {
        return Ok(SupersedeOutcome::Refused(format!(
            "claim {} is not current (it was already superseded or retired); revise its current \
             successor instead. Nothing was changed.",
            req.claim
        )));
    }
    if owner != super::WORLD && !req.allow_owned {
        return Ok(SupersedeOutcome::Refused(format!(
            "claim {} is owned by group {owner}, not the world group: it is not platform corpus. \
             A custodial revision of an owned claim needs --allow-owned. Nothing was changed.",
            req.claim
        )));
    }

    // Migration 130: the act's args, rebuilt from these flags (the content's
    // SHA-256 is over exactly the bytes the supersede stores), must be the
    // confirmed act's, proposed by this actor; refused before any write.
    if let Some(act) = req.act {
        let args = match admin_act::custodial_supersede_args(
            req.claim,
            &req.content,
            req.truth,
            &req.reason,
            req.allow_owned,
        ) {
            Ok(args) => args,
            Err(why) => {
                return Ok(SupersedeOutcome::Refused(format!(
                    "{why}; nothing was changed"
                )))
            }
        };
        if let Some(why) = act_refusal(
            conn,
            act,
            admin_act::CUSTODIAL_SUPERSEDE,
            &args,
            Some(req.actor),
        )
        .await?
        {
            return Ok(SupersedeOutcome::Refused(format!(
                "{why}. Nothing was changed."
            )));
        }
    }

    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    // The successor is credited to the custodian who wrote it (ownership P3)
    // and stays in the retired claim's owner group; the act's `AUTHORED` edge
    // names the same custodian (backlog 73085534).
    // Unsigned (`None`): an operator CLI on the maintenance DSN holds no entity
    // signer to attest the act's `supersedes` and `AUTHORED` edges with
    // (backlog dae795f8; whether operator CLIs get one is an open ruling).
    let act = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(req.claim),
        &req.content,
        truth,
        &req.reason,
        epigraph_db::SupersedeActor::new(req.actor, epigraph_db::SupersedeTool::CustodialSupersede),
    )
    .await;
    let (new, old_id) = match act {
        Ok(ids) => ids,
        // The act's own refusal (the claim is sealed, or another writer
        // superseded it since the read above), not a fault of this run.
        Err(epigraph_db::DbError::Refused { message, .. }) => {
            tx.rollback().await?;
            return Ok(SupersedeOutcome::Refused(format!(
                "{message}. Nothing was changed."
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let successor: (Uuid, Uuid, Option<Uuid>, bool, bool, Vec<u8>) = sqlx::query_as(
        "SELECT n.agent_id, n.owner_group_id, n.supersedes, COALESCE(n.is_current, true), \
                COALESCE(o.is_current, true), n.content_hash \
           FROM claims n JOIN claims o ON o.id = $2 WHERE n.id = $1",
    )
    .bind(new)
    .bind(old_id)
    .fetch_one(&mut *tx)
    .await?;
    let (s_author, s_owner, s_sup, s_current, old_still_current, new_hash) = successor;
    if s_author != req.actor
        || s_owner != owner
        || s_sup != Some(old_id)
        || !s_current
        || old_still_current
    {
        tx.rollback().await?;
        return Ok(SupersedeOutcome::Invariant(format!(
            "the successor {new} does not restate {old_id} as the act must (author {s_author} \
             vs the custodian {}, owner {s_owner} vs {owner}, supersedes {s_sup:?}, current {s_current}, \
             predecessor still current {old_still_current}); rolled back",
            req.actor
        )));
    }

    // SPEC section 3.1 / K8: the supersede's administrative cascade, owed in
    // the act's own transaction (both commit, or neither). On this
    // maintenance session 120's definer takes its privileged arm and records
    // the named actor as the triggering principal.
    let trigger = epigraph_engine::admin_cascade::CascadeTrigger::new(
        epigraph_engine::admin_cascade::CascadeCause::Supersede,
        Some(req.actor),
        None,
        old_id,
        Some(new),
    );
    let cascade_deferral = epigraph_engine::admin_cascade::record_deferral(
        &mut *tx,
        &trigger,
        "a custodial supersede defers its cascade to the deferred-cascade replay",
    )
    .await?
    .audit_event_id
    .ok_or_else(|| anyhow::anyhow!("the cascade deferral returned no audit row"))?;

    let details = json!({
            "new_id": new,
            "old_hash": hex::encode(&old_hash),
            "new_hash": hex::encode(&new_hash),
            "old_truth": old_truth,
            "new_truth": req.truth,
            "owner_group_id": owner,
            // OQ-8 (a): the override that admitted a claim the world group
            // does not own is part of the record, not only of the check.
            "allow_owned": req.allow_owned,
            // Ownership P3: the successor's author is its writer, the
            // custodian; the retired claim keeps its own author.
            "writer": req.actor,
            "predecessor_author": author,
            "reason": req.reason,
            "cascade_deferral_event_id": cascade_deferral,
    });
    // The record consumes the act (its args recomputed from the stored
    // successor) in this same transaction, or refuses and rolls the act back.
    let act_event = match req.act {
        None => {
            RoleAssignmentRepository::record_custodial_act(
                &mut tx,
                req.assignment,
                req.actor,
                "claim.supersede",
                "claim",
                old_id,
                details,
            )
            .await?
        }
        Some(act) => {
            RoleAssignmentRepository::record_custodial_act_on_act(
                &mut tx,
                req.assignment,
                req.actor,
                "claim.supersede",
                "claim",
                old_id,
                details,
                act,
            )
            .await?
        }
    };
    let embedded = if req.apply {
        tx.commit().await?;
        embed_successor(conn, viewer, embedder, new, &req.content).await
    } else {
        tx.rollback().await?;
        false
    };
    Ok(SupersedeOutcome::Done(SupersedeReport {
        old: old_id,
        new,
        author: req.actor,
        predecessor_author: author,
        owner,
        cascade_deferral,
        act_event,
        admin_act: req.act,
        applied: req.apply,
        embedded,
    }))
}

/// Embed a committed custodial successor, best-effort: `true` when stored;
/// `false` with no embedder, or when the provider or the store failed, or the
/// successor is no longer current or was sealed since (logged, never fatal:
/// the act has committed).
async fn embed_successor(
    conn: &mut PgConnection,
    viewer: &Viewer,
    embedder: Option<&dyn epigraph_embeddings::EmbeddingService>,
    successor: Uuid,
    content: &str,
) -> bool {
    let Some(embedder) = embedder else {
        return false;
    };
    match embedder.generate(content).await {
        Ok(v) => {
            let pgvec = epigraph_db::pgvector_literal(&v);
            match epigraph_db::ClaimRepository::store_embedding_if_unsealed(
                conn, viewer, successor, &pgvec,
            )
            .await
            {
                Ok(stored) => stored,
                Err(e) => {
                    tracing::warn!(claim = %successor, error = %e, "custodial supersede: embedding not stored");
                    false
                }
            }
        }
        Err(e) => {
            tracing::warn!(claim = %successor, error = %e, "custodial supersede: embedding failed");
            false
        }
    }
}
