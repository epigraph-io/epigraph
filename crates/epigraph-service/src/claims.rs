//! The claim write path's transport-neutral core (backlog 371bd58a, split 3
//! of 93e01896): the idempotent claim INSERT with its best-effort verb-edge,
//! the tenancy it landed in and its DS wiring, all on the caller's
//! transaction, and the post-commit, author-stamped embedding store.
//!
//! They were the MCP server's `claim_helper` functions and moved here
//! verbatim; `epigraph-mcp`'s `claim_helper` re-exports them, so every call
//! site there is unchanged. The embed helpers are generic over a
//! [`ServiceHost`] that can also generate an embedding ([`EmbeddingSource`]):
//! the MCP server is one, and answers through its own embedder. The others
//! take a bare connection and answer a [`ServiceError`] that keeps the typed
//! cause, which a front end maps into its own error (the MCP server's
//! `from_service` answers each exactly as its own mapping did).
//!
//! What decides WHETHER a claim is written stays in the MCP server: the
//! exact-resubmit probe, the novelty gate and the truth seeding (the REST
//! write is deliberately raw and does not call this module).

use std::future::Future;

use epigraph_core::Claim;
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{ClaimRepository, EdgeRepository};
use serde_json::json;
use sqlx::{Acquire, PgConnection};

use crate::ctx::{author_write_authority, ServiceHost};
use crate::errors::{
    internal_error, internal_error_logged, internal_error_text, Fault, ServiceError,
};

/// A host that can turn a claim's text into an embedding vector: the MCP
/// server, through its own embedder. A failure is the provider's text, for
/// the caller's warning only.
pub trait EmbeddingSource {
    /// The embedding of `text`, or why there is none.
    fn generate_embedding(
        &self,
        text: &str,
    ) -> impl Future<Output = Result<Vec<f32>, String>> + Send;
}

/// Generate (or reuse) a claim's embedding vector and store it on a connection
/// stamped from the **author's** viewer. Post-commit, best-effort, and
/// deliberately NOT inside the submission's write transaction.
///
/// Returns whether a vector actually landed on the row — the `embedded` field
/// both tools report.
///
/// # Why this is the release gate rather than a tidy-up
///
/// `ClaimRepository::store_embedding(&server.pool, …)` is an `UPDATE claims`,
/// and migration 077's `claims_tenancy` `WITH CHECK` asks
/// `owner_group_id = ANY(epigraph_writable_groups())`. On the unstamped pool
/// that set is `{}`, so on a cleanly-migrated schema the UPDATE is **refused**
/// — and the refusal was swallowed by design, because the embed is best-effort.
/// MEASURED end-to-end against the real binary as `epigraph_app`: the tool
/// returned success with `embedded: false` and the row kept `embedding IS NULL`.
///
/// Production does not show this today only because it carries an orphan
/// PERMISSIVE `claims_privacy` policy that exists in no migration. Dropping
/// that policy is the remediation; doing it before this site is converted would
/// make every new claim land unembedded and therefore invisible to `recall()`,
/// surfacing only as CLAUDE.md's `live_missing` climbing with **no error
/// anywhere**. Hence: convert first, drop second.
///
/// # `begin_as`, not `acquire_as`
///
/// A stamped *connection* is what this needs, and `acquire_as` is the one-round-trip
/// way to get one — but it hard-refuses `SessionGucMode::Transaction`, the
/// transaction-pooler fallback `bin/server.rs` advertises to operators
/// (`EPIGRAPH_SESSION_GUC_MODE=transaction`). A site written that way is
/// unservable in a supported configuration and CI has no pgbouncer fixture to
/// catch it, which is exactly the rule
/// `epigraph-db/tests/no_unscoped_pool.rs` states for shard authors: reads
/// convert onto the mode-dispatching helper, **writes target
/// `ScopedPool::begin_as`**. `ScopedPool::read_as`'s own doc adds the other half
/// — it is documented read-only because its `Session` arm is not a transaction.
/// So the embed's single `UPDATE` runs in its own one-statement transaction.
///
/// # The provider round trip stays OUTSIDE the transaction
///
/// `generate` is awaited before `begin_as` is called. That is the point of
/// keeping the embed post-commit at all: an embedding call must not hold a
/// transaction — nor a pooled connection — open across a network hop to OpenAI.
///
/// # Why `store_embedding_if_unsealed` and not `store_embedding`
///
/// The pair exists because the read that decided this claim needs a vector and
/// the write that stores one are separated by that provider round trip, and a
/// claim can be SEALED inside the window. `store_embedding_if_unsealed` takes
/// the row lock first and re-checks `claim_encryption` and `is_current` against
/// a snapshot that includes anything committed during the wait, and it splices
/// the viewer's `{WRITABLE:c}` predicate so the statement's own qual agrees with
/// the session GUCs this connection was stamped with. Both halves must be the
/// AUTHOR's viewer: the row is owned by the author's personal group, so a
/// caller-viewer splice here would render a predicate no row satisfies while the
/// GUCs said otherwise — a mismatch `#[sqlx::test]` cannot see, because that
/// harness connects as a BYPASSRLS superuser.
///
/// # Failures are warned, never returned
///
/// The claim is already committed. CLAUDE.md's embedding policy is explicit that
/// a failed embed must not block or unwind the write, so every failure path here
/// logs and reports `false`. The missing-`ScopedPool` and empty-writable-set
/// refusals are logged at ERROR on `tenancy.scoped_write` — loud, named, and
/// never a fallback to the plain pool, which is how a `42501` becomes a silent
/// `live_missing` row.
pub async fn embed_claim_author_stamped<H: ServiceHost + EmbeddingSource + Sync + ?Sized>(
    server: &H,
    author_agent_id: uuid::Uuid,
    claim_id: uuid::Uuid,
    text: &str,
    pending_embedding: Option<String>,
    tool_name: &'static str,
) -> bool {
    embed_claim_author_stamped_for(
        server,
        author_agent_id,
        claim_id,
        text,
        pending_embedding,
        tool_name,
        None,
    )
    .await
}

/// [`embed_claim_author_stamped`] for a claim written under a team-write
/// `grant` (owner decision D-V3): the store's stamp carries the team the
/// write's did ([`crate::ctx::begin_author_stamped_tx_for`]), so an author
/// that reaches a team only through its live human can give the claim it
/// wrote there its vector. `None` is the plain author stamp. Document ingest
/// stores through this, with the ingest's own grant (backlog 46902f71).
pub async fn embed_claim_author_stamped_for<H: ServiceHost + EmbeddingSource + Sync + ?Sized>(
    server: &H,
    author_agent_id: uuid::Uuid,
    claim_id: uuid::Uuid,
    text: &str,
    pending_embedding: Option<String>,
    tool_name: &'static str,
    grant: Option<&epigraph_db::TeamWriteGrant>,
) -> bool {
    // Reuse the novelty gate's already-generated vector when there is one; only
    // the gate's embedder-failure path and the repair arm (where an exact
    // resubmit means the gate never ran) pay a second provider call.
    let pgvec = match pending_embedding {
        Some(v) => v,
        None => match server.generate_embedding(text).await {
            Ok(v) => epigraph_db::pgvector_literal(&v),
            Err(e) => {
                tracing::warn!(
                    claim_id = %claim_id,
                    tool = tool_name,
                    "embedding generation failed (claim still stored): {e}"
                );
                return false;
            }
        },
    };

    let ctx = server.ctx();
    match store_embedding_author_stamped_for(
        ctx.scoped.as_ref(),
        &ctx.pool,
        author_agent_id,
        claim_id,
        &pgvec,
        tool_name,
        grant,
    )
    .await
    {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(
                claim_id = %claim_id,
                tool = tool_name,
                "the post-commit embed could not store a vector: {e}. The claim is stored but \
                 carries no vector and is invisible to semantic recall until the maintenance \
                 backfill reaches it"
            );
            false
        }
    }
}

/// Run ONE `UPDATE claims SET embedding` on a connection stamped from
/// `author_agent_id`'s viewer. **The single stamped-store mechanism of the
/// claim write path.**
///
/// Extracted from [`embed_claim_author_stamped`] when the reviewer of the first
/// revision of that change pointed out the real shape of the defect: that
/// revision converted `submit_claim` and `memorize`'s embed and left the MCP
/// server's `McpEmbedder::embed_and_store` — used by `store_workflow`,
/// `ingest_workflow`, `improve_workflow_hierarchy`, `add_step`,
/// `consolidate_claims` and both `ingest_document` paths — storing through the
/// embedder's own unstamped pool. Seven callers of a broken store, fixed at two
/// call sites. Both entry points now land here, so there is one place the
/// tenancy argument has to be right.
///
/// # `begin_as`, not `acquire_as`
///
/// A stamped *connection* is what this needs, and `acquire_as` is the
/// one-round-trip way to get one — but it hard-refuses
/// `SessionGucMode::Transaction`, the transaction-pooler fallback `bin/server.rs`
/// advertises to operators (`EPIGRAPH_SESSION_GUC_MODE=transaction`). A site
/// written that way is unservable in a supported configuration and CI has no
/// pgbouncer fixture to catch it, which is exactly the rule
/// `epigraph-db/tests/no_unscoped_pool.rs` states for shard authors: reads
/// convert onto the mode-dispatching helper, **writes target
/// `ScopedPool::begin_as`**. So the single `UPDATE` runs in its own
/// one-statement transaction.
///
/// # Why `store_embedding_if_unsealed` and not `store_embedding`
///
/// The pair exists because the read that decided this claim needs a vector and
/// the write that stores one are separated by a provider round trip, and a claim
/// can be SEALED inside the window. `store_embedding_if_unsealed` takes the row
/// lock first and re-checks `claim_encryption` and `is_current` against a
/// snapshot that includes anything committed during the wait, and it splices the
/// viewer's `{WRITABLE:c}` predicate so the statement's own qual agrees with the
/// session GUCs this connection was stamped with. Both halves must be the
/// AUTHOR's viewer: the row is owned by the author's personal group, so a
/// caller-viewer splice here would render a predicate no row satisfies while the
/// GUCs said otherwise — a mismatch `#[sqlx::test]` cannot see, because that
/// harness connects as a BYPASSRLS superuser.
///
/// # Errors
///
/// `Err(String)` when no vector could be stored for a reason the caller may want
/// to name in its own log line: no `ScopedPool`, an author with no writable
/// group, a failed stamp, a failed statement, or a failed commit. `Ok(false)`
/// means the statement ran and matched no row — claim missing, sealed,
/// superseded, or not writable by its author's viewer. Callers treat both as
/// "not embedded"; CLAUDE.md's embedding policy forbids either from unwinding an
/// already-committed claim.
pub async fn store_embedding_author_stamped(
    scoped: Option<&epigraph_db::ScopedPool>,
    pool: &sqlx::PgPool,
    author_agent_id: uuid::Uuid,
    claim_id: uuid::Uuid,
    pgvec: &str,
    tool_name: &'static str,
) -> Result<bool, String> {
    store_embedding_author_stamped_for(
        scoped,
        pool,
        author_agent_id,
        claim_id,
        pgvec,
        tool_name,
        None,
    )
    .await
}

/// [`store_embedding_author_stamped`] for a claim written under a team-write
/// `grant` (owner decision D-V3): the store's stamp carries the same team the
/// write's did ([`crate::ctx::begin_author_stamped_tx_for`]), so a claim the
/// author wrote into a team it reaches only through its live human can be
/// given its vector by that same author. `None` is the plain author stamp.
///
/// # Errors
/// As [`store_embedding_author_stamped`], plus a grant that names another
/// agent than `author_agent_id`.
pub async fn store_embedding_author_stamped_for(
    scoped: Option<&epigraph_db::ScopedPool>,
    pool: &sqlx::PgPool,
    author_agent_id: uuid::Uuid,
    claim_id: uuid::Uuid,
    pgvec: &str,
    tool_name: &'static str,
    grant: Option<&epigraph_db::TeamWriteGrant>,
) -> Result<bool, String> {
    // `author_write_authority` has already logged the specific cause at ERROR on
    // `tenancy.scoped_write`; its message is re-surfaced here so the caller's own
    // warn line carries it too.
    let (scoped, author_viewer) = author_write_authority(scoped, pool, author_agent_id, tool_name)
        .await
        .map_err(|e| e.to_string())?;
    let author_viewer = match grant {
        None => author_viewer,
        Some(g) => author_viewer.with_team_write_grant(g).ok_or_else(|| {
            format!(
                "the team-write grant names agent {}, not the author {author_agent_id}",
                g.agent()
            )
        })?,
    };

    let mut tx = scoped
        .begin_as(&author_viewer)
        .await
        .map_err(|e| format!("could not begin an author-stamped transaction: {e}"))?;

    match ClaimRepository::store_embedding_if_unsealed(&mut tx, &author_viewer, claim_id, pgvec)
        .await
    {
        Ok(true) => tx
            .commit()
            .await
            .map(|()| true)
            .map_err(|e| format!("the embedding UPDATE succeeded but could not commit: {e}")),
        Ok(false) => {
            // Four indistinguishable causes by construction: no such claim, a
            // claim sealed or superseded since the text was read, or a row this
            // viewer may not write. None of them is an error the caller can act
            // on, and all of them mean "no vector was stored".
            let _ = tx.commit().await;
            Ok(false)
        }
        Err(e) => Err(format!(
            "embedding store failed on the author-stamped connection: {e}"
        )),
    }
}

/// Emit a verb-edge whose failure must NOT abort the caller's transaction.
///
/// # Why a SAVEPOINT rather than `let _ = EdgeRepository::create(…)`
///
/// The architecture doc's atomicity policy makes verb-edges best-effort: a
/// failed `AUTHORED` / `DERIVED_FROM` / `HAS_TRACE` emit is logged and the
/// submission still succeeds. That was expressible as a swallowed error only
/// while every statement ran on its own pool checkout. Inside a PostgreSQL
/// transaction a failed statement aborts the whole transaction, so swallowing
/// the error does not preserve the policy — it *defers* the failure to `COMMIT`,
/// which then fails with `current transaction is aborted, commands ignored until
/// end of transaction block` and the real cause nowhere in the error the caller
/// receives. That is strictly worse than either alternative: the claim is lost
/// (as if the edge were fatal) AND the diagnostic is gone.
///
/// Propagating instead was also refused, and the reason is deployment-shaped
/// rather than stylistic. `edges` is one of the three tables that a deployment
/// may carry an orphan PERMISSIVE `*_privacy` policy for; where that policy is
/// absent, `edges_tenancy`'s `WITH CHECK` governs alone. Making the edge fatal
/// would therefore convert a WARN into a total `submit_claim` / `memorize`
/// outage on any deployment whose edge policy refuses the row, which is exactly
/// the fail-closed-regression-as-data-loss shape this programme is trying to
/// avoid creating.
///
/// A savepoint keeps both properties: the edge either lands or is rolled back
/// alone, and the outer transaction is still usable either way.
///
/// `key` attests the edge AT INSERT (rulings R-49, R-50): the server's
/// signer (the MCP server's `edge_signing_key`). These verb-edges have an
/// `agent` or `evidence` / `trace` endpoint, and an agent-sourced edge is
/// world-owned, which no application session may UPDATE afterwards, so the
/// INSERT is the only point it can be signed. `None` writes it unsigned.
///
/// # Errors
///
/// [`ServiceError::Fault`] only if the SAVEPOINT itself could not be taken or
/// released — i.e. the outer transaction was already unusable, which the
/// caller must not paper over. An edge INSERT that is *refused* is logged and
/// reported as `Ok(())`.
#[allow(clippy::too_many_arguments)]
pub async fn emit_verb_edge_best_effort(
    conn: &mut PgConnection,
    source_id: uuid::Uuid,
    source_type: &str,
    target_id: uuid::Uuid,
    target_type: &str,
    relationship: &str,
    properties: Option<serde_json::Value>,
    tool_name: &'static str,
    key: Option<EdgeSigningKey<'_>>,
) -> Result<(), ServiceError> {
    let fault = |e| ServiceError::Fault(Fault::Sqlx(e));
    let mut sp = conn.begin().await.map_err(fault)?;
    match EdgeRepository::create_signed_conn(
        &mut sp,
        key,
        source_id,
        source_type,
        target_id,
        target_type,
        relationship,
        properties,
        None,
        None,
    )
    .await
    {
        Ok(_) => sp.commit().await.map_err(fault),
        Err(e) => {
            tracing::warn!(
                source_id = %source_id,
                target_id = %target_id,
                relationship = relationship,
                tool = tool_name,
                error = %e,
                "verb-edge emit failed; rolled back to savepoint and continuing — the \
                 claim and its provenance are unaffected"
            );
            sp.rollback().await.map_err(fault)
        }
    }
}

/// Idempotently create a claim by `(content_hash, agent_id)` and emit one
/// verb-edge marking the submission lifecycle event.
///
/// Mirrors the API handler's pattern at routes/claims.rs: dedup via
/// `ClaimRepository::create_or_get`, then the verb-edge. Each submission
/// emits exactly one edge: `AUTHORED` when it created the claim
/// (`was_created`), and `CORROBORATED` on a content-hash dedup hit, which
/// re-asserts the agent's own claim without writing it (ownership spec P4:
/// `AUTHORED` means only "wrote or restated").
///
/// # This takes a connection, not a pool, and that is the fix
///
/// It used to take `&PgPool`, acquire its own checkout for the claim, drop it,
/// and then emit AUTHORED on a second checkout. Three consequences, all
/// observed in production:
///
/// 1. **The claim committed on its own.** A caller whose trace INSERT was then
///    refused (`42501` on `reasoning_traces`, the unstamped-connection defect
///    `epigraph-db/tests/rls_enforcement.rs` pins) got an error with no claim
///    id, while the claim row survived with no trace, no evidence and no
///    AUTHORED edge. The log line this function used to carry said so in as
///    many words: *"claim row persisted as orphan"*.
/// 2. **The connection could not be the stamped one.** Only
///    `ScopedPool::begin_as` stamps the tenancy GUCs the 077 policies read, and
///    it yields a transaction. A pool parameter cannot accept one.
/// 3. **Each checkout was a separate tenancy context**, so which statements were
///    admitted depended on which pooled connection each one happened to get.
///
/// The caller now owns the transaction — see
/// `tools::claims::submit_claim` and `tools::memory::memorize` — and passes
/// `&mut *tx`.
///
/// `viewer` is the CALLER's read authority, deliberately distinct from the
/// author's authority that stamped the connection: the spliced predicate on the
/// dedup read asks "may this caller see this row", while the session GUCs ask
/// "may the author write into this group". Both must hold; neither substitutes
/// for the other.
///
/// # Errors
/// Returns [`ServiceError::Fault`] if `default_decl_for_author` or
/// `ClaimRepository::create_or_get` fail. A verb-edge failure is not returned
/// (logged + rolled back to a savepoint, see
/// [`emit_verb_edge_best_effort`]).
pub async fn create_claim_idempotent(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim: &Claim,
    signer_agent_id: Option<uuid::Uuid>,
    tool_name: &'static str,
    edge_key: Option<EdgeSigningKey<'_>>,
    decl: epigraph_core::TenancyDecl,
) -> Result<(Claim, bool), ServiceError> {
    create_claim_idempotent_gated(
        conn,
        viewer,
        claim,
        signer_agent_id,
        tool_name,
        edge_key,
        decl,
        None,
    )
    .await
}

/// [`create_claim_idempotent`], recording the novelty gate's outcome for
/// this submission on its verb-edge (`gate`: the front end's rendered
/// telemetry, the MCP server's `novelty_gate::GateTelemetry::properties`,
/// backlog c9e81bb0), so `memory_health_stats` can aggregate the write path's
/// classifications without a table of its own. `None` writes the edge as
/// [`create_claim_idempotent`] does.
///
/// # Errors
/// As [`create_claim_idempotent`].
#[allow(clippy::too_many_arguments)]
pub async fn create_claim_idempotent_gated(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim: &Claim,
    signer_agent_id: Option<uuid::Uuid>,
    tool_name: &'static str,
    edge_key: Option<EdgeSigningKey<'_>>,
    decl: epigraph_core::TenancyDecl,
    gate: Option<serde_json::Map<String, serde_json::Value>>,
) -> Result<(Claim, bool), ServiceError> {
    // Tenancy declaration. Every MCP writer that reaches this helper
    // (`submit_claim`, `memorize`, `batch_submit_claims`) resolves it from the
    // caller's `visibility` / `group_id` through
    // `ClaimRepository::resolve_write_decl` (team by default, private and public
    // on request; docs/tenancy/claim-visibility-controls.md) BEFORE the
    // transaction opens, because a team the author writes only through its human
    // must be stamped into the transaction (`begin_author_stamped_tx_for`).
    // `resolve_write_decl` calls `default_decl_for_author` first, so its
    // refusals (OPL01, OPL02, RVK01) still fire for every visibility.
    // The signature is persisted with its SIGNER (batch H-b, D1-sig): the author
    // is `claim.agent_id`, the signer is `signer_agent_id`, and since D1 they
    // differ for every authenticated caller. `verify_claim` checks the stored
    // signature against the signer's key. `None` stores no signature, as before.
    let (claim, was_created) =
        ClaimRepository::create_or_get_signed(&mut *conn, viewer, claim, decl, signer_agent_id)
            .await
            .map_err(internal_error)?;

    let mut properties = json!({"tool": tool_name, "was_created": was_created});
    if let (Some(gate), Some(props)) = (gate, properties.as_object_mut()) {
        props.extend(gate);
    }
    // A creation is authorship; a dedup hit re-asserts the agent's own claim
    // and is recorded as a corroboration (ownership spec P4).
    let relationship = if was_created {
        epigraph_db::AUTHORED_RELATIONSHIP
    } else {
        epigraph_db::CORROBORATED_RELATIONSHIP
    };
    emit_verb_edge_best_effort(
        &mut *conn,
        claim.agent_id.as_uuid(),
        "agent",
        claim.id.as_uuid(),
        "claim",
        relationship,
        Some(properties),
        tool_name,
        edge_key,
    )
    .await?;

    // Note: the durable `claim.created` event for this submission is emitted
    // inside `ClaimRepository::create_strict` (which `create_or_get` calls on
    // the success branch). Centralizing the emit at the repository boundary
    // ensures all writers — submit_claim, ingest_paper, ingest_workflow,
    // batch ingestion, API conventions — produce the event, not just the
    // MCP submit_claim path. See claim.rs::create_strict for the emit site
    // and crates/epigraph-db/src/repos/event.rs::publish_or_log_conn for
    // the transactional sink.

    Ok((claim, was_created))
}

/// The tenancy the claim landed in, read on the write's own transaction
/// (`ClaimRepository::write_tenancy_report`, D-V4 note included).
///
/// # Errors
/// [`ServiceError::Fault`] if the read fails.
pub async fn claim_tenancy_report(
    conn: &mut PgConnection,
    claim_id: uuid::Uuid,
    resolved: &epigraph_db::ResolvedWriteDecl,
    was_created: bool,
) -> Result<epigraph_db::WriteTenancyReport, ServiceError> {
    ClaimRepository::write_tenancy_report(conn, claim_id, resolved, was_created)
        .await
        .map_err(internal_error)
}

/// Run `ds_auto::auto_wire_ds_for_claim` INSIDE the submission's own
/// author-stamped transaction, before COMMIT. A failure is RETURNED.
///
/// # Why the DS wiring joined the write transaction
///
/// It used to run post-commit on its own stamped transaction and be warn-only.
/// On failure the tool reported success with `belief: null` over a claim that
/// had committed without the BBA every consumer's belief read is derived from.
/// That is the partial-state-behind-a-success-response shape the R3 gate
/// forbids. The reason it stayed outside was that the wiring was refused
/// outright on the unstamped pool (`claim_frames` carries no orphan
/// `*_privacy` policy), and folding a refusal into the write would have
/// converted a WARN into a total `submit_claim` outage. That reason is gone.
/// The wiring now runs on the same stamp as the claim, and the rows it writes
/// (`claim_frames`, `mass_functions`, the cached-belief `UPDATE claims`) take
/// their tenancy from that claim. If the claim may be written, so may its
/// wiring. What is left is a genuine failure, and a genuine failure should fail
/// the submission.
///
/// Retrying is safe: nothing committed, `create_claim_idempotent` dedupes on
/// `(content_hash, agent_id)`, and the Evidence / Trace rows the failed attempt
/// built were in the rolled-back transaction, so no orphan is left behind.
///
/// # THE `was_created` GATE IS THE CALLER'S AND MUST NOT MOVE
///
/// Both callers gate this on `was_created` alone, and the asymmetry with the
/// embed gate (which was deliberately widened) is not an oversight — the two
/// have OPPOSITE safety properties. Re-running the embed overwrites one vector
/// with an equivalent one; re-running this COMBINES the same mass a second time
/// and inflates the claim's belief. This helper therefore takes no view on when
/// it should run: it is called inside the caller's `if was_created` and that is
/// where the decision stays.
///
/// `persist_truth_from_pignistic` folds the caller's follow-up
/// `UPDATE claims SET truth_value` into the SAME transaction. `submit_claim`
/// needs it and `memorize` does not. The UPDATE writes a value DERIVED from the
/// BBA this wiring just stored, so the two are one fact.
///
/// # Errors
/// An internal [`ServiceError`] naming the step, when the wiring or the
/// `truth_value` update fails. The caller propagates it and never reaches
/// COMMIT, so nothing is written.
pub async fn wire_ds_for_new_claim_in_tx(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    author_agent_id: uuid::Uuid,
    claim_id: uuid::Uuid,
    input: crate::ds_auto::DsAutoInput<'_>,
    persist_truth_from_pignistic: bool,
    tool_name: &'static str,
) -> Result<crate::ds_auto::DsAutoResult, ServiceError> {
    let result = crate::ds_auto::auto_wire_ds_for_claim(
        &mut *conn,
        viewer,
        claim_id,
        author_agent_id,
        input,
    )
    .await
    .map_err(|e| {
        tracing::error!(
            claim_id = %claim_id,
            tool = tool_name,
            "ds auto-wire failed inside the submission transaction: {e}. Rolling back the \
             whole submission; nothing was written"
        );
        internal_error_text(format!(
            "{tool_name}: the claim's Dempster-Shafer belief could not be wired. The \
             submission was rolled back and nothing was written; retrying is safe."
        ))
    })?;

    if persist_truth_from_pignistic {
        let ds_truth = epigraph_core::TruthValue::clamped(result.pignistic_prob);
        ClaimRepository::update_truth_value_conn(
            &mut *conn,
            epigraph_core::ClaimId::from_uuid(claim_id),
            ds_truth,
        )
        .await
        .map_err(|e| {
            internal_error_logged(
                format!(
                    "{tool_name}: the truth value derived from the claim's belief could not \
                     be stored. The submission was rolled back and nothing was written."
                ),
                e,
            )
        })?;
    }

    Ok(result)
}
