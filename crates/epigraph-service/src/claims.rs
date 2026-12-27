//! The claim write path's transport-neutral core (backlog 371bd58a, split 3
//! of 93e01896): the idempotent claim INSERT with its best-effort verb-edge,
//! the tenancy it landed in and its DS wiring, all on the caller's
//! transaction, and the post-commit, author-stamped embedding store.
//!
//! They came from the MCP server. The claim create, its tenancy report and DS
//! wiring, the verb-edge emit and the embed store were `claim_helper`
//! functions, which `epigraph-mcp`'s `claim_helper` still re-exports;
//! [`write_submission`] and [`submission_evidence`] were `tools/claims.rs`
//! functions, which it calls from here. The steps are unchanged; the error
//! type is not, so a call site there maps it.
//!
//! The embed helpers are generic over a [`ServiceHost`] that can also
//! generate an embedding ([`EmbeddingSource`]): the MCP server is one, and
//! answers through its own embedder. The others take a connection and answer a
//! [`ServiceError`] that keeps the typed cause, which a front end maps into
//! its own error (the MCP server's `from_service` answers each exactly as its
//! own mapping did); [`write_submission`] wraps it in a
//! [`WriteSubmissionError`], which adds one coded refusal.
//!
//! What decides WHETHER a claim is written stays in the MCP server: the
//! exact-resubmit probe, the novelty gate and the truth seeding (the REST
//! write is deliberately raw and does not call this module).

use std::future::Future;

use epigraph_core::{
    AgentId, Claim, ClaimId, Evidence, EvidenceType, Methodology, ReasoningTrace, TraceInput,
};
use epigraph_crypto::ContentHasher;
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{ClaimRepository, EdgeRepository, EvidenceRepository, ReasoningTraceRepository};
use serde_json::json;
use sqlx::{Acquire, PgConnection};

use crate::ctx::{author_write_authority, Ctx, ServiceHost};
use crate::ds_auto;
use crate::errors::{db_caller_error, internal_error, internal_error_logged, Fault, ServiceError};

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
        false,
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
/// `staged` stores a claim this inserts as a candidate (migration 417, backlog
/// d24e7189); its verb-edge is not one. An existing claim keeps its state.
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
    staged: bool,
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
    if staged {
        epigraph_db::CandidateStateRepository::arm_candidate_writes(&mut *conn)
            .await
            .map_err(internal_error)?;
    }
    let (claim, was_created) =
        ClaimRepository::create_or_get_signed(&mut *conn, viewer, claim, decl, signer_agent_id)
            .await
            .map_err(internal_error)?;
    if staged {
        epigraph_db::CandidateStateRepository::disarm_candidate_writes(&mut *conn)
            .await
            .map_err(internal_error)?;
    }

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
        // With its cause, so a front end can tell a lost lock conflict (which
        // it answers as the retry it is) from a fault.
        internal_error_logged(
            format!(
                "{tool_name}: the claim's Dempster-Shafer belief could not be wired. The \
                 submission was rolled back and nothing was written; retrying is safe."
            ),
            e,
        )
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

/// One submission, as [`write_submission`] writes it: a front end's validated
/// and resolved input, borrowed. What the front end decided before the write
/// (the novelty gate, the truth seeded into `claim`) arrives as values.
#[derive(Debug, Clone)]
pub struct Submission<'a> {
    /// The author (`claims.agent_id`), whose viewer stamped the transaction.
    pub agent_id: uuid::Uuid,
    /// [`Self::agent_id`], typed.
    pub agent_id_typed: AgentId,
    /// The server's agent, whose key signs the claim and its evidence.
    pub signer_agent_id: uuid::Uuid,
    /// The server's public key.
    pub pub_key: [u8; 32],
    /// The caller's confidence, in `[0, 1]`.
    pub confidence: f64,
    /// The weight the DS wiring discounts that confidence by.
    pub weight: f64,
    /// The claim to insert, content-hashed and signed.
    pub claim: &'a Claim,
    /// The labels to union onto the claim, already validated.
    pub labels: &'a [String],
    /// The methodology's trust bucket.
    pub methodology: Methodology,
    /// The methodology string as submitted, kept verbatim on the trace.
    pub submitted_methodology: &'a str,
    /// The `reasoning_traces.reasoning_type` of that string.
    pub reasoning_type: &'static str,
    /// The caller's reasoning, when it gave one.
    pub reasoning: Option<&'a str>,
    /// The evidence body.
    pub evidence_data: &'a str,
    /// The evidence type, parsed.
    pub evidence_type: &'a EvidenceType,
    /// The caller's source URL, stored in `evidence.source_url`.
    pub source_url: Option<&'a str>,
    /// The resolved `visibility` / `group_id` (docs/tenancy/claim-visibility-controls.md).
    pub tenancy: &'a epigraph_db::ResolvedWriteDecl,
    /// How the front end's write path classified this submission: the
    /// properties recorded on its verb-edge (backlog c9e81bb0).
    pub gate: serde_json::Map<String, serde_json::Value>,
    /// Store the claim as a candidate for review (backlog d24e7189).
    pub staged: bool,
}

/// What [`write_submission`] wrote.
#[derive(Debug)]
pub struct WrittenSubmission {
    /// The canonical claim: the one inserted, or the existing one a
    /// content-hash hit answered with.
    pub claim: Claim,
    /// Whether this submission inserted it.
    pub was_created: bool,
    /// The DS wiring's result, on a creation only.
    pub ds: Option<ds_auto::DsAutoResult>,
    /// Where the claim actually is (an existing claim keeps its own, D-V4).
    pub tenancy: epigraph_db::WriteTenancyReport,
}

/// Why [`write_submission`] wrote nothing.
#[derive(Debug, thiserror::Error)]
pub enum WriteSubmissionError {
    /// The claim already exists with this content and already holds this
    /// `evidence_data` in the evidence row's tenancy, so the new evidence row
    /// duplicates one it has (backlog 24719c37). The caller's input: a front
    /// end names the claim and the input to change.
    #[error("claim {claim_id} already holds this evidence_data")]
    EvidenceDataAlreadyOnClaim {
        /// The existing claim.
        claim_id: uuid::Uuid,
    },
    /// Any other failure, by class.
    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// This submission's evidence row for `claim_id`, signed by this server: the
/// submission's own claim, or the existing claim it corroborates.
#[must_use]
pub fn submission_evidence(server: &Ctx, sub: &Submission<'_>, claim_id: ClaimId) -> Evidence {
    let evidence_hash = ContentHasher::hash(sub.evidence_data.as_bytes());
    // `Evidence::agent_id` IS `evidence.signer_id` (the table has no author
    // column), and the digest is signed with THIS SERVER's key below. So it names
    // the signer, not the author: naming the author recorded a caller's agent as
    // the signer of a signature it never made, which `SignatureVerifier` then
    // checks against the wrong public key.
    let mut e = Evidence::new(
        AgentId::from_uuid(sub.signer_agent_id),
        sub.pub_key,
        evidence_hash,
        sub.evidence_type.clone(),
        Some(sub.evidence_data.to_string()),
        claim_id,
    );
    e.signature = Some(
        server
            .signer
            .sign_entity(epigraph_crypto::SignedEntity::Evidence, &evidence_hash),
    );
    // The row signature above covers `content_hash` (BLAKE3 of
    // evidence_data) only. A dataset's structured fields (root, manifest
    // digest, counts) get a signature of their own, bound to this row's
    // evidence and claim ids, under the separate `Dataset` signing domain,
    // so the bytes every existing evidence signature covers are unchanged
    // (backlog c8beb101). A no-op for any other evidence type.
    e.evidence_type
        .attest_dataset(e.id, e.claim_id, &server.signer);
    e
}

/// Phase 2 of a submission: every write, on the caller's author-stamped
/// transaction. See the comment at the top of the body for why they share one.
/// The caller COMMITs.
///
/// # Errors
/// [`WriteSubmissionError::EvidenceDataAlreadyOnClaim`] when a content-hash
/// hit repeats evidence the claim already holds, else the failed step's
/// [`ServiceError`]. The caller drops the transaction on either, so nothing is
/// written.
pub async fn write_submission(
    conn: &mut sqlx::PgConnection,
    server: &Ctx,
    viewer: &epigraph_db::visibility::Viewer,
    sub: &Submission<'_>,
    tool_name: &'static str,
) -> Result<WrittenSubmission, WriteSubmissionError> {
    let Submission {
        agent_id,
        agent_id_typed,
        signer_agent_id,
        pub_key,
        confidence,
        weight,
        claim,
        methodology,
        ..
    } = sub;
    let (agent_id, agent_id_typed, signer_agent_id, pub_key, confidence, weight) = (
        *agent_id,
        *agent_id_typed,
        *signer_agent_id,
        *pub_key,
        *confidence,
        *weight,
    );
    // ── THE ONE TRANSACTION THIS SUBMISSION RUNS IN ─────────────────────
    //
    // Claim + labels + Trace + Evidence + the two verb-edges + `update_trace_id`
    // all run on ONE connection stamped from the AUTHOR's viewer. Two defects
    // are closed by the same construction, which is why it is one change:
    //
    // 1. **42501.** Nothing on the MCP path stamped the session GUCs migration
    //    077's policies read, so `epigraph_writable_groups` was `{}` and the
    //    `reasoning_traces` INSERT was refused — on a connection where the claim
    //    INSERT had already been admitted by an orphan `claims_privacy` policy.
    // 2. **Non-atomic writes.** Every step used to take its own pool checkout,
    //    so a refused trace left a COMMITTED claim with no trace, no evidence
    //    and no AUTHORED edge, and returned an error carrying no claim id — the
    //    caller could not even find what it had created.
    //
    // Follows `epigraph-api/src/routes/groups.rs::rotate_key`'s "why the whole
    // body runs on `ScopedPool::begin_as`"; this is that pattern, not a new one.
    //
    // The DS auto-wire is INSIDE it too (see below, before COMMIT). Only the
    // embedding is deliberately outside, below the commit: that is CLAUDE.md's
    // policy (best-effort, post-commit, warn on failure, never block the write),
    // and a provider round trip must not hold a transaction open.

    // Idempotent canonical claim create + its verb-edge (AUTHORED on a
    // creation, CORROBORATED on a dedup hit).
    // The AUTHORED / CORROBORATED / DERIVED_FROM / HAS_TRACE verb-edges are attested at
    // INSERT by this server's key (R-49/R-50); the signer is not their author.
    let edge_key = server.edge_signing_key().await?;
    let (claim, was_created) = create_claim_idempotent_gated(
        &mut *conn,
        viewer,
        claim,
        Some(signer_agent_id),
        tool_name,
        Some(edge_key),
        sub.tenancy.decl,
        Some(sub.gate.clone()),
        sub.staged,
    )
    .await?;
    let claim_uuid = claim.id.as_uuid();
    let tenancy = claim_tenancy_report(&mut *conn, claim_uuid, sub.tenancy, was_created).await?;

    // Already validated above, before the claim write. This call can now only
    // fail for server-side reasons; `db_caller_error` keeps those
    // INTERNAL_ERROR while still reporting a caller-caused `InvalidData`
    // correctly if a future label rule is added to the repo layer. Inside the
    // transaction, so a rejected label no longer leaves a labelled-nothing claim.
    if !sub.labels.is_empty() {
        ClaimRepository::update_labels_conn(&mut *conn, claim_uuid, sub.labels, &[])
            .await
            .map_err(db_caller_error)?;
    }

    // Build Evidence + Trace from this submission. Both are noun-claims with
    // their own UUIDs and signatures regardless of was_created.
    let evidence_with_sig = submission_evidence(server, sub, claim.id);

    let explanation = sub.reasoning.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Claim submitted via MCP with {} methodology",
            sub.submitted_methodology
        )
    });
    let trace = ReasoningTrace::new(
        agent_id_typed,
        pub_key,
        *methodology,
        vec![TraceInput::Evidence {
            id: evidence_with_sig.id,
        }],
        confidence,
        explanation,
    );

    // Persist Trace + Evidence on every submission. In the transaction: a
    // refusal here now rolls the claim back instead of committing it as an
    // orphan.
    //
    // The trace's reasoning_type comes from the SUBMITTED string, not the
    // coarser `methodology` bucket, so a direct observation is stored as
    // `observational` rather than `statistical` (backlog e207bb6d). The string
    // itself is kept verbatim at `properties.submitted_methodology`. It is the
    // EFFECTIVE string, defaults included: a `batch_submit_claims` entry that
    // omitted `methodology` records `BATCH_DEFAULT_METHODOLOGY`, and a
    // `resolve_backlog_item` call without one records `expert_elicitation`.
    ReasoningTraceRepository::create_with_reasoning_type(
        &mut *conn,
        &trace,
        claim.id,
        sub.reasoning_type,
        Some(sub.submitted_methodology),
    )
    .await
    .map_err(internal_error)?;
    // The caller's URL goes in `evidence.source_url` whatever the evidence
    // type: `empirical` evidence (an `Observation`) has no URL slot of its own,
    // so the column is the only place it can live (backlog 43ab8c73). With
    // the creation BBA's `evidence_id` (below) it is the source identity that
    // lets a later re-sighting of the same page fold as a repeat, not as
    // corroboration (backlog 4c42c0bf).
    EvidenceRepository::create_with_source_url(
        &mut *conn,
        &evidence_with_sig,
        sub.source_url
            .or_else(|| EvidenceRepository::source_url_of(&evidence_with_sig.evidence_type)),
        // The evidence's own edge to the claim, in this transaction (backlog
        // 2d60f619). A submission's evidence supports its claim: its BBA is
        // built with `supports: true`.
        epigraph_db::EvidenceEdge::supports(Some(edge_key)),
    )
    .await
    // Only a content-hash hit can get here with a duplicate: the claim
    // already holds this `evidence_data` in the evidence row's tenancy (the
    // per-owner de-duplication, migration 171). A named refusal, not an
    // internal error (backlog 24719c37); the caller drops the transaction,
    // so the label merge and the trace above are undone with it.
    .map_err(|e| match e {
        epigraph_db::DbError::DuplicateKey { .. } => {
            WriteSubmissionError::EvidenceDataAlreadyOnClaim {
                claim_id: claim_uuid,
            }
        }
        other => internal_error(other).into(),
    })?;

    // Verb-edges: every submission references its own Evidence + Trace.
    // Emitted on both branches per the architecture doc's "re-occurrence
    // = new edge" rule (S3a Task 6, fix #1).
    // The was_created marker on properties lets queries distinguish
    // first-create from resubmit edges.
    //
    // SAVEPOINT-wrapped rather than `let _ =`: inside a transaction a failed
    // INSERT aborts everything that follows, so a swallowed edge error would
    // surface at COMMIT as `current transaction is aborted` with the real cause
    // lost. `emit_verb_edge_best_effort` keeps the architecture doc's
    // best-effort policy without that trade.
    //
    // Note: the API handler at routes/claims.rs still follows the pre-S3a
    // skip-on-resubmit rule. Aligning the API to MCP's accumulating semantics is
    // spec backlog item #10.
    emit_verb_edge_best_effort(
        &mut *conn,
        claim_uuid,
        "claim",
        evidence_with_sig.id.as_uuid(),
        "evidence",
        "DERIVED_FROM",
        Some(serde_json::json!({"was_created": was_created})),
        tool_name,
        Some(edge_key),
    )
    .await?;
    emit_verb_edge_best_effort(
        &mut *conn,
        claim_uuid,
        "claim",
        trace.id.as_uuid(),
        "trace",
        "HAS_TRACE",
        Some(serde_json::json!({"was_created": was_created})),
        tool_name,
        Some(edge_key),
    )
    .await?;

    // A resubmit whose canonical claim has NO `trace_id` is a PRE-EXISTING
    // ORPHAN — the residue of a submission that committed the claim and then
    // lost its trace to the 42501. `was_created` is false for it, so the old
    // code skipped `update_trace_id` and returned bare HTTP success forever: the
    // retry a caller performs precisely to repair the row could not repair it.
    // This submission already wrote a fresh Trace and Evidence above, so linking
    // them is the repair. Gated on `trace_id.is_none()` alone, never widened to
    // every resubmit: relinking a claim that already has a canonical trace would
    // rewrite settled provenance.
    let needs_trace_link = was_created || claim.trace_id.is_none();
    if needs_trace_link {
        ClaimRepository::update_trace_id_conn(&mut *conn, claim.id, trace.id)
            .await
            .map_err(internal_error)?;
    }

    // DS auto-wire: FIRST-CREATE ONLY, and that asymmetry with the embed below is
    // deliberate. Re-running it on an existing claim would combine the same mass
    // into the same frame twice, so a resubmit must not; re-embedding a claim that
    // has no vector is idempotent and is the only way a repaired orphan becomes
    // recallable again.
    //
    // IN THIS TRANSACTION, BEFORE COMMIT, AND A FAILURE FAILS THE SUBMISSION.
    // `claim_frames`, `mass_functions`, the cached-belief `UPDATE claims` and the
    // `truth_value` derived from the pignistic land with the claim or not at all.
    // It used to run post-commit and warn-only, so a wiring failure returned
    // success with `belief: null` over a committed claim that had no BBA: partial
    // state behind a success response. See
    // `wire_ds_for_new_claim_in_tx` for why that is now safe to make
    // fatal, and why retrying is safe.
    let ds = if was_created {
        Some(
            wire_ds_for_new_claim_in_tx(
                &mut *conn,
                viewer,
                agent_id,
                claim_uuid,
                ds_auto::DsAutoInput {
                    confidence,
                    weight,
                    supports: true,
                    // The caller's confidence, not the declared type's
                    // (backlog 331f7e57); the declared type is on the
                    // evidence row below.
                    evidence_type: Some(
                        epigraph_engine::calibration::AGENT_ASSESSMENT_EVIDENCE_TYPE,
                    ),
                    // Written above in this transaction, so the FK holds.
                    evidence_id: Some(evidence_with_sig.id.as_uuid()),
                },
                /* persist_truth_from_pignistic */ true,
                tool_name,
            )
            .await?,
        )
    } else {
        // Resubmit (Option B): verb-edges already emitted above, and the canonical
        // trace stays as it is unless the claim had none (the orphan-repair arm
        // above). No DS: canonical truth was set on first create.
        None
    };

    Ok(WrittenSubmission {
        claim,
        was_created,
        ds,
        tenancy,
    })
}
