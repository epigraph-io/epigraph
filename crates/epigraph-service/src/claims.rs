//! The claim write path's transport-neutral helpers (backlog 371bd58a, split
//! 3 of 93e01896): the best-effort verb-edge emit a submission's transaction
//! runs, and the post-commit, author-stamped embedding store.
//!
//! They were the MCP server's `claim_helper` functions and moved here
//! verbatim; `epigraph-mcp`'s `claim_helper` re-exports them, so every call
//! site there is unchanged. The embed helpers are generic over a
//! [`ServiceHost`] that can also generate an embedding ([`EmbeddingSource`]):
//! the MCP server is one, and answers through its own embedder. The edge
//! helper takes a bare connection and answers a [`ServiceError`], which a
//! front end maps into its own error (the MCP server's `from_service` answers
//! a SAVEPOINT failure exactly as its `internal_error` did).
//!
//! The claim INSERT itself (`create_claim_idempotent`) and `submit_claim`'s
//! write core are still in `epigraph-mcp`: they take a bare connection and
//! are called with `?` inside functions that answer the MCP server's error,
//! which a service function cannot name. See the backlog item's remaining part.

use std::future::Future;

use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{ClaimRepository, EdgeRepository};
use sqlx::{Acquire, PgConnection};

use crate::ctx::{author_write_authority, ServiceHost};
use crate::errors::{Fault, ServiceError};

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
