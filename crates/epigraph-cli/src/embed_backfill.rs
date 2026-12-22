//! The `workflows.goal_embedding` leg of the `embed_backfill` CLI, and its
//! local-space mode ([`connect_local_space`], [`backfill_space`]).
//!
//! Every hierarchical-workflow write path (`ingest_workflow`,
//! `improve_workflow_hierarchy`, `store_workflow`, and the HTTP ingest routes)
//! embeds the goal best-effort: an embedder failure logs a warning and leaves
//! the row's `goal_embedding` NULL, on the stated assumption that "embedding is
//! recoverable via backfill". This module is that backfill. Without it a NULL
//! row is permanently invisible to the three embedding searches over
//! `workflows`, which all filter `goal_embedding IS NOT NULL`.
//!
//! It embeds exactly `workflows.goal`, the text the write paths embed, so a
//! backfilled row lands where a write-path row would.

use sqlx::PgPool;
use uuid::Uuid;

use anyhow::{bail, Context};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimVectorRepository, MissingClaim, RegisteredSpace, WorkflowRepository};
use epigraph_embeddings::{EmbeddingService, LocalSpace, LoopbackProvider, LoopbackSettings};

/// Outcome of one run of the workflows leg.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkflowBackfillSummary {
    /// Rows selected (NULL `goal_embedding`, non-blank goal), at most `limit`.
    pub candidates: usize,
    /// Rows whose `goal_embedding` this run wrote.
    pub written: usize,
    /// Rows that could not be embedded or written; they stay NULL.
    pub failed: usize,
}

/// Embed and store the goal of each `(id, goal)` row, as selected by
/// [`WorkflowRepository::find_needing_goal_embedding`].
///
/// The caller selects first so that it can report a dry run, or skip building
/// a provider when there is nothing to do, without this function. Per-row
/// failures (embedding error, write error, or a row deleted between the select
/// and the update) are counted in `failed` and logged to stderr; they never
/// abort the run, and the row stays NULL for the next one.
pub async fn backfill_workflow_goal_embeddings(
    pool: &PgPool,
    provider: &dyn EmbeddingService,
    rows: Vec<(Uuid, String)>,
) -> WorkflowBackfillSummary {
    let mut summary = WorkflowBackfillSummary {
        candidates: rows.len(),
        ..WorkflowBackfillSummary::default()
    };
    for (workflow_id, goal) in rows {
        match provider.generate(&goal).await {
            Ok(embedding) => {
                match WorkflowRepository::set_goal_embedding(pool, workflow_id, &embedding).await {
                    Ok(n) if n > 0 => summary.written += 1,
                    Ok(_) => {
                        summary.failed += 1;
                        eprintln!("workflow {workflow_id}: store affected 0 rows");
                    }
                    Err(e) => {
                        summary.failed += 1;
                        eprintln!("workflow {workflow_id}: store failed: {e}");
                    }
                }
            }
            Err(e) => {
                summary.failed += 1;
                eprintln!("workflow {workflow_id}: embedding failed: {e}");
            }
        }
    }
    summary
}

/// The provider of the local embedding space `space`, checked against it.
///
/// Refuses a space that is not `local` or is retired, and whatever
/// [`LoopbackProvider::connect`] refuses. It never selects another provider.
///
/// # Errors
/// As above.
pub async fn connect_local_space(
    space: &RegisteredSpace,
    settings: &LoopbackSettings,
) -> anyhow::Result<LoopbackProvider> {
    if space.retired_at.is_some() {
        bail!("embedding space {} is retired", space.name);
    }
    let Some(weights_hash) = space
        .weights_hash
        .clone()
        .filter(|_| space.provider == "local")
    else {
        bail!(
            "embedding space {} belongs to provider {}, not to a local model",
            space.name,
            space.provider
        );
    };
    let provider = LoopbackProvider::connect(
        LocalSpace {
            name: space.name.clone(),
            model: space.model.clone(),
            dimension: usize::try_from(space.dimension).context("space dimension")?,
            weights_hash,
        },
        settings,
    )
    .await
    .with_context(|| format!("local embedding provider for space {}", space.name))?;
    tracing::info!(
        provider = "local",
        model = %space.model,
        space = %space.name,
        dim = space.dimension,
        "Embedding service: local model over loopback"
    );
    Ok(provider)
}

/// Outcome of [`backfill_space`] over the claims it tried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpaceBackfillSummary {
    pub written: usize,
    /// Claims retired, sealed or given a vector since they were selected.
    pub skipped: usize,
    /// Each one is named on stderr.
    pub failed: usize,
}

/// Embed the claims owed a vector in `space` with `provider`, oldest first,
/// until `limit` are stored or none is left.
///
/// A claim that fails or is skipped does not count towards `limit`: the run goes
/// on to the claims after it, so a claim that fails every time cannot hold up
/// the ones behind it. When a whole page fails, the run asks whether the
/// provider still answers and stops if it does not.
///
/// # Errors
/// When a page of claims cannot be read.
pub async fn backfill_space(
    pool: &PgPool,
    viewer: &Viewer,
    provider: &dyn EmbeddingService,
    space: Uuid,
    limit: i64,
) -> anyhow::Result<SpaceBackfillSummary> {
    let mut summary = SpaceBackfillSummary::default();
    let wanted = usize::try_from(limit).context("--limit must not be negative")?;
    let mut last: Option<MissingClaim> = None;
    while summary.written < wanted {
        let page =
            ClaimVectorRepository::find_claims_missing(pool, viewer, space, last.as_ref(), limit)
                .await
                .context("find claims missing from the space")?;
        if page.is_empty() {
            break;
        }
        let before = summary;
        for claim in &page {
            if summary.written == wanted {
                break;
            }
            embed_and_store(pool, provider, space, claim, &mut summary).await;
        }
        if summary.written == before.written && summary.failed > before.failed {
            if let Err(e) = provider.health_check().await {
                eprintln!("stopped: the embedding provider no longer answers: {e}");
                break;
            }
        }
        last = page.into_iter().last();
    }
    Ok(summary)
}

/// Embed one claim, store its vector in `space` and count the outcome in
/// `summary`. A failure is logged to stderr with the claim's id.
pub async fn embed_and_store(
    pool: &PgPool,
    provider: &dyn EmbeddingService,
    space: Uuid,
    claim: &MissingClaim,
    summary: &mut SpaceBackfillSummary,
) {
    let vector = match provider.generate(&claim.content).await {
        Ok(v) => epigraph_db::pgvector_literal(&v),
        Err(e) => {
            summary.failed += 1;
            eprintln!("{}: embedding failed: {e}", claim.id);
            return;
        }
    };
    match ClaimVectorRepository::store_if_missing(pool, claim.id, space, &vector).await {
        Ok(true) => summary.written += 1,
        Ok(false) => summary.skipped += 1,
        Err(e) => {
            summary.failed += 1;
            eprintln!("{}: store failed: {e}", claim.id);
        }
    }
}
