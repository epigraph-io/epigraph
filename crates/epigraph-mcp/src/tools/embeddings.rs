//! `embedding_neighborhood_density` MCP tool. Wraps the HTTP endpoint
//! `POST /api/v1/embeddings/neighborhood-density` so MCP clients (EpiClaw,
//! the nightly theme-maintenance workflow) can query density without an HTTP
//! detour. Per design 2026-05-18-cross-source-anchor §Component 0a.

#![allow(clippy::wildcard_imports)]

use rmcp::model::*;
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::BTreeMap;

use epigraph_db::BackfillText;

use crate::errors::{internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EmbeddingNeighborhoodDensityParams {
    /// Free-text query — embedded server-side via the configured embedder.
    pub query: String,
    /// Cosine distance radius (0.0 = identical, 1.0 = orthogonal). Default 0.30.
    pub radius: Option<f64>,
    /// Cap on sample size used to compute level/source breakdowns. Default 500.
    pub max_sample: Option<i64>,
}

/// # Tenancy (PR-09)
///
/// Both statements moved to `ClaimRepository::embedding_radius_density` /
/// `::embedding_radius_breakdown` and are viewer-filtered. Unfiltered, the
/// breakdown histogram was a membership oracle over the whole corpus: it
/// answered "is there private material near this topic, and of what level and
/// source type" for any caller-chosen probe, without returning an id.
pub async fn embedding_neighborhood_density(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: EmbeddingNeighborhoodDensityParams,
) -> Result<CallToolResult, McpError> {
    let radius = params.radius.unwrap_or(0.30);
    let max_sample = params.max_sample.unwrap_or(500).clamp(1, 5000);

    let embedding = server
        .embedder
        .generate(&params.query)
        .await
        .map_err(|e| crate::errors::internal_error_logged("embed failed", e))?;
    let embedding_dim = embedding.len() as u32;
    let embedding_str = epigraph_db::pgvector_literal(&embedding);

    let mut read = server
        .read_as(viewer, "embedding_neighborhood_density")
        .await?;
    let (n_claims, mean_opt, median_opt) = epigraph_db::ClaimRepository::embedding_radius_density(
        &mut *read,
        viewer,
        &embedding_str,
        radius,
    )
    .await
    .map_err(internal_error)?;
    let mean_similarity = mean_opt.unwrap_or(0.0);
    let median_similarity = median_opt.unwrap_or(0.0);

    let breakdown_rows = epigraph_db::ClaimRepository::embedding_radius_breakdown(
        &mut *read,
        viewer,
        &embedding_str,
        radius,
        max_sample,
    )
    .await
    .map_err(internal_error)?;

    let mut by_level: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_source_type: BTreeMap<String, i64> = BTreeMap::new();
    for (lvl, src) in &breakdown_rows {
        let l = lvl.clone().unwrap_or_else(|| "unknown".into());
        let s = src.clone().unwrap_or_else(|| "unknown".into());
        *by_level.entry(l).or_insert(0) += 1;
        *by_source_type.entry(s).or_insert(0) += 1;
    }

    let sparsity = 1.0 / (1.0 + (n_claims as f64) / 200.0);

    let body = serde_json::json!({
        "n_claims": n_claims,
        "mean_similarity": mean_similarity,
        "median_similarity": median_similarity,
        "sparsity": sparsity,
        "by_level": by_level,
        "by_source_type": by_source_type,
        "radius": radius,
        "embedding_dim": embedding_dim,
    });

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&body).map_err(internal_error)?,
    )]))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BackfillEmbeddingsParams {
    /// Max claims to embed this run (default 200, clamped to 1..=2000). The
    /// selection is ordered oldest-first so repeated scheduled runs drain the
    /// backlog monotonically.
    pub limit: Option<i64>,
    /// When true, only count how many claims need embeddings and write nothing
    /// (safe to run with no OpenAI key). Default false.
    pub dry_run: Option<bool>,
    /// Claim UUIDs whose text to send to the provider although they are due to
    /// be sealed. They are taken first. A sealed claim is never sent.
    pub send_held: Option<Vec<String>>,
}

/// `backfill_embeddings` — generate and store the missing `claims.embedding`
/// vector for current, non-telemetry claims that lack one.
///
/// This is the server-side, MCP-executable counterpart to the `embed_backfill`
/// CLI binary: it lets the scheduled decomposition-cycle task close the
/// embedding gap (the `is_current AND embedding IS NULL` population the
/// embedding-policy invariant in CLAUDE.md tracks) without shelling out. It is
/// the `embed` stage of the decompose→embed→cross-source-match pipeline; the
/// `decompose` stage stays the prepaid-LLM CLI primitive (no LLM provider is
/// registered in the MCP process) and `cross-source-match` is already exposed
/// as `find_cross_source_matches`.
///
/// Selection reuses `ClaimRepository::find_claims_needing_embeddings`, which
/// excludes host-provenance telemetry and `is_current = false` rows per the
/// invariant. A failure on one claim is reported, not fatal, as in the CLI.
/// Every selected claim counts in `embedded` or `failed`, see below, except one
/// that a seal came to hold since the selection; the CLI counts a claim that is
/// no longer owed a vector in neither.
///
/// # A claim that is due to be sealed is held
///
/// Its text is not sent, and it does not use up `limit`. `held` counts these
/// claims and `held_claims` names the first 20, each with `until`, the time the
/// hold ends by itself, or null. `send_held` names claims to send all the same.
///
/// # On the maintenance session's connection
///
/// Selection and every store run on `session`'s connection, which
/// `maintenance::maintenance_viewer` has checked can bypass RLS. The gap is
/// corpus-wide, so a per-tenant view would leave every other tenant unembedded.
/// The server's application pool is never named here
/// (`tests/maintenance_tools_spend_only_the_session.rs`).
///
/// # The store checks the claim again
///
/// Each vector is stored with `ClaimRepository::store_backfilled_embedding`, as
/// the `embed_backfill` CLI does. The read of a text and the write of its
/// vector are separated by a provider round trip, and inside it a claim can be
/// edited, sealed, superseded, opted out, labelled telemetry or embedded by
/// another writer. The store takes the row lock, then writes only while the
/// claim still says the text that was sent and is still owed a vector. Any
/// other claim reports `failed` with "store matched no row"; one that was
/// edited is still owed a vector and is selected by the next run.
///
/// # Each text is read just before it is sent
///
/// The selection's own text is not used: by a claim's turn it is up to
/// `limit` provider calls old. `ClaimRepository::claim_text_to_backfill` applies
/// the selection's conditions again. A claim that was sealed, superseded, opted
/// out or marked as telemetry meanwhile, or that another writer embedded, is not
/// sent and counts in `failed`, with "no longer owed an embedding" in `errors`.
/// So `failed` is not only claims to retry.
///
/// # One connection, held across the provider calls; no transaction held
///
/// The session's connection is held for the whole call (up to `limit` = 2000
/// provider round trips) rather than re-leased per store. That keeps the
/// bypass viewer inseparable from its connection, which is what
/// `MaintenanceSession` exists for, and costs one of the small maintenance
/// pool's connections for the duration. No TRANSACTION spans a provider call:
/// each store opens and commits its own.
pub async fn backfill_embeddings(
    server: &EpiGraphMcpFull,
    session: &mut epigraph_db::MaintenanceSession<'_>,
    params: BackfillEmbeddingsParams,
) -> Result<CallToolResult, McpError> {
    let (conn, viewer) = session.split();
    let limit = params.limit.unwrap_or(200).clamp(1, 2000);
    let dry_run = params.dry_run.unwrap_or(false);
    let send_held = params
        .send_held
        .unwrap_or_default()
        .iter()
        .map(|id| crate::errors::parse_uuid(id))
        .collect::<Result<Vec<_>, _>>()?;

    let rows = epigraph_db::ClaimRepository::find_claims_needing_embeddings(
        &mut *conn, viewer, &send_held, limit,
    )
    .await
    .map_err(internal_error)?;
    let candidates = rows.len();

    if dry_run || candidates == 0 {
        let mut held = held_claims(&mut *conn, viewer).await?;
        held.retain(|(claim, _)| !send_held.contains(claim));
        let body = serde_json::json!({
            "candidates": candidates,
            "embedded": 0,
            "failed": 0,
            "held": held.len(),
            "held_claims": held_sample(&held),
            "dry_run": dry_run,
        });
        return Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string_pretty(&body).map_err(internal_error)?,
        )]));
    }

    // A mock embedder (no OPENAI_API_KEY on the server) would fail every
    // `generate`. Fail loudly up front rather than reporting "all failed",
    // so the scheduled task surfaces a config error instead of churning.
    if server.embedder.embeddings_disabled() {
        return Err(invalid_params(
            "embeddings disabled: no OPENAI_API_KEY configured on the MCP server; \
             cannot backfill (re-run with dry_run=true to only count candidates)",
        ));
    }

    let mut embedded = 0usize;
    let mut failed = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (claim_id, _) in rows {
        let content = match epigraph_db::ClaimRepository::claim_text_to_backfill(
            &mut *conn, viewer, claim_id, &send_held,
        )
        .await
        {
            Ok(BackfillText::Send(content)) => content,
            // Reported with the other held claims below.
            Ok(BackfillText::Held) => continue,
            Ok(BackfillText::NotOwed) => {
                failed += 1;
                push_capped(
                    &mut errors,
                    format!("{claim_id}: not sent: no longer owed an embedding"),
                );
                continue;
            }
            Err(e) => {
                failed += 1;
                push_capped(&mut errors, format!("{claim_id}: read failed: {e}"));
                continue;
            }
        };
        match server.embedder.generate(&content).await {
            Ok(vec) => {
                let pgvec = epigraph_db::pgvector_literal(&vec);
                match epigraph_db::ClaimRepository::store_backfilled_embedding(
                    &mut *conn, viewer, claim_id, &content, &pgvec,
                )
                .await
                {
                    Ok(true) => embedded += 1,
                    Ok(false) => {
                        failed += 1;
                        push_capped(
                            &mut errors,
                            format!(
                                "{claim_id}: store matched no row (edited, embedded, deleted, \
                                 sealed, superseded, opted out or labelled telemetry while it \
                                 was being embedded)"
                            ),
                        );
                    }
                    Err(e) => {
                        failed += 1;
                        push_capped(&mut errors, format!("{claim_id}: store failed: {e}"));
                    }
                }
            }
            Err(e) => {
                failed += 1;
                push_capped(&mut errors, format!("{claim_id}: embed failed: {e}"));
            }
        }
    }

    let held = held_claims(&mut *conn, viewer).await?;
    let body = serde_json::json!({
        "candidates": candidates,
        "embedded": embedded,
        "failed": failed,
        "held": held.len(),
        "held_claims": held_sample(&held),
        "dry_run": false,
        "errors": errors,
    });
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&body).map_err(internal_error)?,
    )]))
}

/// The claims owed an embedding that are due to be sealed.
async fn held_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<Vec<epigraph_db::HeldClaim>, McpError> {
    epigraph_db::ClaimRepository::claims_held_for_sealing(conn, viewer)
        .await
        .map_err(internal_error)
}

/// The first 20 held claims, those with no end date (`until` null) first.
fn held_sample(held: &[epigraph_db::HeldClaim]) -> Vec<serde_json::Value> {
    held.iter()
        .take(20)
        .map(|(claim, until)| serde_json::json!({ "claim_id": claim, "until": until }))
        .collect()
}

/// Append to a bounded error sample so a large failing batch does not return a
/// multi-megabyte payload. Caps at 20 entries.
fn push_capped(errors: &mut Vec<String>, msg: String) {
    if errors.len() < 20 {
        errors.push(msg);
    }
}
