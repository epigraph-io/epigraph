#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{db_caller_error, internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::ds_auto;
use crate::types::*;

use epigraph_core::{
    AgentId, Claim, ClaimId, Evidence, EvidenceType, Methodology, ReasoningTrace, TraceInput,
    TruthValue,
};
use epigraph_crypto::ContentHasher;
use epigraph_db::{
    ClaimRepository, EvidenceRepository, HybridHit, ReasoningTraceRepository, WorkflowRepository,
};

use crate::embed::{HYBRID_CANDIDATE_POOL, HYBRID_RRF_K, RECALL_MATCH_MIN_SIMILARITY};
use epigraph_db::pgvector_literal;
use epigraph_engine::recall::{ann_page_is_sparse, rrf_merge, theme_leg_on, RecallRoute, ThemeLeg};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

pub async fn memorize(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: MemorizeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    // Same content cap as submit_claim and the HTTP twins, checked before the
    // author is resolved, the content is embedded, or anything is written.
    crate::tools::claims::check_claim_content_length(&params.content)?;
    // The caller's confidence: refused, not clamped, before anything is resolved.
    let confidence = crate::errors::unit_interval("confidence", params.confidence.unwrap_or(0.7))?;
    // Author = the request's principal (batch H-b, D1); signer = this server.
    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();
    let agent_id_typed = AgentId::from_uuid(agent_id);
    let signer_typed = AgentId::from_uuid(server.signer_agent_id().await?);
    let pub_key = server.signer.public_key();
    let mut tags = params.tags.unwrap_or_default();

    // Validate the caller's tags BEFORE anything is written (backlog
    // f6310444). `tags` become `claims.labels` via `update_labels` further
    // down, which refuses unexpanded shell syntax at the repo layer — but that
    // call sits after `create_claim_idempotent` and its failure used to be
    // swallowed into a `tracing::warn!`, so `memorize(tags =
    // ["claude-memory", "group:$EPICLAW_GROUP_ID"])` returned SUCCESS with the
    // claim stored and ALL tags dropped. That is strictly worse than the
    // corruption the guard exists to stop: a mislabelled claim is findable by
    // sweeping for `$`, whereas a silently untagged one is indistinguishable
    // from a claim never meant to be grouped — the second consequence the
    // backlog report names. Refusing the call outright makes the failure
    // visible to the caller that can still fix it.
    epigraph_db::reject_unexpanded_labels(&tags).map_err(db_caller_error)?;

    // Visibility, before the novelty gate and before any transaction (see
    // `tools::claims::prepare_submission`, which does the same).
    let tenancy = crate::claim_helper::resolve_claim_visibility(
        server,
        agent_id,
        params.visibility.as_deref(),
        params.group_id.as_deref(),
    )
    .await?;

    // The served agent-assessment weight (`CALIBRATION_PATH`, else the
    // compiled-in copy), as `submit_claim` resolves its own: a literal here
    // ignored an operator's retune (backlog 26a12f41). The caller's confidence
    // is an agent assessment (backlog 331f7e57); the evidence row below is
    // `EvidenceType::Testimony` (DB tag `testimony`).
    let weight = epigraph_engine::calibration::agent_assessment_weight();
    let raw_truth = (confidence * weight).clamp(0.01, 0.99);
    let truth_value = TruthValue::clamped(raw_truth);

    let mut claim = Claim::new(params.content.clone(), agent_id_typed, pub_key, truth_value);
    let content_hash = ContentHasher::hash(params.content.as_bytes());
    claim.content_hash = content_hash;
    claim.signature = Some(
        server
            .signer
            .sign_entity(epigraph_crypto::SignedEntity::Claim, &claim.content_hash),
    );

    // Write-side semantic novelty gate (backlog 1bcaed94, Task 6.4) — same
    // shape as `submit_claim`'s wiring, see `crate::tools::novelty_gate`
    // module docs for the full rationale (content-hash check first so an
    // exact resubmit is unaffected; gate only runs on genuinely new content).
    // Both reads run as the caller (see `submit_claim`).
    let is_exact_resubmit =
        crate::tools::novelty_gate::exact_resubmit_probe(server, viewer, &content_hash, agent_id)
            .await?;
    let mut pending_embedding: Option<String> = None;
    let mut gate_skipped: Option<crate::tools::novelty_gate::GateSkip> = None;
    let mut near_duplicate: Option<(uuid::Uuid, Option<f64>)> = None;
    // Recorded on the AUTHORED edge for `memory_health_stats` (c9e81bb0).
    let mut gate = crate::tools::novelty_gate::GateTelemetry::exact_resubmit();
    if !is_exact_resubmit {
        let novelty_threshold = params
            .novelty_threshold
            .unwrap_or(crate::tools::novelty_gate::DEFAULT_NOVELTY_THRESHOLD);
        match crate::tools::novelty_gate::decide(
            server,
            viewer,
            server.embedder.as_ref(),
            &params.content,
            novelty_threshold,
            // memorize's `tags` ARE its labels (persisted below), so a
            // status-tagged memory gets the same bypass as submit_claim.
            &tags,
        )
        .await
        {
            // As in `submit_claim`: insert unchecked, and say so (8482b8fc).
            Err(skip) => {
                gate_skipped = Some(skip);
                gate = crate::tools::novelty_gate::GateTelemetry::skipped(skip);
            }
            Ok(verdict) => {
                // Measured against the neighbours the claim's own audience can
                // read: the AUTHORED edge carrying it has that audience.
                gate = crate::tools::novelty_gate::GateTelemetry::of_verdict(&verdict, &tenancy);
                let crate::tools::novelty_gate::GateVerdict {
                    decision,
                    embedding: pgvec,
                    nearest_distance,
                    ..
                } = verdict;
                // Kept on every decision: a near-duplicate that may not
                // corroborate is inserted below and reuses it.
                pending_embedding = Some(pgvec);
                if let crate::tools::novelty_gate::GateDecision::ReturnExisting(existing_id) =
                    decision
                {
                    near_duplicate = Some((existing_id, nearest_distance));
                }
                if matches!(
                    decision,
                    crate::tools::novelty_gate::GateDecision::InsertFlagged
                ) && !tags.iter().any(|t| t == "near-duplicate")
                {
                    tags.push("near-duplicate".to_string());
                }
            }
        }
    }

    // A semantic duplicate CORROBORATES the claim it duplicates (backlog
    // 4f4c6175): this memory is attached to it as testimony evidence, with its
    // BBA and an AUTHORED edge, and no claim row is written. When the caller may
    // not attach there (backlogs 5578f693, fef24216) the memory is inserted
    // below as the caller's own claim, tagged `near-duplicate` when its readers
    // may read the match. See
    // `novelty_gate::corroborate`.
    let mut corroboration: Option<crate::types::Corroboration> = None;
    if let Some((existing_id, distance)) = near_duplicate {
        // The memory's own wording is the testimony: it is the one thing this
        // call says about the claim. Its tags are not written (they would be
        // labels on a claim the caller does not own).
        let evidence_text = format!(
            "Memory corroborating this claim, stored via MCP memorize tool: {}",
            params.content
        );
        let evidence_hash = ContentHasher::hash(evidence_text.as_bytes());
        let mut evidence = Evidence::new(
            signer_typed,
            pub_key,
            evidence_hash,
            EvidenceType::Testimony {
                source: "mcp-memorize".to_string(),
                testified_at: chrono::Utc::now(),
                verification: None,
            },
            Some(evidence_text),
            ClaimId::from_uuid(existing_id),
        );
        evidence.signature = Some(
            server
                .signer
                .sign_entity(epigraph_crypto::SignedEntity::Evidence, &evidence_hash),
        );
        let outcome = crate::tools::novelty_gate::corroborate(
            server,
            viewer,
            author,
            existing_id,
            crate::tools::novelty_gate::CorroboratingEvidence {
                evidence: &evidence,
                source_url: None,
                strength: confidence,
                tenancy: &tenancy,
                distance,
                tool: "memorize",
            },
        )
        .await?;
        if let crate::tools::novelty_gate::CorroborationOutcome::Attached { evidence_id } = outcome
        {
            let existing =
                crate::tools::novelty_gate::read_back_existing(server, viewer, existing_id).await?;
            let deduplicated = memorize_dedup_block(
                DedupBy::NoveltyGate,
                existing_id,
                &MemorizeInputs {
                    confidence_supplied: params.confidence.is_some(),
                    tags_supplied: !tags.is_empty(),
                    novelty_threshold_supplied: params.novelty_threshold.is_some(),
                    provenance_written: evidence_id.is_some(),
                },
            );
            return success_json(&MemorizeResponse {
                claim_id: existing_id.to_string(),
                // The existing claim's own: a corroboration never writes it.
                truth_value: existing.truth_value.value(),
                embedded: false,
                tags,
                belief: None,
                plausibility: None,
                pignistic_prob: None,
                deduplicated: Some(deduplicated),
                visibility: None,
                owner_group_id: None,
                visibility_note: None,
                atomicity: crate::types::AtomicityWarning::for_content(&params.content),
                gate_skipped: None,
                corroboration: Some(outcome.report(existing_id)),
            });
        }
        // Tagged only when the memory's readers may read the match too
        // (`novelty_gate::neighbour_covers_write`).
        if outcome.flags_near_duplicate() && !tags.iter().any(|t| t == "near-duplicate") {
            tags.push("near-duplicate".to_string());
        }
        corroboration = Some(outcome.report(existing_id));
    }

    // ── THE ONE TRANSACTION THIS SUBMISSION RUNS IN ─────────────────────
    // Identical construction, identical reasoning and the same two defects as
    // `tools::claims::submit_claim` — see the long comment at that call site for
    // why claim + labels + Trace + Evidence + `update_trace_id` + the DS auto-wire
    // must share one author-stamped transaction, and why only the embedding stays
    // outside it.
    let mut tx = crate::claim_helper::begin_author_stamped_tx_for(
        server,
        author,
        "memorize",
        tenancy.operator_grant.as_ref(),
    )
    .await?;
    // See `tools::claims::submit_claim_response`: a D-V3 team is read through
    // for this write only.
    let granted =
        crate::claim_helper::write_viewer(server, viewer, author.agent_id(), &tenancy).await?;
    let viewer = granted.as_ref().unwrap_or(viewer);

    // Idempotent canonical claim create + AUTHORED verb-edge.
    let (claim, was_created) = crate::claim_helper::create_claim_idempotent_gated(
        &mut tx,
        viewer,
        &claim,
        Some(signer_typed.as_uuid()),
        "memorize",
        Some(server.edge_signing_key().await?),
        tenancy.decl,
        Some(&gate),
    )
    .await?;
    let claim_uuid = claim.id.as_uuid();
    let tenancy_report =
        crate::claim_helper::claim_tenancy_report(&mut tx, claim_uuid, &tenancy, was_created)
            .await?;

    // Persist tags as claim labels so `query_claims_by_label` can surface them.
    // Apply on dedup-hit too — labels accumulate non-destructively via the repo's
    // SELECT DISTINCT, so re-memorizing existing content with new tags is additive.
    //
    // The failure is PROPAGATED, not warned-and-dropped. A memory whose tags
    // silently vanished is unfindable by the `query_claims_by_label` call the
    // caller stored it for, so reporting success would be a lie; and because
    // `create_claim_idempotent` dedupes on (content_hash, agent_id) and
    // `update_labels_conn` unions labels, a caller that retries on this error
    // lands on the same claim and gets its tags applied rather than a duplicate.
    // In the transaction now, so a rejected tag set also rolls the claim back
    // rather than leaving an untagged one behind.
    if !tags.is_empty() {
        ClaimRepository::update_labels_conn(&mut tx, claim_uuid, &tags, &[])
            .await
            .map_err(db_caller_error)?;
    }

    // `was_created` alone used to gate the whole provenance block, which is why
    // `memory.rs`'s own doc recorded that a dedup hit "skips Evidence + Trace +
    // update_trace_id + DS + embed". For a claim that is a PRE-EXISTING ORPHAN
    // — committed by a submission whose trace was refused with 42501 — that made
    // every retry return `{"embedded": false}` and HTTP success for a row with
    // no provenance at all, so the retry a caller performs to repair the row
    // could not repair it. The provenance half is now gated on
    // `was_created || claim.trace_id.is_none()`, and the embed below on
    // `was_created || <the canonical row has no vector>` — an orphan lost its
    // embedding to the same refusal, and repairing provenance while leaving
    // `embedding IS NULL` leaves the claim unrecallable. Only DS auto-wire stays
    // gated on `was_created` alone, because re-running it on an existing claim
    // would combine the same mass twice.
    let needs_provenance = was_created || claim.trace_id.is_none();
    if needs_provenance {
        let evidence_text = if tags.is_empty() {
            "Memory stored via MCP memorize tool".to_string()
        } else {
            format!("Memory [{}] stored via MCP memorize tool", tags.join(", "))
        };
        let evidence_hash = ContentHasher::hash(evidence_text.as_bytes());
        // `Evidence::agent_id` is `evidence.signer_id`: the SIGNER of the
        // signature below, which is this server, not the author.
        let mut evidence = Evidence::new(
            signer_typed,
            pub_key,
            evidence_hash,
            EvidenceType::Testimony {
                source: "mcp-memorize".to_string(),
                testified_at: chrono::Utc::now(),
                verification: None,
            },
            Some(evidence_text),
            claim.id,
        );
        evidence.signature = Some(
            server
                .signer
                .sign_entity(epigraph_crypto::SignedEntity::Evidence, &evidence_hash),
        );

        let trace = ReasoningTrace::new(
            agent_id_typed,
            pub_key,
            Methodology::Heuristic,
            vec![TraceInput::Evidence { id: evidence.id }],
            confidence,
            format!("Memory stored via memorize tool. Tags: {}", tags.join(", ")),
        );

        ReasoningTraceRepository::create(&mut *tx, &trace, claim.id)
            .await
            .map_err(internal_error)?;
        EvidenceRepository::create(
            &mut *tx,
            &evidence,
            epigraph_db::EvidenceEdge::supports(Some(server.edge_signing_key().await?)),
        )
        .await
        .map_err(internal_error)?;
        ClaimRepository::update_trace_id_conn(&mut tx, claim.id, trace.id)
            .await
            .map_err(internal_error)?;
    }

    // DS auto-wire: FIRST-CREATE ONLY (re-running would combine the same mass
    // twice). The embed below is deliberately NOT gated the same way — see the
    // comment there and `tools::claims::submit_claim`, which carries the long
    // form of both halves.
    //
    // IN THIS TRANSACTION, BEFORE COMMIT, and a failure fails the call: the
    // claim and its `claim_frames` / `mass_functions` / cached-belief
    // `UPDATE claims` land together or not at all. It used to run post-commit and
    // warn-only, which returned success with `belief: null` over a committed claim
    // with no BBA. `memorize` passes `persist_truth_from_pignistic = false` —
    // unlike `submit_claim` it does not derive a `truth_value` from the BBA, so
    // there is no second write to keep consistent with it.
    let ds = if was_created {
        Some(
            crate::claim_helper::wire_ds_for_new_claim_in_tx(
                &mut tx,
                viewer,
                agent_id,
                claim_uuid,
                ds_auto::DsAutoInput {
                    confidence,
                    weight,
                    supports: true,
                    // The caller's confidence is an agent assessment (backlog
                    // 331f7e57), whose served weight is `weight` above. The
                    // evidence row this call wrote is still
                    // `EvidenceType::Testimony` (DB tag `testimony`).
                    evidence_type: Some(
                        epigraph_engine::calibration::AGENT_ASSESSMENT_EVIDENCE_TYPE,
                    ),
                    // memorize takes no source_url, so its evidence row can
                    // carry no source identity; the BBA stays unkeyed.
                    evidence_id: None,
                },
                /* persist_truth_from_pignistic */ false,
                "memorize",
            )
            .await?,
        )
    } else {
        // Option A: a dedup hit. AUTHORED already fired in the helper, and Trace
        // + Evidence + `update_trace_id` ran above IF and only if the canonical
        // claim had no trace. No DS: it would double-count.
        None
    };

    // COMMIT. Everything below this line is post-commit and best-effort.
    tx.commit().await.map_err(internal_error)?;

    // EMBEDDING. `was_created` OR "the canonical row is missing its vector" —
    // the repaired orphan is exactly the row for which those differ, and
    // `submit_claim` carries the full argument. Telemetry and sealed rows are
    // excluded inside `claim_text_if_embedding_missing`; an unreadable answer is
    // treated as "do not embed" and left to the maintenance backfill.
    let embed_text: Option<String> = if was_created {
        Some(params.content.clone())
    } else {
        // As the caller (see `submit_claim`'s twin).
        match crate::claim_helper::claim_text_if_embedding_missing_as_caller(
            server, viewer, claim_uuid,
        )
        .await
        {
            Ok(text) => text,
            Err(e) => {
                tracing::warn!(
                    claim_id = %claim_uuid,
                    "could not read whether the canonical claim still needs an embedding; \
                     skipping the repair embed: {e}"
                );
                None
            }
        }
    };

    // On an AUTHOR-STAMPED connection, reusing the novelty gate's vector when
    // there is one. Identical construction and identical reasoning to
    // `tools::claims::submit_claim`; `claim_helper::embed_claim_author_stamped`
    // carries the long form — in short, the `UPDATE claims SET embedding` is
    // refused on the unstamped pool and the refusal is silent because the embed
    // is best-effort.
    let embedded = match embed_text {
        None => false,
        Some(text) => {
            crate::claim_helper::embed_claim_author_stamped(
                server,
                agent_id,
                claim_uuid,
                &text,
                pending_embedding.take(),
                "memorize",
            )
            .await
        }
    };

    // A dedup hit reports the CANONICAL truth, not this call's raw value.
    let final_truth = if was_created {
        raw_truth
    } else {
        claim.truth_value.value()
    };

    let deduplicated = (!was_created).then(|| {
        memorize_dedup_block(
            DedupBy::ContentHash,
            claim_uuid,
            &MemorizeInputs {
                confidence_supplied: params.confidence.is_some(),
                tags_supplied: !tags.is_empty(),
                novelty_threshold_supplied: params.novelty_threshold.is_some(),
                provenance_written: needs_provenance,
            },
        )
    });

    success_json(&MemorizeResponse {
        claim_id: claim_uuid.to_string(),
        truth_value: final_truth,
        embedded,
        tags,
        belief: ds.as_ref().map(|d| d.belief),
        plausibility: ds.as_ref().map(|d| d.plausibility),
        pignistic_prob: ds.as_ref().map(|d| d.pignistic_prob),
        deduplicated,
        visibility: Some(tenancy_report.visibility.to_string()),
        owner_group_id: Some(tenancy_report.owner_group_id.to_string()),
        visibility_note: tenancy_report.note,
        // Warn-only (backlog 72850d43): the claim above is already committed.
        atomicity: crate::types::AtomicityWarning::for_content(&params.content),
        gate_skipped: gate_skipped.map(|reason| crate::types::GateSkipped { reason }),
        corroboration,
    })
}

/// What [`memorize_dedup_block`] needs to know about one `memorize` call.
struct MemorizeInputs {
    confidence_supplied: bool,
    tags_supplied: bool,
    novelty_threshold_supplied: bool,
    /// Whether this call wrote an Evidence row: on a content-hash hit, an
    /// Evidence + ReasoningTrace, only when the existing claim had no trace (the
    /// orphan repair); on a novelty-gate hit, the corroborating evidence (not
    /// written when the caller's group had attached the same body already).
    provenance_written: bool,
}

/// The `deduplicated` block for a `memorize` answered with an existing claim
/// (backlog a3e63a12). Measured from `memorize` above, and deliberately NOT
/// shared with `submit_claim`'s, because the two paths keep different inputs:
///
/// * [`DedupBy::NoveltyGate`] — the memory CORROBORATES the existing claim
///   (backlog 4f4c6175): its wording is the text of a testimony evidence row on
///   that claim and its confidence that row's BBA, so both are applied; its
///   tags are written nowhere (no claim row; the claim's labels are its
///   owner's). When nothing was written (`provenance_written` false: the same
///   evidence body was already attached by the caller's group), both are
///   discarded too.
/// * [`DedupBy::ContentHash`] — `update_labels_conn` UNIONS the tags in
///   (applied). Unlike `submit_claim`, `memorize` writes an Evidence +
///   ReasoningTrace on a dedup hit ONLY when the existing claim has no trace, so
///   `confidence` is applied (recorded on that trace) in that case and written
///   nowhere otherwise. The DS auto-wire never runs on a hit, so the belief is
///   unchanged either way. `novelty_threshold` is never consulted on an exact
///   resubmit.
///
/// Only supplied inputs are listed; on a novelty-gate hit `novelty_threshold`
/// decided the hit and is listed in neither.
fn memorize_dedup_block(
    by: DedupBy,
    existing_claim_id: uuid::Uuid,
    i: &MemorizeInputs,
) -> Deduplicated {
    let mut applied: Vec<&'static str> = Vec::new();
    let mut discarded: Vec<&'static str> = Vec::new();
    match by {
        DedupBy::NoveltyGate => {
            let evidence_inputs = if i.provenance_written {
                &mut applied
            } else {
                &mut discarded
            };
            evidence_inputs.push("content");
            if i.confidence_supplied {
                evidence_inputs.push("confidence");
            }
            if i.tags_supplied {
                discarded.push("tags");
            }
        }
        DedupBy::ContentHash => {
            if i.tags_supplied {
                applied.push("tags");
            }
            if i.confidence_supplied {
                if i.provenance_written {
                    applied.push("confidence");
                } else {
                    discarded.push("confidence");
                }
            }
            if i.novelty_threshold_supplied {
                discarded.push("novelty_threshold");
            }
        }
    }
    Deduplicated {
        by,
        existing_claim_id: existing_claim_id.to_string(),
        inputs_applied: applied,
        inputs_discarded: discarded,
    }
}

/// Parse the optional `agent_id` recall scope filter. A present-but-invalid
/// UUID is an ERROR, never a silently dropped filter — silently ignoring it
/// would widen recall to every agent (a scope bypass) while the caller
/// believes the results are scoped. Blank/whitespace is treated as absent.
fn parse_agent_filter(raw: Option<&str>) -> Result<Option<uuid::Uuid>, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => uuid::Uuid::parse_str(s)
            .map(Some)
            .map_err(|e| format!("invalid agent_id {s:?}: {e}")),
    }
}

pub async fn recall(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RecallParams,
) -> Result<CallToolResult, McpError> {
    // Generate the query embedding ONCE up front. Reused for both the claims
    // dense leg and (when requested) the workflows ANN leg — recall must not
    // re-embed the same query text twice (see `recall_post_embed`/workflows
    // leg below). `None` on embedder failure degrades both legs: claims fall
    // back to lexical-only (existing behavior) and the workflows leg is
    // skipped entirely (there is no lexical fallback for goal_embedding).
    let pgvec_opt = match server.embedder.generate(&params.query).await {
        Ok(v) => Some(pgvector_literal(&v)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                query = %params.query,
                "recall: embedder failed; degrading to lexical-only claims leg, no workflows leg"
            );
            None
        }
    };

    recall_post_embed(server, viewer, params, pgvec_opt).await
}

/// Post-embedding pipeline: shared by `recall` and the
/// `__test_only::recall_with_pgvec` entry point that lets integration tests
/// skip the OpenAI embedder (no API key available in CI / sandbox), mirroring
/// `workflows.rs`'s `find_workflow`/`find_workflow_post_embed` split.
///
/// Recomputes `limit`/`min_truth` from `params` internally so the two
/// extraction sites cannot drift.
async fn recall_post_embed(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RecallParams,
    pgvec_opt: Option<String>,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let min_truth = params.min_truth.unwrap_or(0.3);
    let agent_filter = parse_agent_filter(params.agent_id.as_deref()).map_err(invalid_params)?;
    let offset = params.offset.unwrap_or(0).max(0);
    let tags = params.tags;
    let tags_opt: Option<&[String]> = if tags.is_empty() { None } else { Some(&tags) };

    // Route (backlog a47df8ed). Omitted is `Similarity`, the page this tool
    // served before the parameter existed; the engine's `RecallRoute` has no
    // `Default` precisely so that each surface picks its own.
    let route: RecallRoute = params
        .route
        .map(Into::into)
        .unwrap_or(RecallRoute::Similarity);
    if route != RecallRoute::Similarity {
        refuse_unscoped_theme_route(
            route,
            &tags,
            agent_filter,
            offset,
            params.theme_id.is_some() || params.theme_label.is_some(),
            params.include_workflows,
        )?;
    }

    // Every read of the page (theme, lens, retrieval, workflows leg, belief,
    // dispute and diversity post-passes) on ONE connection stamped with the
    // caller's viewer, taken after the query embedding: on the plain pool row
    // security admits public rows only, so a member's own group-private
    // claims would never be recalled.
    let mut read = server.read_as(viewer, "recall").await?;

    // Theme scope (backlog c95a2509). Resolved up front, and fails closed on
    // every ambiguity — see `themes::resolve_theme_selector`. Sharing that
    // resolver with `get_theme` is what makes `theme_label` mean the same thing
    // on both tools.
    let theme = crate::tools::themes::resolve_theme_selector(
        &mut read,
        viewer,
        params.theme_id.as_deref(),
        params.theme_label.as_deref(),
    )
    .await?;
    let theme_filter = theme.as_ref().map(|t| t.id);

    // The workflows leg is the fourth candidate-producing surface on this tool,
    // and it is the one a theme filter CANNOT be pushed into: `workflows` rows
    // carry no `theme_id`, so a theme-scoped recall that still ran that leg
    // would hand back unthemed workflow hits inside a result the caller asked
    // to be confined to one theme. Rejecting is chosen over silently skipping
    // the leg because a caller who passed `include_workflows=true` asked for
    // something this combination cannot deliver, and a quietly-dropped option
    // is the failure mode the `since`-window work already had to stamp out on
    // this surface.
    if theme_filter.is_some() && params.include_workflows {
        return Err(invalid_params(
            "theme_id/theme_label cannot be combined with include_workflows=true: workflows carry \
             no theme_id, so the workflow hits could not be confined to the theme. Drop one.",
        ));
    }

    // Paging and the workflows leg are likewise incompatible. The two hit lists
    // are disjoint id-spaces RRF-merged in Rust after the SQL page; an offset
    // applied to the claims leg alone would re-serve the same top workflows on
    // every page, and there is no ranking continuity to offset them by.
    if offset > 0 && params.include_workflows {
        return Err(invalid_params(
            "offset cannot be combined with include_workflows=true: offset pages the claims \
             ranking, and the workflows leg has no page-consistent counterpart, so the same \
             workflows would reappear on every page.",
        ));
    }

    // Resolve the optional (frame, perspective) lens up front (both-or-neither,
    // parse, existence) so the bulk retrieval / ranking / min_truth path — all
    // unchanged by the lens (retrieval and ranking stay on similarity/RRF, and
    // min_truth stays on the UNLENSED belief; backlog 14b98adc moved it from
    // `truth_value` to the global DS cache, not to a per-perspective value) —
    // is never entered with a bad lens,
    // and the existence round-trips run ONCE, not per claim.
    // Same up-front-validation rule as the lens below: a malformed
    // `diversity_radius` is rejected BEFORE any retrieval runs, so a caller who
    // mistyped it gets told instead of paying for a page and then losing it.
    let diversity_radius = params
        .diversity_radius
        .map(crate::types::validate_diversity_radius)
        .transpose()
        .map_err(invalid_params)?;

    // Recency preference (backlog 86516894), validated up front for the same
    // reason. A positive weight re-ranks a WINDOW of at least
    // `HYBRID_CANDIDATE_POOL` candidates and cuts it to `limit` after the
    // decay, so a newer claim ranked below the page can enter it; every leg
    // that would otherwise cut to `limit` first (the SQL page on both
    // branches, the theme leg and its fusion) takes `fetch_limit` instead. A
    // weight of 0 fetches exactly the page as before, so its output cannot
    // differ by construction. Refused beside an offset: a re-ranked window has
    // no page continuity, so page 2 could repeat or skip page 1's claims.
    let (recency_weight, half_life_days) =
        crate::types::validate_recency(params.recency_weight, params.half_life_days)
            .map_err(invalid_params)?;
    let recency_on = recency_weight > 0.0;
    if recency_on && offset > 0 {
        return Err(invalid_params(
            "recency_weight > 0 cannot be combined with offset: the decay re-ranks a candidate \
             window before the cut, so pages of it are not continuous. Drop offset, or pass \
             recency_weight 0 to page.",
        ));
    }
    let fetch_limit = if recency_on {
        limit.max(HYBRID_CANDIDATE_POOL)
    } else {
        limit
    };

    let lens = crate::tools::lens::resolve_lens(
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    if let Some((frame_id, perspective_id)) = lens {
        crate::tools::lens::validate_lens_exists(&mut read, viewer, frame_id, perspective_id)
            .await?;
    }

    // Hybrid retrieval: dense (claims.embedding) + lexical (content_tsv), RRF-fused.
    // On embedder failure (pgvec_opt is None), degrade to lexical-only — which,
    // unlike the old ILIKE fallback, still honors tag/agent scope because it
    // filters in SQL.
    //
    // `params.since` is threaded into BOTH branches: the window must not
    // silently widen just because the embedder happened to be down.
    //
    // `theme_filter` and `offset` are threaded into BOTH branches for the same
    // reason: a scope that held on the hybrid path but not on the degrade path
    // would widen to the whole corpus precisely when the embedder is down.
    //
    // `candidates` (backlog 8c511f13) is the hybrid pool's well-matched count
    // before the page cut. The embedder-down path has no ANN candidate pool,
    // so it reports none and the response omits the coverage fields.
    //
    // Route (backlog a47df8ed). `Hierarchical` runs the theme leg IN PLACE of
    // the hybrid page; if it cannot run (no query vector) or fails, the hybrid
    // page is served and `route_used` says `similarity`, the way the engine's
    // routed recall falls back.
    let mut theme_leg: Option<ThemeLeg> = None;
    if route == RecallRoute::Hierarchical {
        if let Some(pgvec) = pgvec_opt.as_deref() {
            match theme_leg_on(
                &mut read,
                viewer,
                pgvec,
                RECALL_QUERY_DIM,
                fetch_limit as usize,
                params.since,
            )
            .await
            {
                Ok(leg) => theme_leg = Some(leg),
                Err(e) => tracing::warn!(
                    error = %e,
                    "recall: hierarchical theme leg failed; serving the similarity page"
                ),
            }
        }
    }
    let (mut hits, candidates): (Vec<HybridHit>, Option<epigraph_db::HybridCandidates>) =
        match pgvec_opt.as_deref() {
            // No hybrid pool ran, so there is no coverage to report.
            Some(_) if theme_leg.is_some() => (Vec::new(), None),
            Some(pgvec) => {
                let page = ClaimRepository::search_hybrid_page_conn(
                    &mut read,
                    viewer,
                    pgvec,
                    &params.query,
                    HYBRID_CANDIDATE_POOL,
                    HYBRID_RRF_K,
                    fetch_limit,
                    offset,
                    tags_opt,
                    agent_filter,
                    params.since,
                    theme_filter,
                    RECALL_MATCH_MIN_SIMILARITY,
                )
                .await
                .map_err(internal_error)?;
                (page.hits, Some(page.candidates))
            }
            None => (
                ClaimRepository::search_lexical_scoped_since_in_theme(
                    &mut *read,
                    viewer,
                    &params.query,
                    HYBRID_RRF_K,
                    fetch_limit,
                    offset,
                    tags_opt,
                    agent_filter,
                    params.since,
                    theme_filter,
                )
                .await
                .map_err(internal_error)?,
                None,
            ),
        };
    // `Auto` adds the theme leg only when the hybrid page is sparse by the
    // engine's own test, read off the page's dense similarities (a
    // lexical-only hit counts as 0.0: it is not near the query in embedding
    // space). A failed theme read serves the hybrid page as it is.
    if route == RecallRoute::Auto {
        if let Some(pgvec) = pgvec_opt.as_deref() {
            // The page's rows only: with a recency window `hits` runs past
            // `limit`, and the sparse test is about the page the caller gets.
            let ann = ann_view(&hits[..hits.len().min(limit as usize)]);
            if ann_page_is_sparse(&ann, limit as usize) {
                match theme_leg_on(
                    &mut read,
                    viewer,
                    pgvec,
                    RECALL_QUERY_DIM,
                    fetch_limit as usize,
                    params.since,
                )
                .await
                {
                    Ok(leg) => theme_leg = Some(leg),
                    Err(e) => tracing::warn!(
                        error = %e,
                        "recall: auto theme leg failed; serving the hybrid page alone"
                    ),
                }
            }
        }
    }
    // Merged BEFORE the workflows merge, the `limit` cut and the `min_truth`
    // gate below, so a theme hit competes for the page on rank and is gated
    // like any other claim.
    let theme_on_page: std::collections::HashMap<uuid::Uuid, f64> = match &theme_leg {
        Some(leg) => {
            let (fused, on_page) = fuse_theme_leg(hits, &leg.members, fetch_limit as usize);
            hits = fused;
            on_page
        }
        None => std::collections::HashMap::new(),
    };

    // The page's well-matched claims, by the same rule the pool count uses, so
    // the coverage numerator and denominator count the same kind of row.
    let matched_on_page: std::collections::HashSet<uuid::Uuid> = hits
        .iter()
        .filter(|h| {
            h.in_lexical
                || h.dense_similarity
                    .is_some_and(|s| s >= RECALL_MATCH_MIN_SIMILARITY)
        })
        .map(|h| h.claim_id)
        .collect();

    // Captured BEFORE the min_truth / exclude_contested post-filters shrink the
    // page. `hits.len()` is what SQL could supply for this window, so
    // `== limit` is the exact "another page may exist" signal; the post-filtered
    // `results.len()` is not (a page filtered down to zero is not the end of the
    // walk).
    // Capped at `limit`: with a positive `recency_weight` `hits` is the wider
    // window, and only `limit` of it can reach the page.
    let sql_page_len = (hits.len() as i64).min(limit);

    // Workflows ANN leg (opt-in, backlog 88a09fd2 / Task 6.3). Only runs when
    // BOTH include_workflows=true AND the query embedding succeeded — there is
    // no lexical fallback for workflows.goal_embedding, so on embedder failure
    // this leg is silently absent rather than serving stale/irrelevant rows.
    // Ranked by cosine distance (best first), independent of the claims dense+
    // lexical fusion above; RRF-merged with the claims ranking below using the
    // SAME k constant/formula `search_hybrid_scoped` already uses in SQL for
    // its dense+lexical fusion (`crate::embed::HYBRID_RRF_K`), just applied in
    // Rust across two disjoint (claim vs workflow) ranked lists instead of two
    // legs of one list.
    //
    // Read as the CALLER: a `workflows` row carries its plan's tenancy since
    // migration 183 (ruling R-74), so a member finds its group's workflows and
    // nobody else does.
    let workflow_hits: Vec<epigraph_db::WorkflowGoalEmbeddingHit> = if params.include_workflows {
        match pgvec_opt.as_deref() {
            Some(pgvec) => WorkflowRepository::search_by_goal_embedding_since(
                &mut read,
                viewer,
                pgvec,
                HYBRID_CANDIDATE_POOL,
                params.since,
            )
            .await
            .map_err(internal_error)?,
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    // RRF-merge: claims already carry a fused `rrf_score` from the SQL dense+
    // lexical fusion — that score is used ONLY to establish the claims'
    // relative rank order here (rank 1 = best), then discarded. Each item's
    // merged score is a single `1/(k + rank)` term against its own list;
    // claims and workflows are disjoint id-spaces so nothing sums across
    // lists (unlike the dense+lexical fusion, where the SAME claim can appear
    // in both legs and its two terms sum).
    #[derive(Clone)]
    enum MergedHit {
        Claim(HybridHit),
        Workflow(epigraph_db::WorkflowGoalEmbeddingHit),
    }
    let mut merged: Vec<(f64, MergedHit)> = Vec::with_capacity(hits.len() + workflow_hits.len());
    for (idx, hit) in hits.iter().enumerate() {
        let rank = idx as f64 + 1.0;
        merged.push((
            1.0 / (HYBRID_RRF_K as f64 + rank),
            MergedHit::Claim(hit.clone()),
        ));
    }
    for (idx, hit) in workflow_hits.iter().enumerate() {
        let rank = idx as f64 + 1.0;
        merged.push((
            1.0 / (HYBRID_RRF_K as f64 + rank),
            MergedHit::Workflow(hit.clone()),
        ));
    }
    merged.sort_by(|a, b| b.0.total_cmp(&a.0));

    // Recency decay (backlog 86516894), after the RRF order and before the
    // succession re-rank and the `limit` cut: each item's merged score times
    // `recency_factor` of its age from `created_at` (never `updated_at`, which
    // a belief recompute rewrites corpus-wide). A stable sort, so equal
    // decayed scores keep the RRF order. The decayed value only orders the
    // list; the tuple keeps the merged score, so a workflow hit's reported
    // `rrf_score` is undecayed like a claim's.
    //
    // Claim ages come from one batched, viewer-scoped read of the window. Its
    // error propagates: on the transaction-mode read a failed statement would
    // abort every later read of this page, so it cannot degrade quietly. A
    // claim the read does not return (deleted, or hidden since the page ran)
    // decays as if infinitely old; the per-hit fetch below drops it anyway.
    if recency_on {
        let claim_ids: Vec<uuid::Uuid> = merged
            .iter()
            .filter_map(|(_, h)| match h {
                MergedHit::Claim(c) => Some(c.claim_id),
                MergedHit::Workflow(_) => None,
            })
            .collect();
        let created: std::collections::HashMap<uuid::Uuid, chrono::DateTime<chrono::Utc>> =
            ClaimRepository::get_by_ids_with_labels(&mut *read, viewer, &claim_ids)
                .await
                .map_err(internal_error)?
                .into_iter()
                .map(|(c, _)| (c.id.as_uuid(), c.created_at))
                .collect();
        let now = chrono::Utc::now();
        let factor = |at: Option<chrono::DateTime<chrono::Utc>>| match at {
            Some(at) => {
                let age_days = (now - at).num_seconds() as f64 / 86_400.0;
                crate::types::recency_factor(recency_weight, half_life_days, age_days)
            }
            None => 1.0 - recency_weight,
        };
        let mut keyed: Vec<(f64, (f64, MergedHit))> = merged
            .into_iter()
            .map(|(score, h)| {
                let at = match &h {
                    MergedHit::Claim(c) => created.get(&c.claim_id).copied(),
                    MergedHit::Workflow(w) => Some(w.created_at),
                };
                (score * factor(at), (score, h))
            })
            .collect();
        keyed.sort_by(|a, b| b.0.total_cmp(&a.0));
        merged = keyed.into_iter().map(|(_, item)| item).collect();
    }

    // Temporal-succession re-rank (backlog 3e52ecff), after the RRF order and
    // before the `limit` cut. A claim hit that is the source of an in-force
    // `shifted_to` edge to a current claim also on this list moves to just
    // below that successor, and is marked `deranked_by_shift`. One batched read
    // over the list's own ids, on the same viewer-stamped connection; a hit
    // whose successor is not on the list stays where it is. Degrade-not-fail:
    // a failed read serves the RRF order, and it runs under its own savepoint
    // (`shifted_pairs_degrading`), so on the transaction-mode read a failure
    // does not abort the transaction every later read of this page runs on.
    //
    // Unlike the dispute pass below, which only annotates, this re-orders:
    // succession means the source end is STALE, not contested, so the caller
    // asking for the current value wants the successor first. The moved hit
    // keeps its own scores. It runs before the `limit` cut, so a source moved
    // below a successor in the page's last slot falls off the page, as any
    // hit ranked below the cut does (only possible when workflow hits make
    // the list longer than `limit`).
    let deranked_by_shift: std::collections::HashSet<uuid::Uuid> = {
        let claim_ids: Vec<uuid::Uuid> = merged
            .iter()
            .filter_map(|(_, h)| match h {
                MergedHit::Claim(c) => Some(c.claim_id),
                MergedHit::Workflow(_) => None,
            })
            .collect();
        match shifted_pairs_degrading(&mut read, viewer, &claim_ids).await {
            Ok(pairs) => {
                let pairs: Vec<(uuid::Uuid, uuid::Uuid)> = pairs
                    .into_iter()
                    .map(|p| (p.source_id, p.target_id))
                    .collect();
                derank_below_successors(
                    &mut merged,
                    |(_, h)| match h {
                        MergedHit::Claim(c) => Some(c.claim_id),
                        MergedHit::Workflow(_) => None,
                    },
                    &pairs,
                )
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "temporal succession read failed; serving the page in RRF order"
                );
                std::collections::HashSet::new()
            }
        }
    };
    merged.truncate(limit as usize);

    // Backlog 14b98adc: `min_truth` gates on the DS pignistic probability, not
    // on `claims.truth_value` — which no DS write path refreshes, so a claim
    // refuted by epistemic edges kept passing a gate set against its pre-edge
    // authored value. Resolved in ONE round-trip for the page, BEFORE the loop;
    // a per-hit read would add an N+1 on top of the `get_by_id` below. Only
    // claim hits are looked up: workflows are a different id-space with no DS
    // cache. Degrade-not-fail — a failed lookup yields an empty map, and every
    // hit then falls back to the `truth_value` already in hand.
    let belief_by_claim = {
        let ids: Vec<uuid::Uuid> = merged
            .iter()
            .filter_map(|(_, h)| match h {
                MergedHit::Claim(c) => Some(c.claim_id),
                MergedHit::Workflow(_) => None,
            })
            .collect();
        match ClaimRepository::effective_belief_batch(&mut *read, viewer, &ids).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "DS belief batch failed; min_truth falls back to claims.truth_value for this page"
                );
                std::collections::HashMap::new()
            }
        }
    };

    let mut results = Vec::new();
    for (merged_rrf_score, merged_hit) in merged {
        match merged_hit {
            MergedHit::Claim(hit) => {
                if let Ok(Some(claim)) =
                    ClaimRepository::get_by_id(&mut *read, viewer, ClaimId::from_uuid(hit.claim_id))
                        .await
                {
                    let tv = claim.truth_value.value();
                    // Absent key == invisible to this viewer / deleted between
                    // the ANN page and this read. Falling back to the `tv`
                    // already in hand keeps a claim with no DS state
                    // byte-identical to pre-fix behaviour.
                    let score = belief_by_claim.get(&hit.claim_id).copied().unwrap_or(tv);
                    if score >= min_truth {
                        let mut matched_via = Vec::new();
                        if hit.dense_similarity.is_some() {
                            matched_via.push("dense".to_string());
                        }
                        if hit.in_lexical {
                            matched_via.push("lexical".to_string());
                        }
                        let theme_similarity = theme_on_page.get(&hit.claim_id).copied();
                        if theme_similarity.is_some() {
                            matched_via.push("theme".to_string());
                        }

                        // Without a workflows leg (include_workflows=false, the
                        // default), `merged_rrf_score` is 1/(k+rank) where rank is
                        // the claim's position in `hits` — the SAME ordering
                        // `hit.rrf_score` already produced (hits is sorted by
                        // rrf_score DESC in SQL). Reporting hit.rrf_score (not
                        // merged_rrf_score) here keeps the field byte-identical to
                        // pre-Task-6.3 output for claims-only recall.
                        let _ = merged_rrf_score;
                        results.push(RecallResult {
                            claim_id: hit.claim_id.to_string(),
                            content: claim.content,
                            truth_value: tv,
                            belief_score: score,
                            // A theme-only hit has no dense leg entry, but
                            // the theme leg ranked it on the same column, so
                            // its real cosine is reported, not 0.0.
                            similarity: hit.dense_similarity.or(theme_similarity).unwrap_or(0.0),
                            rrf_score: hit.rrf_score,
                            matched_via,
                            // Populated by the bounded lens post-pass below (once
                            // per page, backlog 9e33ddf7's N+1 fix), keyed by
                            // claim_id. None until then.
                            lensed_belief: None,
                            result_type: None,
                            // Populated by the bounded dispute post-pass below
                            // (backlog 34d3400d), keyed by claim_id.
                            dispute_count: 0,
                            is_contested: false,
                            contesting_claim_ids: Vec::new(),
                            deranked_by_shift: deranked_by_shift.contains(&hit.claim_id),
                            // The claim's real creation instant, straight off
                            // the row `get_by_id` already fetched — no extra
                            // round-trip, and specifically NOT `updated_at`,
                            // which a belief recompute rewrites corpus-wide.
                            created_at: Some(claim.created_at),
                        });
                    }
                }
            }
            MergedHit::Workflow(hit) => {
                // A row `deprecate_workflow` retired keeps its belief, so the
                // truth gate alone no longer hides it (backlog 99f6dd92): it is
                // returned only when `min_truth` opts in to retired rows, as
                // on the hierarchical readers.
                if hit.truth_value >= min_truth
                    && (!hit.retired
                        || epigraph_db::WorkflowRepository::min_truth_includes_retired(min_truth))
                {
                    results.push(RecallResult {
                        claim_id: hit.workflow_id.to_string(),
                        content: hit.content,
                        truth_value: hit.truth_value,
                        // A workflow row is not a claim: it has no DS cache to
                        // read, so the gate value IS its truth_value. Reported
                        // rather than omitted so the field means the same thing
                        // ("what min_truth compared against") on every row.
                        belief_score: hit.truth_value,
                        similarity: hit.similarity,
                        rrf_score: merged_rrf_score,
                        // Workflows aren't claims, so the batch lens post-pass's
                        // claim_id-keyed lookup below never matches a workflow_id
                        // — lensed_belief stays None for workflow-origin results,
                        // which is correct (lensing is a claim-belief concept).
                        matched_via: vec!["dense".to_string()],
                        lensed_belief: None,
                        result_type: Some("workflow".to_string()),
                        // Dispute is a claim-belief concept; workflows are not
                        // claims, so the post-pass below skips them and these
                        // stay at their uncontested defaults.
                        dispute_count: 0,
                        is_contested: false,
                        contesting_claim_ids: Vec::new(),
                        // Succession is a claim relation; a workflow hit is
                        // never moved by it.
                        deranked_by_shift: false,
                        // The workflow's OWN `workflows.created_at`, selected
                        // by the ANN leg. Not `Utc::now()`: a workflow row is
                        // not a claim, and inventing a timestamp to satisfy
                        // the type would make every workflow the newest thing
                        // in the corpus and sort it first under any recency
                        // preference — self-consistent, invisible on
                        // inspection, and false.
                        created_at: Some(hit.created_at),
                    });
                }
            }
        }
    }

    // Bounded lens post-pass: when a lens is active, resolve the perspective row
    // + per-frame overrides ONCE for the whole page (the N+1 fix, backlog
    // 9e33ddf7) instead of once per claim, then annotate each already-built
    // result keyed by claim_id. Per-claim degrade-not-fail is preserved: each
    // claim carries its own `Result`, so one malformed claim warns + serves a
    // null lens without aborting the page (spec §8). min_truth/ranking stayed
    // on the UNLENSED `score` above (the global DS cache, backlog 14b98adc) and
    // are untouched here: a lens annotates, it does not gate.
    if let Some((frame_id, perspective_id)) = lens {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        match epigraph_engine::belief_query::get_perspective_belief_batch_conn(
            &mut read,
            viewer,
            &claim_ids,
            frame_id,
            perspective_id,
        )
        .await
        {
            Ok(intervals) => {
                let mut by_claim: std::collections::HashMap<uuid::Uuid, _> =
                    intervals.into_iter().collect();
                for r in &mut results {
                    let Ok(cid) = uuid::Uuid::parse_str(&r.claim_id) else {
                        continue;
                    };
                    match by_claim.remove(&cid) {
                        Some(Ok(interval)) => {
                            r.lensed_belief = Some(LensedBelief::from_interval(
                                frame_id,
                                perspective_id,
                                &interval,
                            ));
                        }
                        Some(Err(e)) => {
                            tracing::warn!(
                                claim_id = %cid,
                                error = %e,
                                "lensed belief compute failed; serving null lens for this claim"
                            );
                        }
                        None => {}
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "lensed belief batch failed; serving null lens for this page"
                );
            }
        }
    }

    // Bounded dispute post-pass (backlog 34d3400d): one batched follow-up query
    // over the ids this page already returned, NOT a join inside the ANN/RRF
    // SQL — the signal must not put the HNSW plan at risk. Same shape as the
    // lens post-pass above: once per page, keyed by claim_id, degrade-not-fail
    // (a failed dispute lookup serves an unannotated page rather than failing
    // the recall).
    //
    // Ranking is deliberately untouched: per MemSyco-Bench the failure mode is
    // MISSING signal, not mis-ordering, so dispute informs the caller without
    // re-ranking behind their back.
    {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none()) // workflows aren't claims
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        match ClaimRepository::dispute_batch(&mut *read, viewer, &claim_ids).await {
            Ok(mut by_claim) => {
                for r in &mut results {
                    let Ok(cid) = uuid::Uuid::parse_str(&r.claim_id) else {
                        continue;
                    };
                    // Absent key == uncontested (repo contract), so the
                    // default 0/false/[] below is the correct reading.
                    if let Some(d) = by_claim.remove(&cid) {
                        r.dispute_count = d.dispute_count.max(0) as u32;
                        r.is_contested = d.dispute_count > 0;
                        r.contesting_claim_ids = d.contesting_claim_ids;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "dispute batch failed; serving page without dispute annotations"
                );
            }
        }

        // Post-filter, applied AFTER ranking and truncation — so a page whose
        // hits are contested comes back short rather than back-filling with
        // worse-ranked material. This matches how `min_truth` already behaves
        // (merged.truncate(limit) runs before the min_truth drop above).
        if params.exclude_contested {
            results.retain(|r| !r.is_contested);
        }
    }

    // Diversity post-filter (backlog a9397e8a): greedy MMR over the ranked
    // page, dropping any hit within `diversity_radius` cosine distance of a
    // hit already kept above it.
    //
    // Runs BEFORE the audit block below, which derives `returned_claim_ids`
    // from `results`. An audit row naming claims the caller never received
    // would be a false disclosure record, and this is the only post-filter on
    // this surface that runs late enough to create one.
    //
    // Claim ids only. A workflow hit (`result_type = Some("workflow")`) carries
    // a `workflows.id` in `claim_id` and has no row in `claims`, so it can
    // neither be measured nor suppress anything — `greedy_diversity_keep`'s
    // keep-on-unmeasurable rule covers it, and the filter below re-admits it
    // explicitly rather than relying on a uuid from a foreign id-space failing
    // to collide.
    if let Some(radius) = diversity_radius {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none())
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        // `recall`'s claims legs search `claims.embedding`, the 1536d column,
        // on both the hybrid and the lexical-fallback path — there is no
        // runtime dim choice here (nor, since backlog c54590e7, in
        // `recall_with_context`).
        match ClaimRepository::pairwise_cosine_distance_at_dim(
            &mut *read, viewer, &claim_ids, radius, 1536,
        )
        .await
        {
            Ok(pairs) => {
                // The repo already applied the `< radius` cut in SQL, so every
                // returned pair IS a too-similar pair.
                let too_similar: std::collections::HashSet<(uuid::Uuid, uuid::Uuid)> = pairs
                    .iter()
                    .map(|p| crate::types::unordered_pair(p.claim_a, p.claim_b))
                    .collect();
                let keep: std::collections::HashSet<uuid::Uuid> =
                    crate::types::greedy_diversity_keep(&claim_ids, &too_similar)
                        .into_iter()
                        .collect();
                results.retain(|r| {
                    // Workflow hits, and any row whose id will not parse, are
                    // outside the measured id-space entirely.
                    if r.result_type.is_some() {
                        return true;
                    }
                    match uuid::Uuid::parse_str(&r.claim_id) {
                        Ok(id) => keep.contains(&id),
                        Err(_) => true,
                    }
                });
            }
            Err(e) => {
                // Degrade-not-fail, matching the lens and dispute post-passes
                // above: serve the undiversified page rather than lose results
                // already retrieved. Deliberately NOT a silent success — a
                // caller reading the log can tell a page that was not filtered
                // from one that had nothing to filter.
                tracing::warn!(
                    error = %e,
                    "diversity filter failed; serving the page without it"
                );
            }
        }
    }

    // Historical legs (backlog 3ea542cf), opt-in, after the page is final, on
    // the same viewer-stamped connection: the retired predecessors of this
    // page's claims, and the retired claims whose own text matches the query
    // within the page's scope. `results` is untouched and holds current
    // claims only; see `merge_historical` and `cap_historical` for the merge and
    // the score cap.
    //
    // The retention diagnostic (backlog bd1ab376) reads the SAME two legs, so
    // what it counts is exactly what `include_superseded` could serve: a
    // retired row has no embedding (`chk_deprecated_no_embedding`), so lineage
    // from the page (the successor's embedding standing in for the retired
    // row's) and the lexical match are the only relevance signals it has.
    // Both legs carry the viewer predicate on every returned row, so a claim
    // the caller cannot read is never counted. Run once when either flag is
    // set.
    let include_superseded = params.include_superseded.unwrap_or(false);
    let want_retention = params.retention_diagnostics.unwrap_or(false);
    let (historical, retention): (Option<Vec<HistoricalHit>>, Option<RetentionDiagnostics>) =
        if include_superseded || want_retention {
            let page_ids: Vec<uuid::Uuid> = results
                .iter()
                .filter(|r| r.result_type.is_none())
                .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
                .collect();
            // The diagnostic counts, so its lexical leg reads to the module's
            // row ceiling. `historical` is unchanged by the wider read: it
            // keeps the top `HISTORICAL_CAP` by per-leg rank, and a row past
            // that rank in its own leg already has that many rows ahead of it.
            let lexical_fetch = if want_retention {
                epigraph_db::repos::MAX_HISTORY_ROWS
            } else {
                HISTORICAL_LEG_FETCH
            };
            let lineage = ClaimRepository::predecessors_of(
                &mut read,
                viewer,
                &page_ids,
                epigraph_db::repos::MAX_PREDECESSOR_DEPTH,
                HISTORICAL_LINEAGE_FETCH,
            )
            .await
            .map_err(internal_error)?;
            let lexical = ClaimRepository::search_retired_lexical_scoped(
                &mut read,
                viewer,
                &params.query,
                epigraph_db::repos::RetiredLexicalScope {
                    tags: tags_opt,
                    agent_id: agent_filter,
                    since: params.since,
                    theme_id: theme_filter,
                },
                lexical_fetch,
            )
            .await
            .map_err(internal_error)?;
            // Current relevant claims: the hybrid pool's well-matched count,
            // the same number `n_total_candidates` reports; on the paths with
            // no pool (embedder down, hierarchical route), the page's claims.
            // Either may undercount: the pool when a leg hit its cap, the page
            // when it is full (more claims match past `limit`) or is not the
            // first one. That undercount is folded into `saturated` with the
            // historical legs' own caps, so `saturated: false` means both
            // sides of the ceiling were read in full.
            let (current, current_capped) = match candidates {
                Some(c) => (c.matched.max(0), c.pool_saturated),
                None => (page_ids.len() as i64, offset > 0 || sql_page_len >= limit),
            };
            let saturated = current_capped
                || lineage.len() as i64 >= HISTORICAL_LINEAGE_FETCH
                || lexical.len() as i64 >= lexical_fetch;
            let floor = results
                .iter()
                .map(|r| r.rrf_score)
                .fold(None, |m: Option<f64>, s| Some(m.map_or(s, |m| m.min(s))));
            let evicted = merge_historical(&page_ids, lineage, lexical);
            let retention =
                want_retention.then(|| retention_diagnostics(&evicted, current, saturated));
            let historical = include_superseded.then(|| cap_historical(evicted, floor));
            (historical, retention)
        } else {
            (None, None)
        };

    // Id is minted HERE, not read back from the insert: the write is spawned,
    // so the response must be able to cite the event without awaiting it.
    let event_id = uuid::Uuid::new_v4();

    // Recall audit log (backlog 8cbffa0e). Fire-and-forget AFTER the response
    // is fully built: an audit-write failure must never fail, delay, or alter
    // a recall that already has its results — same best-effort contract as
    // post-commit embedding. Spawned, so the caller does not wait on it.
    {
        let returned_claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none()) // claims only; workflows are a different id-space
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        // THE AUDIT ROW'S IDENTITY IS THE REQUEST PRINCIPAL, NOT THE PROCESS.
        // This was `server.agent_id()`, which resolves the agent for the
        // SIGNER'S PUBLIC KEY — one agent per process — while
        // `get_recall_events` filters with the viewer built from the
        // per-request `AuthContext`. On stdio the two are the same value and
        // nothing moves. On the HTTP transport they are not, and owning the row
        // from the process identity would misattribute it AND suppress it from
        // the agent that authored it.
        //
        // Nothing here borrows the request, so everything the write needs is
        // assembled as owned values and the group lookup happens INSIDE the
        // spawn — `058_recall_events.sql`'s table comment is the contract
        // ("never blocks a recall"), and resolving a personal group is a pool
        // acquire plus a SELECT plus, on an agent's first recall, a mint.
        let principal = viewer.principal();
        let query_text = params.query.clone();
        let query_pgvector = pgvec_opt.clone();
        let params_json = serde_json::json!({
            "limit": limit,
            "min_truth": min_truth,
            "tags": tags,
            "agent_filter": agent_filter,
            "include_workflows": params.include_workflows,
            "exclude_contested": params.exclude_contested,
            // A retrieval whose temporal window cannot be reconstructed from
            // its audit row is an unauditable retrieval: the same query with
            // and without a window returns different sets, so the window is
            // part of what was asked.
            "since": params.since,
            // Same argument for the theme scope and the page offset: the same
            // query pinned to a theme, or taken at offset 20, returns a
            // different set, so both are part of what was asked and a
            // retrieval whose scope cannot be reconstructed from its audit row
            // is an unauditable retrieval. The RESOLVED theme id is logged, not
            // the raw selector, so a `theme_label` lookup stays reconstructible
            // after the label is renamed.
            "theme_id": theme_filter,
            "offset": offset,
            // Recorded for the same reason as `since` and `theme_id`: it
            // changes WHICH claims came back, so a retrieval whose diversity
            // cut cannot be reconstructed from its audit row is an unauditable
            // retrieval. `epistemic_partition` is deliberately NOT recorded —
            // it regroups the response without changing the set.
            "diversity_radius": params.diversity_radius,
            // The route, and whether the theme leg actually ran, change which
            // claims came back, so without them the row cannot be replayed.
            // Same keys and spellings as the engine's routed recall writes.
            "route": route.as_str(),
            "theme_leg": theme_leg.is_some(),
            // Recorded because it changes what came back. The retired claims
            // it disclosed are listed here, beside `returned_claim_ids`, which
            // keeps meaning the current page.
            // Recorded because a positive weight changes which claims come
            // back (backlog 86516894); the defaults are logged when omitted,
            // so the row always says what the ranking used.
            "recency_weight": recency_weight,
            "half_life_days": half_life_days,
            "include_superseded": include_superseded,
            "historical_claim_ids": historical
                .as_ref()
                .map(|h| h.iter().map(|x| x.claim_id.clone()).collect::<Vec<_>>()),
            // The diagnostic names retired claims, so the row records the flag
            // and the ids it disclosed, as for `historical_claim_ids`.
            "retention_diagnostics": want_retention,
            "evicted_claim_ids": retention.as_ref().map(|d| d.top_evicted_ids.clone()),
        });
        let scoped = server.scoped.clone();
        // Tracked, like `recall_with_context`'s (backlog 8a23217d): the stdio
        // entry point drains the server's background set before it exits.
        server.background.spawn(async move {
            // Unresolvable ⇒ DROP, never widen, and never mint (#493). The row
            // is written on the principal-stamped transaction that resolved its
            // owner; see `recall::write_recall_audit`.
            let written =
                super::recall::write_recall_audit(scoped.as_ref(), principal, |owner_group_id| {
                    epigraph_db::NewRecallEvent {
                        id: event_id,
                        agent_id: principal,
                        tool: "recall".to_string(),
                        query_text,
                        query_pgvector,
                        params: params_json,
                        returned_claim_ids,
                        owner_group_id: Some(owner_group_id),
                    }
                })
                .await;
            match written {
                Ok(_) => {}
                Err(super::recall::RecallAuditNotWritten::Unresolved(e)) => {
                    tracing::warn!(reason = %e, "recall audit skipped rather than widened");
                }
                Err(super::recall::RecallAuditNotWritten::Write(e)) => tracing::warn!(
                    error = %e,
                    "recall audit log failed; recall itself unaffected"
                ),
            }
        });
    }

    // Candidate coverage (backlog 8c511f13), over the claims this response
    // actually carries (after min_truth, exclude_contested and the diversity
    // cut; workflow hits are a different id-space and never count).
    let coverage = candidates.map(|c| {
        let returned = results
            .iter()
            .filter(|r| r.result_type.is_none())
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .filter(|id| matched_on_page.contains(id))
            .count();
        RecallCoverage::new(returned, c)
    });

    // Epistemic partitioning (backlog e7736ff6). Runs LAST, on the page every
    // other stage has already settled:
    //
    //  * AFTER the dispute post-pass — `is_contested` is `false` on every
    //    result until that pass runs, so bucketing any earlier would leave
    //    `open_question` permanently empty while every happy-path test still
    //    passed.
    //  * AFTER `exclude_contested`'s retain — partitioning rows that are about
    //    to be dropped would be both wasted and misleading.
    //  * AFTER the audit block — that block derives `returned_claim_ids` from
    //    `results`, and this consumes `results` by value.
    //
    // The score is `belief_score`, the value `min_truth` gated on above, read
    // out of the already-built result through `RecallGatedSignals` rather than
    // chosen here: this site used to pass `truth_value`, which the gate stopped
    // reading when it moved to the DS cache, so the threshold and the gate
    // disagreed on every claim whose evidence has moved it.
    // Counted on what the caller receives, after every gate and cut: the claims
    // only the theme leg supplied.
    let theme_leg_out = theme_leg.map(|leg| ThemeLegOut {
        themes: leg
            .themes
            .into_iter()
            .map(|(id, label)| ThemeLegTheme {
                theme_id: id.to_string(),
                label,
            })
            .collect(),
        added: results
            .iter()
            .filter(|r| r.result_type.is_none() && r.matched_via == ["theme"])
            .count(),
    });
    let route_used = params.route.map(|_| {
        if theme_leg_out.is_some() {
            route.as_str()
        } else {
            RecallRoute::Similarity.as_str()
        }
    });

    let (results, epistemic_partition) =
        crate::types::split_epistemic(results, params.epistemic_partition);

    success_json(&RecallEnvelope {
        results,
        epistemic_partition,
        recall_event_id: Some(event_id.to_string()),
        // Echoed only when a theme scope or a page offset was actually
        // requested, so an unscoped recall's response stays byte-identical to
        // what it produced before this feature existed.
        theme_scope: theme.as_ref().map(|t| ThemeScopeOut {
            theme_id: t.id.to_string(),
            label: t.label.clone(),
            member_count: t.member_count,
        }),
        paging: (offset > 0 || theme_filter.is_some()).then(|| RecallPaging {
            offset,
            limit,
            sql_page_len,
            next_offset: offset + sql_page_len,
            // A recency-weighted page is one re-ranked window and `offset` is
            // refused beside it, so there is no next page to follow.
            more_available: sql_page_len == limit && !recency_on,
        }),
        n_total_candidates: coverage.map(|c| c.n_total_candidates),
        coverage_rate: coverage.map(|c| c.coverage_rate),
        candidate_pool_saturated: coverage.map(|c| c.candidate_pool_saturated),
        route_used,
        theme_leg: theme_leg_out,
        historical,
        // Echoed when either parameter was passed, so a recall without them
        // is byte-identical to before they existed.
        retention_diagnostics: retention,
        recency: (params.recency_weight.is_some() || params.half_life_days.is_some()).then_some(
            RecencyOut {
                recency_weight,
                half_life_days,
            },
        ),
    })
}

/// The dimension of the query vector `recall` embeds: its claims legs search
/// `claims.embedding`, the 1536-d column, so the theme leg reads the 1536-d
/// centroids and member vectors to rank on the same geometry.
const RECALL_QUERY_DIM: usize = 1536;

/// [`ClaimRepository::shifted_pairs_among`] under its own savepoint, for the
/// recall re-rank's degrade-not-fail read. `conn` is the page's one stamped
/// read; in `SessionGucMode::Transaction` that is a transaction, and a failed
/// statement inside it would abort it, so every later read of the page (the
/// belief batch, the per-hit claim fetches) would fail too and the page would
/// come back empty with no error. The savepoint confines the failure to this
/// read. In session mode it is a short transaction around one `SELECT`.
async fn shifted_pairs_degrading(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[uuid::Uuid],
) -> Result<Vec<epigraph_db::repos::ShiftedPair>, epigraph_db::DbError> {
    use sqlx::Acquire;
    if ids.len() < 2 {
        return Ok(Vec::new());
    }
    let mut sp = conn.begin().await?;
    match ClaimRepository::shifted_pairs_among(&mut sp, viewer, ids).await {
        Ok(pairs) => {
            sp.commit().await?;
            Ok(pairs)
        }
        Err(e) => {
            // Dropping `sp` would roll back too; roll back explicitly so the
            // page's read is usable before this returns.
            let _ = sp.rollback().await;
            Err(e)
        }
    }
}

/// Move each item that is the SOURCE of a pair in `pairs` (`(source,
/// successor)`) to just below the lowest-placed of its successors on `items`,
/// and return the ids of the items moved. An item none of whose successors is
/// on the list, or that already sits below all of them, is not moved.
///
/// Repeated until nothing moves, so a chain `a -> b -> c` ends `c, b, a`: each
/// value below its successor. Bounded at `items.len() + 1` passes, because the
/// pair index forbids only 2-cycles and a longer cycle can never settle.
/// `id_of` answers `None` for an item outside the id-space (a workflow hit),
/// which is never moved and never a successor. Relative order of every item
/// that does not move is preserved.
fn derank_below_successors<T>(
    items: &mut Vec<T>,
    id_of: impl Fn(&T) -> Option<uuid::Uuid>,
    pairs: &[(uuid::Uuid, uuid::Uuid)],
) -> std::collections::HashSet<uuid::Uuid> {
    let mut successors: std::collections::BTreeMap<uuid::Uuid, Vec<uuid::Uuid>> =
        std::collections::BTreeMap::new();
    for (source, target) in pairs {
        if source != target {
            successors.entry(*source).or_default().push(*target);
        }
    }
    let mut moved = std::collections::HashSet::new();
    if successors.is_empty() {
        return moved;
    }
    for _ in 0..=items.len() {
        let mut changed = false;
        // Each source moves at most once per pass, in the order the pass
        // started with, so one pass is at most `items.len()` moves.
        let order: Vec<uuid::Uuid> = items.iter().filter_map(&id_of).collect();
        for id in order {
            let Some(targets) = successors.get(&id) else {
                continue;
            };
            let Some(at) = items.iter().position(|it| id_of(it) == Some(id)) else {
                continue;
            };
            let lowest = items
                .iter()
                .enumerate()
                .filter(|(_, it)| id_of(it).is_some_and(|t| targets.contains(&t)))
                .map(|(pos, _)| pos)
                .max();
            if let Some(pos) = lowest.filter(|pos| *pos > at) {
                // Removing the item shifts its successor up by one, so
                // inserting at `pos` lands just below it.
                let item = items.remove(at);
                items.insert(pos, item);
                moved.insert(id);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    moved
}

/// Refuse a theme route beside a scope the theme leg does not filter on
/// (backlog a47df8ed). The leg reads theme members by centroid, viewer-scoped
/// and `since`-windowed, but it has no tag, author, offset or pinned-theme
/// predicate: served anyway, it would hand back claims outside the scope the
/// caller asked for, the silent widening this tool refuses elsewhere.
///
/// `Hierarchical` is also refused beside `include_workflows=true`: it serves
/// theme members only, and the workflows leg would merge non-member rows into
/// that page. `Auto` keeps the workflows leg, which merges after the theme
/// leg exactly as it merges after the plain hybrid page.
fn refuse_unscoped_theme_route(
    route: RecallRoute,
    tags: &[String],
    agent_filter: Option<uuid::Uuid>,
    offset: i64,
    theme_scoped: bool,
    include_workflows: bool,
) -> Result<(), McpError> {
    if route == RecallRoute::Hierarchical && include_workflows {
        return Err(invalid_params(
            "route=hierarchical cannot be combined with include_workflows=true: hierarchical \
             serves theme members only, and workflows are not theme members. Drop \
             include_workflows, or use route=auto or route=similarity.",
        ));
    }
    let clash = if !tags.is_empty() {
        Some("tags")
    } else if agent_filter.is_some() {
        Some("agent_id")
    } else if offset > 0 {
        Some("offset")
    } else if theme_scoped {
        Some("theme_id/theme_label")
    } else {
        None
    };
    match clash {
        None => Ok(()),
        Some(what) => Err(invalid_params(format!(
            "route={} cannot be combined with {what}: the theme leg does not filter or page on \
             it, so its hits could fall outside what you asked for. Drop {what}, or use \
             route=similarity.",
            route.as_str()
        ))),
    }
}

/// The hybrid page as the ranked `(claim_id, similarity)` list the engine's
/// sparse test and [`rrf_merge`] take, in page order. A lexical-only hit has
/// no dense similarity and counts as 0.0.
fn ann_view(hits: &[HybridHit]) -> Vec<(uuid::Uuid, f64)> {
    hits.iter()
        .map(|h| (h.claim_id, h.dense_similarity.unwrap_or(0.0)))
        .collect()
}

/// Fuse the hybrid page with the theme leg's members by the engine's
/// [`rrf_merge`], cut to `limit`. A hybrid hit keeps its legs and takes the
/// fused score as its `rrf_score`; a theme-only claim enters as a hit with no
/// dense or lexical leg. Also returns, for every claim the theme leg ranked
/// that made the page, its cosine similarity to the query.
fn fuse_theme_leg(
    hits: Vec<HybridHit>,
    theme: &[(uuid::Uuid, f64)],
    limit: usize,
) -> (Vec<HybridHit>, std::collections::HashMap<uuid::Uuid, f64>) {
    let ann = ann_view(&hits);
    let mut by_id: std::collections::HashMap<uuid::Uuid, HybridHit> =
        hits.into_iter().map(|h| (h.claim_id, h)).collect();
    let mut on_page = std::collections::HashMap::new();
    let fused = rrf_merge(&ann, theme, limit)
        .into_iter()
        .map(|m| {
            if m.via_theme {
                on_page.insert(m.claim_id, m.similarity);
            }
            match by_id.remove(&m.claim_id) {
                Some(mut hit) => {
                    hit.rrf_score = m.rrf_score;
                    hit
                }
                None => HybridHit {
                    claim_id: m.claim_id,
                    rrf_score: m.rrf_score,
                    dense_similarity: None,
                    in_lexical: false,
                },
            }
        })
        .collect();
    (fused, on_page)
}

/// `theme_leg` in a routed recall's response: which themes the leg drew from
/// and how many returned claims only it supplied.
#[derive(serde::Serialize)]
struct ThemeLegOut {
    themes: Vec<ThemeLegTheme>,
    added: usize,
}

#[derive(serde::Serialize)]
struct ThemeLegTheme {
    theme_id: String,
    label: String,
}

/// How much of the well-matched candidate pool a recall response covers
/// (backlog 8c511f13), so a caller can tell "10 of 12" from "10 of 90" and
/// decide whether to raise `limit`, page on with `offset`, or narrow the query.
#[derive(Debug, Clone, Copy, PartialEq)]
struct RecallCoverage {
    /// Well-matched candidates in the hybrid pool before `limit`/`offset`:
    /// every lexical match plus every dense candidate with similarity at least
    /// [`RECALL_MATCH_MIN_SIMILARITY`]. Bounded by the pool (each leg holds at
    /// most `HYBRID_CANDIDATE_POOL` rows), so it is a lower bound when
    /// `candidate_pool_saturated` is set.
    n_total_candidates: i64,
    /// Returned well-matched claims divided by `n_total_candidates`, clamped
    /// to [0, 1]; 1.0 when the pool holds no well-matched candidate (nothing
    /// was left out). With `offset`, it is this page's share of the pool.
    coverage_rate: f64,
    /// The true total may be higher than `n_total_candidates`: a leg's cap
    /// may have cut well-matched rows off, or the dense leg's exact retry
    /// timed out and the count comes from its possibly short first pass.
    candidate_pool_saturated: bool,
}

impl RecallCoverage {
    fn new(returned_matched: usize, pool: epigraph_db::HybridCandidates) -> Self {
        let total = pool.matched.max(0);
        let coverage_rate = if total == 0 {
            1.0
        } else {
            (returned_matched as f64 / total as f64).clamp(0.0, 1.0) // computed ratio, not caller input
        };
        Self {
            n_total_candidates: total,
            coverage_rate,
            candidate_pool_saturated: pool.pool_saturated,
        }
    }
}

/// The theme a recall was confined to, echoed back so a theme-scoped retrieval
/// is self-describing rather than opaque: the caller can see WHICH theme the
/// label resolved to, and `member_count` bounds how far a walk can go.
#[derive(serde::Serialize)]
struct ThemeScopeOut {
    theme_id: String,
    label: String,
    /// Live count of `is_current` claims in the theme — the ceiling on what a
    /// limit/offset walk can enumerate, before `min_truth` and the lexical /
    /// dense predicates cut it further.
    member_count: i64,
}

/// Paging state for a theme-scoped or offset recall.
///
/// `more_available` is derived from `sql_page_len`, the size of the page SQL
/// produced, NOT from `results.len()`. `min_truth` and `exclude_contested` run
/// in Rust after the SQL page, so a fully-filtered page has `results == []`
/// while more pages remain. Treating an empty `results` as the end of the walk
/// would silently truncate it. It is always false on a recency-weighted page:
/// that page is one re-ranked window, and `offset` is refused beside a
/// positive `recency_weight`, so a walk cannot continue from it.
#[derive(serde::Serialize)]
struct RecallPaging {
    offset: i64,
    limit: i64,
    sql_page_len: i64,
    next_offset: i64,
    more_available: bool,
}

/// Response envelope carrying the audit-event id alongside the hits, so an
/// agent can cite which retrieval fed a downstream decision (composes with the
/// PROV-O layer from PR #334).
#[derive(serde::Serialize)]
struct RecallEnvelope {
    /// The flat RRF-ranked page. `None` — and therefore absent from the JSON —
    /// exactly when `epistemic_partition=true` replaced it with the bucketed
    /// shape below. `Some(vec![])` still serializes as `"results": []`, so a
    /// zero-hit recall is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<RecallResult>>,
    /// The same page regrouped by epistemic status (backlog e7736ff6).
    /// Present only when the caller asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    epistemic_partition: Option<crate::types::EpistemicPartition<RecallResult>>,
    /// Same contract as `RecallWithContextResponse::recall_event_id`: the id the
    /// audit row is written under, minted before an asynchronous best-effort
    /// write, so it does not prove a row exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    recall_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    theme_scope: Option<ThemeScopeOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paging: Option<RecallPaging>,
    /// See [`RecallCoverage`]. The three coverage fields are present on the
    /// hybrid path and absent on the embedder-down lexical fallback, which has
    /// no ANN candidate pool to count.
    #[serde(skip_serializing_if = "Option::is_none")]
    n_total_candidates: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_pool_saturated: Option<bool>,
    /// Present only when the caller passed `route` (backlog a47df8ed), so a
    /// recall without it is byte-identical to before the parameter existed.
    /// The route that produced the page: the requested one when the theme leg
    /// ran, else `similarity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    route_used: Option<&'static str>,
    /// Present exactly when the theme leg ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    theme_leg: Option<ThemeLegOut>,
    /// Present exactly when the caller passed `include_superseded: true`
    /// (an empty array when nothing retired matched), so a recall without
    /// it is byte-identical to before the parameter existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    historical: Option<Vec<HistoricalHit>>,
    /// The recency preference the page was ranked under (backlog 86516894),
    /// defaults filled in. Present exactly when the caller passed
    /// `recency_weight` or `half_life_days`.
    #[serde(skip_serializing_if = "Option::is_none")]
    recency: Option<RecencyOut>,
    /// Present exactly when the caller passed `retention_diagnostics: true`
    /// (backlog bd1ab376); see [`RetentionDiagnostics`].
    #[serde(skip_serializing_if = "Option::is_none")]
    retention_diagnostics: Option<RetentionDiagnostics>,
}

/// `recency` in a recall response: the weight and half-life applied.
#[derive(serde::Serialize)]
struct RecencyOut {
    recency_weight: f64,
    half_life_days: f64,
}

/// The most rows `historical` carries.
const HISTORICAL_CAP: usize = 10;

/// Rows the lexical historical leg fetches before the two legs are merged and
/// cut to [`HISTORICAL_CAP`], so a claim both legs reach does not cost a slot.
/// Its SQL orders by `ts_rank_cd`, the order it is served in, so the cut keeps
/// the best rows.
const HISTORICAL_LEG_FETCH: i64 = 2 * HISTORICAL_CAP as i64;

/// Rows the lineage leg fetches: the read's own ceiling, not
/// [`HISTORICAL_LEG_FETCH`]. `predecessors_of` orders by `(depth, id)`, while
/// `merge_historical` ranks by the page position of each row's seed, so a
/// small cut in SQL kept depth-1 rows by UUID and could drop the top hit's
/// direct predecessor while serving a lower hit's. At this ceiling a page's
/// rows are cut only when its predecessors run past 200, and then the deepest
/// go first (a full page is at most 50 seeds).
const HISTORICAL_LINEAGE_FETCH: i64 = epigraph_db::repos::MAX_HISTORY_ROWS;

/// The best historical score as a fraction of the lowest current score on the
/// page: every historical row then scores strictly below every current hit.
const HISTORICAL_SCORE_CEILING: f64 = 0.5;

/// One retired claim in `recall`'s `historical` array (backlog 3ea542cf).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct HistoricalHit {
    claim_id: String,
    content: String,
    /// Always `true`: both legs read retired rows only.
    retired: bool,
    /// The readable claim that replaced it: for the lineage leg the claim the
    /// walk reached it from, for the lexical leg the earliest readable claim
    /// naming it as predecessor. Omitted when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    successor_id: Option<String>,
    /// `"lineage"` or `"lexical"`: the leg that ranked it (lineage when both).
    leg: &'static str,
    /// The leg's reciprocal-rank score (`1 / (k + rank)`), scaled so the best
    /// row sits at [`HISTORICAL_SCORE_CEILING`] of the lowest current score
    /// when the page has one. Order-preserving.
    score: f64,
}

/// The most ids `retention_diagnostics.top_evicted_ids` carries.
const RETENTION_TOP_IDS: usize = 5;

/// `retention_diagnostics` in a recall response (backlog bd1ab376): how much
/// of what is relevant to the query was retired out of the current corpus.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct RetentionDiagnostics {
    /// Distinct retired claims the caller may read that the two historical
    /// legs reach (see `recall`). A lower bound when `saturated`.
    n_evicted_relevant: usize,
    /// `current / (current + n_evicted_relevant)`, where `current` is the
    /// well-matched current candidates (`n_total_candidates`), or the page's
    /// claims on a path with no candidate pool; `1.0` when both are zero. The
    /// most of the relevant record a current-only recall could ever return.
    estimated_retention_ceiling: f64,
    /// The first [`RETENTION_TOP_IDS`] of them, in `historical` order.
    top_evicted_ids: Vec<String>,
    /// A count behind the diagnostic hit a cap, so neither number is exact:
    /// a historical leg returned as many rows as it fetches, the hybrid pool
    /// was saturated (`candidate_pool_saturated`), or, with no candidate
    /// pool, the page was full or not the first one (its claims undercount
    /// `current`).
    saturated: bool,
}

/// Build the diagnostic from the merged, uncapped historical rows.
fn retention_diagnostics(
    evicted: &[HistoricalHit],
    current: i64,
    saturated: bool,
) -> RetentionDiagnostics {
    let n = evicted.len();
    let current = current.max(0) as f64;
    let total = current + n as f64;
    RetentionDiagnostics {
        n_evicted_relevant: n,
        estimated_retention_ceiling: if total == 0.0 { 1.0 } else { current / total },
        top_evicted_ids: evicted
            .iter()
            .take(RETENTION_TOP_IDS)
            .map(|h| h.claim_id.clone())
            .collect(),
        saturated,
    }
}

/// Cut merged historical rows to [`HISTORICAL_CAP`] and scale their scores:
/// `floor` is the lowest score in `results`. When present every score is
/// scaled so the best one is `HISTORICAL_SCORE_CEILING * floor`; with an
/// empty page the leg scores are reported as they are.
fn cap_historical(mut out: Vec<HistoricalHit>, floor: Option<f64>) -> Vec<HistoricalHit> {
    out.truncate(HISTORICAL_CAP);
    if let (Some(floor), Some(best)) = (floor, out.first().map(|h| h.score)) {
        let factor = HISTORICAL_SCORE_CEILING * floor / best;
        for h in &mut out {
            h.score *= factor;
        }
    }
    out
}

/// Merge the two historical legs, best first, uncapped and unscaled.
///
/// - Lineage rows rank by the page position of the current claim their walk
///   started from, then by depth (a direct predecessor of the top hit first);
///   lexical rows keep `ts_rank_cd` order. Each takes `1 / (k + rank)` within
///   its leg, `k` = [`HYBRID_RRF_K`].
/// - A claim both legs reach is kept once, at its better score, as
///   `lineage` (which names its successor) on a tie.
/// - A row whose id is on the page is dropped (both legs read retired rows,
///   so this is defensive).
fn merge_historical(
    page_ids: &[uuid::Uuid],
    lineage: Vec<epigraph_db::repos::PredecessorHit>,
    lexical: Vec<epigraph_db::repos::RetiredLexicalHit>,
) -> Vec<HistoricalHit> {
    let k = HYBRID_RRF_K as f64;
    let on_page = |id: &uuid::Uuid| page_ids.contains(id);

    // The page position of the seed each lineage row descends from: follow
    // `successor_id` up through the returned rows until it names a seed.
    let successor_of: std::collections::HashMap<uuid::Uuid, uuid::Uuid> =
        lineage.iter().map(|h| (h.id, h.successor_id)).collect();
    let hops = lineage.len();
    let root_position = |mut id: uuid::Uuid| -> usize {
        for _ in 0..=hops {
            if let Some(pos) = page_ids.iter().position(|p| *p == id) {
                return pos;
            }
            match successor_of.get(&id) {
                Some(next) => id = *next,
                None => break,
            }
        }
        usize::MAX
    };
    let mut lineage = lineage;
    lineage.sort_by_cached_key(|h| (root_position(h.successor_id), h.depth, h.id));

    let mut by_id: std::collections::HashMap<uuid::Uuid, HistoricalHit> =
        std::collections::HashMap::new();
    let mut take = |id: uuid::Uuid, hit: HistoricalHit| {
        if on_page(&id) {
            return;
        }
        match by_id.get(&id) {
            Some(kept) if kept.score >= hit.score => {}
            _ => {
                by_id.insert(id, hit);
            }
        }
    };
    for (rank, h) in lineage.into_iter().enumerate() {
        take(
            h.id,
            HistoricalHit {
                claim_id: h.id.to_string(),
                content: h.content,
                retired: true,
                successor_id: Some(h.successor_id.to_string()),
                leg: "lineage",
                score: 1.0 / (k + rank as f64 + 1.0),
            },
        );
    }
    for (rank, h) in lexical.into_iter().enumerate() {
        take(
            h.id,
            HistoricalHit {
                claim_id: h.id.to_string(),
                content: h.content,
                retired: true,
                successor_id: h.successor_id.map(|s| s.to_string()),
                leg: "lexical",
                score: 1.0 / (k + rank as f64 + 1.0),
            },
        );
    }

    let mut out: Vec<HistoricalHit> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| (a.leg != "lineage").cmp(&(b.leg != "lineage")))
            .then_with(|| a.claim_id.cmp(&b.claim_id))
    });
    out
}

#[doc(hidden)]
pub mod __test_only {
    use super::{recall_post_embed, EpiGraphMcpFull, McpError, RecallParams};
    use rmcp::model::CallToolResult;

    /// Integration-test entry point that skips the OpenAI embedder.
    ///
    /// Tests cannot call the real embedder (no API key in CI / sandbox), so
    /// they pre-format a known pgvector literal and dispatch directly into
    /// the post-embed pipeline. This is the same code `recall` runs after
    /// `embedder.generate`. Mirrors `workflows.rs`'s
    /// `__test_only::find_workflow_with_pgvec`.
    pub async fn recall_with_pgvec(
        server: &EpiGraphMcpFull,
        viewer: &epigraph_db::visibility::Viewer,
        params: RecallParams,
        pgvec: Option<String>,
    ) -> Result<CallToolResult, McpError> {
        recall_post_embed(server, viewer, params, pgvec).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(n)
    }

    /// Every case of the shift re-rank on bare ids (`None` stands for a
    /// workflow hit): a source moves to just below its successor, a chain ends
    /// newest first, an off-list successor moves nothing, an already-lower
    /// source is not marked, and a 3-cycle (which the pair index cannot
    /// forbid) still terminates.
    #[test]
    fn derank_below_successors_moves_each_source_below_its_successor() {
        let ids = |v: &[Option<uuid::Uuid>]| v.to_vec();

        let mut page = ids(&[Some(id(1)), None, Some(id(2)), Some(id(3))]);
        let moved = derank_below_successors(&mut page, |x| *x, &[(id(1), id(2))]);
        assert_eq!(page, ids(&[None, Some(id(2)), Some(id(1)), Some(id(3))]));
        assert_eq!(moved, [id(1)].into_iter().collect());

        let mut chain = ids(&[Some(id(1)), Some(id(2)), Some(id(3))]);
        let moved = derank_below_successors(&mut chain, |x| *x, &[(id(1), id(2)), (id(2), id(3))]);
        assert_eq!(chain, ids(&[Some(id(3)), Some(id(2)), Some(id(1))]));
        assert_eq!(moved, [id(1), id(2)].into_iter().collect());

        let mut off = ids(&[Some(id(1)), Some(id(2))]);
        let moved = derank_below_successors(&mut off, |x| *x, &[(id(1), id(9))]);
        assert_eq!(off, ids(&[Some(id(1)), Some(id(2))]));
        assert!(moved.is_empty());

        let mut lower = ids(&[Some(id(2)), Some(id(1))]);
        let moved = derank_below_successors(&mut lower, |x| *x, &[(id(1), id(2))]);
        assert_eq!(lower, ids(&[Some(id(2)), Some(id(1))]));
        assert!(moved.is_empty(), "nothing moved, nothing marked");

        let mut cycle = ids(&[Some(id(1)), Some(id(2)), Some(id(3))]);
        let pairs = [(id(1), id(2)), (id(2), id(3)), (id(3), id(1))];
        let _ = derank_below_successors(&mut cycle, |x| *x, &pairs);
        let mut sorted = cycle.clone();
        sorted.sort();
        assert_eq!(sorted, ids(&[Some(id(1)), Some(id(2)), Some(id(3))]));
    }

    fn pred(n: u128, successor: u128, depth: i32) -> epigraph_db::repos::PredecessorHit {
        epigraph_db::repos::PredecessorHit {
            id: id(n),
            successor_id: id(successor),
            depth,
            content: format!("p{n}"),
            is_current: false,
            created_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            updated_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        }
    }

    fn lex(n: u128, successor: Option<u128>) -> epigraph_db::repos::RetiredLexicalHit {
        epigraph_db::repos::RetiredLexicalHit {
            id: id(n),
            content: format!("l{n}"),
            is_current: false,
            created_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            updated_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            rank: 0.1,
            successor_id: successor.map(id),
        }
    }

    /// What `recall` serves as `historical`: the merge, then the cap.
    fn assemble_historical(
        page_ids: &[uuid::Uuid],
        lineage: Vec<epigraph_db::repos::PredecessorHit>,
        lexical: Vec<epigraph_db::repos::RetiredLexicalHit>,
        floor: Option<f64>,
    ) -> Vec<HistoricalHit> {
        cap_historical(merge_historical(page_ids, lineage, lexical), floor)
    }

    /// The retention diagnostic counts the whole merged list, not the ten
    /// `historical` keeps; names its first five in that order; and its
    /// ceiling is current / (current + evicted), 1.0 when both are zero.
    #[test]
    fn retention_diagnostics_counts_the_uncapped_merge() {
        let page = [id(100), id(200)];
        let lineage = vec![pred(21, 200, 1), pred(12, 11, 2), pred(11, 100, 1)];
        let mut lexical = vec![lex(11, Some(100)), lex(100, None)];
        lexical.extend((30..42).map(|n| lex(n, None)));
        let merged = merge_historical(&page, lineage, lexical);
        // 3 lineage + 12 lexical; 11 is in both legs, 100 is on the page.
        assert_eq!(merged.len(), 15);

        let d = retention_diagnostics(&merged, 5, true);
        assert_eq!(
            d.n_evicted_relevant, 15,
            "uncapped: more than HISTORICAL_CAP"
        );
        let first_five: Vec<String> = merged.iter().take(5).map(|h| h.claim_id.clone()).collect();
        assert_eq!(d.top_evicted_ids, first_five);
        assert!((d.estimated_retention_ceiling - 0.25).abs() < 1e-12);
        assert!(d.saturated);

        let none = retention_diagnostics(&[], 0, false);
        assert_eq!(none.n_evicted_relevant, 0);
        assert_eq!(none.estimated_retention_ceiling, 1.0);
        assert!(none.top_evicted_ids.is_empty());
        assert_eq!(
            retention_diagnostics(&merged[..2], 0, false).estimated_retention_ceiling,
            0.0,
            "everything relevant is retired"
        );
        assert_eq!(
            retention_diagnostics(&[], -3, false).estimated_retention_ceiling,
            1.0,
            "a negative count is read as zero"
        );
    }

    /// The historical merge: lineage rows follow their seed's page position,
    /// a row both legs reach is kept once as lineage, a page id is never
    /// served, the cut is ten, and every score sits below the page floor in
    /// the merged order.
    #[test]
    fn assemble_historical_merges_dedups_caps_and_stays_below_the_floor() {
        let page = [id(100), id(200)];
        // 21 is a predecessor of the SECOND page hit, 11 of the first, 12 of 11.
        let lineage = vec![pred(21, 200, 1), pred(12, 11, 2), pred(11, 100, 1)];
        let mut lexical = vec![lex(11, Some(100)), lex(100, None)];
        lexical.extend((30..42).map(|n| lex(n, None)));
        let out = assemble_historical(&page, lineage, lexical, Some(0.016));

        assert_eq!(out.len(), HISTORICAL_CAP);
        let order: Vec<String> = out.iter().map(|h| h.claim_id.clone()).collect();
        assert_eq!(order[0], id(11).to_string(), "{order:?}");
        assert_eq!(out[0].leg, "lineage", "a tie keeps lineage");
        assert_eq!(
            out[0].successor_id.as_deref(),
            Some(id(100).to_string().as_str())
        );
        assert!(
            !order.contains(&id(100).to_string()),
            "a page id is never historical"
        );
        assert_eq!(
            order.iter().filter(|c| **c == id(11).to_string()).count(),
            1,
            "deduplicated"
        );
        for w in out.windows(2) {
            assert!(w[0].score >= w[1].score, "ordered by score");
        }
        assert!(out
            .iter()
            .all(|h| h.retired && h.score > 0.0 && h.score < 0.016));
        assert!((out[0].score - HISTORICAL_SCORE_CEILING * 0.016).abs() < 1e-12);

        let unscaled = assemble_historical(&[], Vec::new(), vec![lex(7, None)], None);
        assert_eq!(unscaled.len(), 1);
        assert!((unscaled[0].score - 1.0 / (HYBRID_RRF_K as f64 + 1.0)).abs() < 1e-12);
        assert_eq!(unscaled[0].leg, "lexical");
        assert!(unscaled[0].successor_id.is_none());
    }

    /// A memorize corroboration (backlog 4f4c6175) records the memory's wording
    /// and confidence as testimony evidence on the existing claim, and drops its
    /// tags; a repeat that wrote nothing applies nothing. Measured end-to-end in
    /// `tests/novelty_gate_corroboration_app_role.rs`.
    #[test]
    fn a_memorize_novelty_gate_hit_applies_content_and_confidence_and_drops_tags() {
        let inputs = |provenance_written| MemorizeInputs {
            confidence_supplied: true,
            tags_supplied: true,
            novelty_threshold_supplied: true,
            provenance_written,
        };
        let d = memorize_dedup_block(DedupBy::NoveltyGate, uuid::Uuid::nil(), &inputs(true));
        assert_eq!(d.inputs_applied, vec!["content", "confidence"], "{d:?}");
        assert_eq!(d.inputs_discarded, vec!["tags"], "{d:?}");
        let repeat = memorize_dedup_block(DedupBy::NoveltyGate, uuid::Uuid::nil(), &inputs(false));
        assert!(repeat.inputs_applied.is_empty(), "{repeat:?}");
        assert_eq!(
            repeat.inputs_discarded,
            vec!["content", "confidence", "tags"]
        );
    }

    /// On a content-hash hit `memorize` records the confidence only when it
    /// repaired an orphan (wrote a trace); otherwise it goes nowhere.
    #[test]
    fn a_memorize_content_hash_hit_applies_confidence_only_when_it_wrote_a_trace() {
        let inputs = |provenance_written| MemorizeInputs {
            confidence_supplied: true,
            tags_supplied: true,
            novelty_threshold_supplied: false,
            provenance_written,
        };
        let repaired = memorize_dedup_block(DedupBy::ContentHash, uuid::Uuid::nil(), &inputs(true));
        assert_eq!(repaired.inputs_applied, vec!["tags", "confidence"]);
        assert!(repaired.inputs_discarded.is_empty());
        let plain = memorize_dedup_block(DedupBy::ContentHash, uuid::Uuid::nil(), &inputs(false));
        assert_eq!(plain.inputs_applied, vec!["tags"]);
        assert_eq!(plain.inputs_discarded, vec!["confidence"]);
    }

    #[test]
    fn parse_agent_filter_none_or_blank_is_unscoped() {
        assert_eq!(parse_agent_filter(None).unwrap(), None);
        assert_eq!(parse_agent_filter(Some("")).unwrap(), None);
        assert_eq!(parse_agent_filter(Some("   ")).unwrap(), None);
    }

    #[test]
    fn parse_agent_filter_accepts_valid_uuid() {
        let u = uuid::Uuid::new_v4();
        assert_eq!(parse_agent_filter(Some(&u.to_string())).unwrap(), Some(u));
    }

    #[test]
    fn parse_agent_filter_rejects_bad_uuid_instead_of_silently_dropping() {
        // A present-but-invalid agent_id MUST error. Silently returning None
        // would widen recall to every agent while the caller believes the
        // results are scoped — a scope bypass.
        assert!(parse_agent_filter(Some("not-a-uuid")).is_err());
    }
}
