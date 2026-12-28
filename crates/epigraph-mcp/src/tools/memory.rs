#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{db_caller_error, from_service, internal_error, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::ds_auto;
use crate::types::*;

use epigraph_core::{
    AgentId, Claim, ClaimId, Evidence, EvidenceType, Methodology, ReasoningTrace, TraceInput,
    TruthValue,
};
use epigraph_crypto::ContentHasher;
use epigraph_db::{ClaimRepository, EvidenceRepository, ReasoningTraceRepository};

use epigraph_db::pgvector_literal;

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
    // Recorded on the verb-edge for `memory_health_stats` (c9e81bb0).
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
                // read: the verb-edge carrying it has that audience.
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
    // BBA and a CORROBORATED edge, and no claim row is written. When the caller may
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
                crate::tools::novelty_gate::read_back_after_attach(server, viewer, existing_id)
                    .await;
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
                truth_value: existing.map(|c| c.truth_value.value()),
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

    // Idempotent canonical claim create + its verb-edge (AUTHORED on a
    // creation, CORROBORATED on a dedup hit).
    let (claim, was_created) = crate::claim_helper::create_claim_idempotent_gated(
        &mut tx,
        viewer,
        &claim,
        Some(signer_typed.as_uuid()),
        "memorize",
        Some(server.edge_signing_key().await?),
        tenancy.decl,
        Some(gate.properties()),
        false,
    )
    .await
    .map_err(from_service)?;
    let claim_uuid = claim.id.as_uuid();
    let tenancy_report =
        crate::claim_helper::claim_tenancy_report(&mut tx, claim_uuid, &tenancy, was_created)
            .await
            .map_err(from_service)?;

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
            .await
            .map_err(from_service)?,
        )
    } else {
        // Option A: a dedup hit. CORROBORATED already fired in the helper, and Trace
        // + Evidence + `update_trace_id` ran above IF and only if the canonical
        // claim had no trace. No DS: it would double-count.
        None
    };

    if was_created {
        let recorded = crate::write_identity::write_actor(Some(agent_id), auth);
        epigraph_db::WriteRecord::claim_created(&mut tx, &recorded, claim_uuid, &content_hash)
            .await;
    }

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
        truth_value: Some(final_truth),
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

pub async fn recall(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RecallParams,
) -> Result<CallToolResult, McpError> {
    // Generate the query embedding ONCE up front. Reused for both the claims
    // dense leg and (when requested) the workflows ANN leg — recall must not
    // re-embed the same query text twice (see `serve_recall`/workflows
    // leg below). `None` on embedder failure degrades both legs: claims fall
    // back to lexical-only (existing behavior) and the workflows leg is
    // skipped entirely (there is no lexical fallback for goal_embedding).
    // The space is resolved, and its embedder found, before anything is
    // embedded: a space this server has no provider for is refused, never
    // answered from the default's vectors, and a provider that fails on this
    // query is an error, not a lexical-only page labelled with the space.
    let space = resolve_space(server, viewer, params.space.as_deref()).await?;
    let embedded = match &space {
        None => server
            .embedder
            .generate(&params.query)
            .await
            .map_err(|e| e.to_string()),
        Some(space) => Ok(server.embed_in_space(space, &params.query).await?),
    };
    let pgvec_opt = match embedded {
        Ok(v) => Some(pgvector_literal(&v)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                query_bytes = params.query.len(),
                "recall: embedder failed; degrading to lexical-only claims leg, no workflows leg"
            );
            None
        }
    };

    serve_recall(server, viewer, params, space.as_ref(), pgvec_opt).await
}

/// [`epigraph_service::spaces::resolve_space`] with this crate's error shape:
/// the readers' `space` parameter, `None` for the default space.
pub(crate) async fn resolve_space(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    name: Option<&str>,
) -> Result<Option<epigraph_db::StoredSpace>, McpError> {
    epigraph_service::spaces::resolve_space(&**server, viewer, name)
        .await
        .map_err(crate::errors::from_service)
}

/// The recall core ([`epigraph_service::recall::recall_post_embed`], shared
/// with `POST /api/v1/recall`) on this server's context, rendered as the
/// tool's JSON text.
async fn serve_recall(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RecallParams,
    space: Option<&epigraph_db::StoredSpace>,
    pgvec_opt: Option<String>,
) -> Result<CallToolResult, McpError> {
    let envelope =
        epigraph_service::recall::recall_post_embed(&**server, viewer, params, space, pgvec_opt)
            .await
            .map_err(crate::errors::from_service)?;
    success_json(&envelope)
}

#[doc(hidden)]
pub mod __test_only {
    use super::{serve_recall, EpiGraphMcpFull, McpError, RecallParams};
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
        let space = super::resolve_space(server, viewer, params.space.as_deref()).await?;
        serve_recall(server, viewer, params, space.as_ref(), pgvec).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
