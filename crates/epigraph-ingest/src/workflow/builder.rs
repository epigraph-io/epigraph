//! Workflow hierarchy walker. Reads a `WorkflowExtraction` and produces an
//! `IngestPlan` of claims + edges + path index. Compound nodes are scoped by
//! `canonical_name` — both their id and their stored `content_hash`; operation
//! atoms use the global `ATOM_NAMESPACE` (shared with documents) and the plain
//! content hash, for cross-source convergence.

use std::collections::HashMap;

use uuid::Uuid;

use crate::common::edges::{decomposes_edge, thesis_derivation_str};
use crate::common::ids::{
    atom_id, compound_claim_id, compound_content_hash, content_hash, workflow_root_id,
};
use crate::common::paths::normalize_claim_path;
use crate::common::plan::{IngestPlan, PlannedClaim, PlannedEdge};
use crate::workflow::schema::WorkflowExtraction;

/// `properties` key that marks a workflow level-0/1/2 row whose stored
/// `content_hash` is `compound_content_hash(blake3(content), <seed>)` rather
/// than `blake3(content)`; its value names the seed
/// ([`CONTENT_HASH_SCOPE_CANONICAL_NAME`]).
///
/// The marker exists because `source_type == "workflow"` alone cannot tell a
/// compound-hash row from one written before backlog 6178a205, which stores the
/// plain digest: `document::stored_content_hash_is_seed_scoped` keys the
/// workflow class on it so a tampered legacy row still reports `mismatch`.
pub const CONTENT_HASH_SCOPE_KEY: &str = "content_hash_scope";

/// Value of [`CONTENT_HASH_SCOPE_KEY`] on workflow structural rows: the stored
/// digest is scoped to the workflow's `canonical_name`.
pub const CONTENT_HASH_SCOPE_CANONICAL_NAME: &str = "canonical_name";

/// Re-derive a [`CONTENT_HASH_SCOPE_CANONICAL_NAME`]-scoped digest and compare
/// it with the stored one.
///
/// `candidate_canonical_names` are the `canonical_name`s of the workflows that
/// EXECUTE the row (its `executes` edges) — a recovered seed, not a guessed
/// one: every writer of a marked row (`build_ingest_plan` through the
/// executor's `executes` loop, and `epigraph_ingest_executor::add_step`) links
/// the row to its own workflow in the same transaction that writes it.
///
/// - `Some(true)`: some candidate reproduces the stored digest. Sound for ANY
///   candidate, because matching `compound_content_hash(blake3(content), name)`
///   requires the body to be a blake3 preimage of what was stored.
/// - `Some(false)`: there is at least one candidate and none reproduces it —
///   the body no longer matches what its workflow wrote (tampering signal).
/// - `None`: no candidate, so the seed is unrecoverable and nothing is decided.
#[must_use]
pub fn canonical_name_scoped_hash_matches<'a>(
    content: &str,
    stored: &[u8; 32],
    candidate_canonical_names: impl IntoIterator<Item = &'a str>,
) -> Option<bool> {
    let plain = content_hash(content);
    let mut any_candidate = false;
    for name in candidate_canonical_names {
        any_candidate = true;
        if compound_content_hash(&plain, name) == *stored {
            return Some(true);
        }
    }
    any_candidate.then_some(false)
}

/// Walk a `WorkflowExtraction` tree and produce a flat list of operations.
///
/// The result includes a `workflow` source-node id (deterministic from
/// `canonical_name + generation`) but does NOT include the `workflow —executes→`
/// edges — those are emitted by `epigraph-mcp::tools::workflow_ingest::do_ingest_workflow`
/// once the workflow row is created. The plan returns claims + intra-claim
/// edges + path index, identical in shape to the document plan.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_ingest_plan(extraction: &WorkflowExtraction) -> IngestPlan {
    let mut claims = Vec::new();
    let mut edges = Vec::new();
    let mut path_index = HashMap::new();

    let canonical_name = &extraction.source.canonical_name;
    let source_type = "workflow";

    // Compound (level 0-2) nodes STORE a `canonical_name`-scoped digest, the
    // same way `document::build_ingest_plan` does (#389). Every workflow claim
    // is authored by the one workflow-ingest system agent, and migration 013
    // puts `UNIQUE (content_hash, agent_id)` on `claims`; a plain
    // `blake3(text)` here made the second workflow sharing a thesis, phase or
    // step text fail with 23505 although its id differs — and `store_workflow`
    // files every workflow under a constant "Body" phase (backlog 6178a205).
    // The id stays `compound_claim_id(blake3(text), canonical_name)`, so
    // already-stored workflows keep their ids. Each such node also carries
    // `CONTENT_HASH_SCOPE_KEY`, which is what `verify_claim` (through
    // `document::stored_content_hash_is_seed_scoped`) keys on: rows written
    // before this change share the `source_type` stamp but keep the plain
    // digest, and must still report a tampered body as `mismatch`. The executor
    // writes properties only on a row it newly inserts, so a re-ingest over a
    // legacy row never marks it.

    // Step 1: Thesis (level 0)
    let thesis_id = if let Some(ref thesis_text) = extraction.thesis {
        let hash = content_hash(thesis_text);
        let id = compound_claim_id(&hash, canonical_name);
        let stored_hash = compound_content_hash(&hash, canonical_name);
        path_index.insert("thesis".to_string(), id);

        claims.push(PlannedClaim {
            id,
            content: thesis_text.clone(),
            level: 0,
            properties: serde_json::json!({
                "level": 0,
                "source_type": source_type,
                "thesis_derivation": thesis_derivation_str(&extraction.thesis_derivation),
                "kind": "workflow_thesis",
                CONTENT_HASH_SCOPE_KEY: CONTENT_HASH_SCOPE_CANONICAL_NAME,
            }),
            content_hash: stored_hash,
            confidence: 1.0,
            methodology: None,
            evidence_type: None,
            // Workflow steps are placed on the default binary frame; labeled
            // axes are a document-ingest declaration (issue #222).
            axis: None,
            supporting_text: None,
            supporting_locator: None,
            enrichment: serde_json::json!({}),
            id_scope: None,
        });
        Some(id)
    } else {
        None
    };

    let mut phase_ids: Vec<Uuid> = Vec::new();

    for (pi, phase) in extraction.phases.iter().enumerate() {
        let phase_path = format!("phases[{pi}]");
        // BUGFIX (k1-trace-bug): `Phase.summary` carries `#[serde(default)]` in
        // schema.rs so it silently defaults to `""` when the field is omitted from
        // JSON input. Passing an empty string as `content` to
        // `ClaimRepository::create_with_id_if_absent` violates the DB constraint
        // `claims_content_not_empty` (`length(TRIM(BOTH FROM content)) > 0`).
        //
        // Root-cause line: this was `content_hash(&phase.summary)` / `content:
        // phase.summary.clone()` with no guard — any caller that omits `summary`
        // would trigger the constraint, regardless of `canonical_name`.
        // `improve_workflow_hierarchy` with `parent_canonical_name =
        // "weekly-capability-audit"` was the first observed trigger, but the bug
        // affects every code path that reaches `build_ingest_plan`.
        //
        // Fix: fall back to `phase.title` (always required, never empty) when
        // `summary` is blank. The hash is computed from whichever string ends up as
        // the claim content so the deterministic ID stays consistent with what is
        // actually persisted.
        let phase_content = if phase.summary.trim().is_empty() {
            phase.title.clone()
        } else {
            phase.summary.clone()
        };
        let phase_hash = content_hash(&phase_content);
        let phase_id = compound_claim_id(&phase_hash, canonical_name);
        phase_ids.push(phase_id);
        path_index.insert(phase_path.clone(), phase_id);

        // `kind: "workflow_step"` is intentionally shared with level-2 step claims
        // below. The label parallels this — `'workflow_step'` covers levels 1 and 2
        // so that `WHERE 'workflow_step' = ANY(labels)` returns all non-thesis,
        // non-atomic hierarchical content under a workflow as a single set. Use
        // `properties.level` (1 vs 2) to disambiguate phase from step when needed.
        claims.push(PlannedClaim {
            id: phase_id,
            content: phase_content,
            level: 1,
            properties: serde_json::json!({
                "level": 1,
                "source_type": source_type,
                "phase": phase.title,
                "kind": "workflow_step",
                CONTENT_HASH_SCOPE_KEY: CONTENT_HASH_SCOPE_CANONICAL_NAME,
            }),
            content_hash: compound_content_hash(&phase_hash, canonical_name),
            confidence: 1.0,
            methodology: None,
            evidence_type: None,
            // Workflow steps are placed on the default binary frame; labeled
            // axes are a document-ingest declaration (issue #222).
            axis: None,
            supporting_text: None,
            supporting_locator: None,
            enrichment: serde_json::json!({}),
            id_scope: None,
        });

        if let Some(tid) = thesis_id {
            edges.push(decomposes_edge(tid, phase_id));
        }

        let mut step_ids: Vec<Uuid> = Vec::new();

        for (si, step) in phase.steps.iter().enumerate() {
            let step_path = format!("{phase_path}.steps[{si}]");
            let step_hash = content_hash(&step.compound);
            let step_id = compound_claim_id(&step_hash, canonical_name);
            step_ids.push(step_id);
            path_index.insert(step_path.clone(), step_id);

            // Normalise once per step to a canonical calibration key (or None);
            // the operation atoms below inherit the same tag. Mirrors the
            // document path (`build_ingest_plan` per-paragraph normalisation):
            // keeps unrecognised extractor values off the BBA, where they'd hit
            // the 0.5 unknown-evidence-type fallback. Thesis (L0) and phase (L1)
            // claims are structural and stay untagged, exactly like the document
            // thesis/section claims.
            let step_evidence_type = crate::common::evidence_type::normalize_evidence_type(
                step.evidence_type.as_deref(),
            );

            claims.push(PlannedClaim {
                id: step_id,
                content: step.compound.clone(),
                level: 2,
                properties: serde_json::json!({
                    "level": 2,
                    "source_type": source_type,
                    "phase": phase.title,
                    "rationale": step.rationale,
                    "kind": "workflow_step",
                    CONTENT_HASH_SCOPE_KEY: CONTENT_HASH_SCOPE_CANONICAL_NAME,
                }),
                content_hash: compound_content_hash(&step_hash, canonical_name),
                confidence: step.confidence,
                methodology: None,
                evidence_type: step_evidence_type.clone(),
                // Workflow steps are placed on the default binary frame; labeled
                // axes are a document-ingest declaration (issue #222).
                axis: None,
                supporting_text: Some(step.rationale.clone()),
                supporting_locator: None,
                enrichment: serde_json::json!({}),
                id_scope: None,
            });

            edges.push(decomposes_edge(phase_id, step_id));

            for (oi, op_text) in step.operations.iter().enumerate() {
                let op_hash = content_hash(op_text);
                // ATOM_NAMESPACE is the SAME namespace documents use → cross-source convergence.
                let oid = atom_id(&op_hash);
                let op_path = format!("{step_path}.operations[{oi}]");
                path_index.insert(op_path, oid);

                let generality = step.generality.get(oi).copied().filter(|&g| g >= 0);

                let mut props = serde_json::json!({
                    "level": 3,
                    "source_type": source_type,
                    "phase": phase.title,
                    "kind": "workflow_atom",
                });
                if let Some(g) = generality {
                    props["generality"] = serde_json::json!(g);
                }

                claims.push(PlannedClaim {
                    id: oid,
                    content: op_text.clone(),
                    level: 3,
                    properties: props,
                    content_hash: op_hash,
                    confidence: step.confidence,
                    methodology: None,
                    evidence_type: step_evidence_type.clone(),
                    // Workflow steps are placed on the default binary frame; labeled
                    // axes are a document-ingest declaration (issue #222).
                    axis: None,
                    supporting_text: Some(step.rationale.clone()),
                    supporting_locator: None,
                    enrichment: serde_json::json!({}),
                    id_scope: None,
                });

                edges.push(decomposes_edge(step_id, oid));
            }
        }

        // step_follows within the phase
        for w in step_ids.windows(2) {
            edges.push(PlannedEdge {
                source_id: w[0],
                source_type: "claim".to_string(),
                target_id: w[1],
                target_type: "claim".to_string(),
                relationship: "step_follows".to_string(),
                properties: serde_json::json!({}),
            });
        }
    }

    // phase_follows between phases
    for w in phase_ids.windows(2) {
        edges.push(PlannedEdge {
            source_id: w[0],
            source_type: "claim".to_string(),
            target_id: w[1],
            target_type: "claim".to_string(),
            relationship: "phase_follows".to_string(),
            properties: serde_json::json!({}),
        });
    }

    // Cross-references from extraction.relationships. One whose path names no
    // node is skipped, because this builder is infallible; every write path
    // refuses such an extraction first ([`unresolved_relationship_paths`]).
    for rel in &extraction.relationships {
        let src_path = normalize_claim_path(&rel.source_path);
        let tgt_path = normalize_claim_path(&rel.target_path);
        let source_id = match path_index.get(&src_path) {
            Some(id) => *id,
            None => continue,
        };
        let target_id = match path_index.get(&tgt_path) {
            Some(id) => *id,
            None => continue,
        };
        let mut props = serde_json::json!({});
        if let Some(ref rationale) = rel.rationale {
            props["rationale"] = serde_json::json!(rationale);
        }
        if let Some(strength) = rel.strength {
            props["strength"] = serde_json::json!(strength);
        }
        edges.push(PlannedEdge {
            source_id,
            source_type: "claim".to_string(),
            target_id,
            target_type: "claim".to_string(),
            relationship: rel.relationship.clone(),
            properties: props,
        });
    }

    // Author → claim edges (same as documents; resolved by MCP layer to real agent UUIDs).
    // `source: "workflow_attribution"` marks them as unverified author NAMES:
    // they carry no ingest-written marker, so the agent card's counts and a
    // claim's `authored_by` never credit them (the operator marker backfill
    // skips them too). The calling agent is recorded by its own `AUTHORED`
    // edge on the claims the ingest created.
    for (author_idx, _author) in extraction.source.authors.iter().enumerate() {
        for planned_claim in &claims {
            edges.push(PlannedEdge {
                source_id: Uuid::nil(),
                source_type: "author_placeholder".to_string(),
                target_id: planned_claim.id,
                target_type: "claim".to_string(),
                relationship: "asserts".to_string(),
                properties: serde_json::json!({
                    "author_index": author_idx,
                    "role": "author",
                    "source": "workflow_attribution",
                }),
            });
        }
    }

    IngestPlan {
        claims,
        edges,
        path_index,
    }
}

/// Compute the deterministic `workflows.id` for an extraction's source.
#[must_use]
pub fn root_workflow_id(extraction: &WorkflowExtraction) -> Uuid {
    workflow_root_id(
        &extraction.source.canonical_name,
        extraction.source.generation,
    )
}

/// The relationship paths of `extraction` that name no thesis, phase, step or
/// operation of it, which [`build_ingest_plan`] would skip. Looked up in the
/// builder's own `path_index`, so the two cannot disagree.
#[must_use]
pub fn unresolved_relationship_paths(
    extraction: &WorkflowExtraction,
) -> Vec<crate::common::paths::UnresolvedRelationshipPath> {
    crate::common::paths::unresolved_paths(
        &extraction.relationships,
        &build_ingest_plan(extraction).path_index,
    )
}

impl crate::common::walker::Walker for WorkflowExtraction {
    fn build_ingest_plan(&self) -> IngestPlan {
        build_ingest_plan(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::schema::ThesisDerivation;
    use crate::workflow::schema::{Phase, Step, WorkflowSource};

    fn extraction_with_empty_phase_summary() -> WorkflowExtraction {
        WorkflowExtraction {
            source: WorkflowSource {
                canonical_name: "weekly-capability-audit".to_string(),
                goal: "Audit weekly capabilities".to_string(),
                generation: 1,
                parent_canonical_name: Some("weekly-capability-audit".to_string()),
                authors: vec![],
                expected_outcome: None,
                tags: vec![],
                metadata: serde_json::json!({}),
            },
            thesis: Some("Thesis text".to_string()),
            thesis_derivation: ThesisDerivation::TopDown,
            phases: vec![Phase {
                title: "Capability Review".to_string(),
                summary: "".to_string(), // empty — serde default; triggers constraint bug
                steps: vec![Step {
                    compound: "Review all capabilities".to_string(),
                    rationale: "Need to know what we have".to_string(),
                    operations: vec!["List capabilities".to_string()],
                    generality: vec![1],
                    confidence: 0.9,
                    evidence_type: None,
                }],
            }],
            relationships: vec![],
        }
    }

    /// Regression: a Phase with `summary = ""` (the serde default when the field
    /// is omitted from JSON) must NOT produce a PlannedClaim with empty content,
    /// because the DB enforces `claims_content_not_empty` CHECK
    /// `(length(TRIM(BOTH FROM content)) > 0)`.
    ///
    /// Root cause: `Phase.summary` is `#[serde(default)]` (schema.rs:54), so it
    /// defaults to `""`. `build_ingest_plan` previously passed `phase.summary.clone()`
    /// directly as `PlannedClaim.content` for level-1 phase claims without guarding
    /// against an empty value. The fix falls back to `phase.title` when `summary`
    /// is blank, which is always present and required.
    #[test]
    fn phase_with_empty_summary_falls_back_to_title() {
        let extraction = extraction_with_empty_phase_summary();
        let plan = build_ingest_plan(&extraction);

        for claim in &plan.claims {
            assert!(
                !claim.content.trim().is_empty(),
                "PlannedClaim at level {} has empty content (would violate \
                 claims_content_not_empty); id={:?}",
                claim.level,
                claim.id,
            );
        }

        // The phase claim (level=1) must have fallen back to the title.
        let phase_claim = plan
            .claims
            .iter()
            .find(|c| c.level == 1)
            .expect("expected a level-1 phase claim");
        assert_eq!(
            phase_claim.content, "Capability Review",
            "phase claim content should be the phase title when summary is empty"
        );
    }

    /// A whitespace-only summary is as blank as an empty one (backlog
    /// c08b1937): the guard is `summary.trim().is_empty()`, so spaces, a tab
    /// or a newline alone fall back to the title too. An untrimmed check
    /// would plan a whitespace-only phase claim, which
    /// `claims_content_not_empty` (`length(trim(content)) > 0`) then refuses,
    /// failing the whole ingest.
    #[test]
    fn phase_with_whitespace_summary_falls_back_to_title() {
        for blank in ["   ", "\t\n"] {
            let mut extraction = extraction_with_empty_phase_summary();
            extraction.phases[0].summary = blank.to_string();
            let plan = build_ingest_plan(&extraction);

            let phase_claim = plan
                .claims
                .iter()
                .find(|c| c.level == 1)
                .expect("expected a level-1 phase claim");
            assert_eq!(
                phase_claim.content, extraction.phases[0].title,
                "a whitespace-only summary ({blank:?}) must fall back to the phase title"
            );
        }
    }

    /// A Phase with a non-empty summary must continue to use the summary as
    /// content (no regression).
    #[test]
    fn phase_with_nonempty_summary_uses_summary() {
        let mut extraction = extraction_with_empty_phase_summary();
        extraction.phases[0].summary = "Non-empty summary text".to_string();
        let plan = build_ingest_plan(&extraction);

        let phase_claim = plan
            .claims
            .iter()
            .find(|c| c.level == 1)
            .expect("expected a level-1 phase claim");
        assert_eq!(phase_claim.content, "Non-empty summary text");
    }

    /// Two workflows that share thesis, phase and step TEXT must not share a
    /// stored `content_hash` on any structural (level 0–2) node.
    ///
    /// Every workflow claim is authored by the one workflow-ingest system
    /// agent, and migration 013 puts `UNIQUE (content_hash, agent_id)` on
    /// `claims`. A plain `blake3(text)` digest on a structural node therefore
    /// makes the SECOND workflow carrying that text fail with 23505 ("Duplicate
    /// entity already exists") even though its row id
    /// (`compound_claim_id(hash, canonical_name)`) is distinct — and
    /// `store_workflow` files every workflow under a constant "Body" phase, so
    /// the second `store_workflow` always hit it (backlog 6178a205).
    ///
    /// Level-3 operation atoms are the converse and must STAY plain: their id
    /// is `atom_id(blake3(text))`, shared across workflows and documents on
    /// purpose, so their digest must be shared too.
    #[test]
    fn workflow_structural_hashes_are_scoped_to_canonical_name() {
        use crate::common::ids::compound_content_hash;

        let make = |name: &str| WorkflowExtraction {
            source: WorkflowSource {
                canonical_name: name.to_string(),
                goal: "Same goal".to_string(),
                generation: 0,
                parent_canonical_name: None,
                authors: vec![],
                expected_outcome: None,
                tags: vec![],
                metadata: serde_json::json!({}),
            },
            thesis: Some("Same thesis".to_string()),
            thesis_derivation: ThesisDerivation::TopDown,
            phases: vec![Phase {
                title: "Body".to_string(),
                summary: "Body".to_string(),
                steps: vec![Step {
                    compound: "Run tests".to_string(),
                    rationale: String::new(),
                    operations: vec!["cargo test".to_string()],
                    generality: vec![1],
                    confidence: 0.8,
                    evidence_type: None,
                }],
            }],
            relationships: vec![],
        };
        let plan_a = build_ingest_plan(&make("wf-a"));
        let plan_b = build_ingest_plan(&make("wf-b"));
        assert_eq!(plan_a.claims.len(), 4, "thesis, phase, step, atom");
        assert_eq!(plan_b.claims.len(), 4, "thesis, phase, step, atom");

        let mut structural = 0;
        for (a, b) in plan_a.claims.iter().zip(&plan_b.claims) {
            assert_eq!(a.level, b.level, "plans must line up level-by-level");
            assert_eq!(a.content, b.content, "fixture shares every text");
            let plain = content_hash(&a.content);
            if a.level <= 2 {
                structural += 1;
                assert_ne!(
                    a.content_hash, b.content_hash,
                    "level-{} node {:?}: two workflows sharing this text store the same \
                     digest, so the second collides on uq_claims_content_hash_agent",
                    a.level, a.content
                );
                assert_eq!(
                    a.content_hash,
                    compound_content_hash(&plain, "wf-a"),
                    "level-{} node {:?} must store compound_content_hash(blake3(text), \
                     canonical_name)",
                    a.level,
                    a.content
                );
                assert_eq!(
                    b.content_hash,
                    compound_content_hash(&plain, "wf-b"),
                    "level-{} node {:?} must store compound_content_hash(blake3(text), \
                     canonical_name)",
                    b.level,
                    b.content
                );
                // The id stays keyed on the PLAIN hash, so already-stored
                // workflows keep their ids.
                assert_eq!(a.id, compound_claim_id(&plain, "wf-a"));
            } else {
                assert_eq!(
                    a.content_hash, plain,
                    "operation atom {:?} must store the plain hash so it converges",
                    a.content
                );
                assert_eq!(b.content_hash, plain);
                assert_eq!(a.id, b.id, "atoms converge across workflows");
            }
        }
        assert_eq!(structural, 3, "thesis, phase and step are all structural");
    }
}
