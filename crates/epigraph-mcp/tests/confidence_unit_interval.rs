//! Every MCP tool that takes a caller's number in `[0.0, 1.0]` (a confidence,
//! strength, reliability, truth value or minimum strength) refuses one outside
//! it with INVALID_PARAMS naming the parameter, and writes nothing
//! (backlog 41cd11dd).
//!
//! These tools used to clamp: `1.5` was stored as `1.0`, `-0.1` as `0.0`, and
//! `NaN` became a default or passed straight through, so the caller never
//! learned its number was wrong. Each family is driven through its real tool
//! entry point with `1.5`, `-0.1`, `NaN` and `+inf` (refused, nothing written)
//! and with the two ends `0.0` and `1.0` (accepted), so a check written as an
//! open interval fails too.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_crypto::AgentSigner;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use epigraph_mcp::tools::alternative_sets::SuggestAlternativeSetsParams;
use epigraph_mcp::types::{
    ConsolidateClaimsParams, IngestDocumentInlineParams, IngestDocumentSpineParams,
    IngestWorkflowParams, MemorizeParams, StoreWorkflowParams, SubmitClaimParams,
    SubmitDsEvidenceParams, SupersedeClaimParams, UpdateWithEvidenceParams,
};
use rmcp::model::{CallToolResult, ErrorCode};
use sqlx::PgPool;
use uuid::Uuid;

/// Out of range, `NaN` and an infinity: each must be refused.
const REFUSED: [f64; 4] = [1.5, -0.1, f64::NAN, f64::INFINITY];
/// The two ends of the closed interval: each must be accepted.
const ACCEPTED: [f64; 2] = [0.0, 1.0];

/// The call was refused as the caller's error, naming `field` and the range.
fn assert_refused(what: &str, v: f64, field: &str, res: Result<CallToolResult, McpError>) {
    let err = match res {
        Ok(_) => panic!("{what}: {field} = {v} must be refused, but the call succeeded"),
        Err(e) => e,
    };
    assert_eq!(
        err.code,
        ErrorCode::INVALID_PARAMS,
        "{what}: {field} = {v} is the caller's error; got {err:?}"
    );
    assert!(
        err.message.contains(field) && err.message.contains("0.0 to 1.0"),
        "{what}: the refusal must name {field} and the range, got: {}",
        err.message
    );
}

fn assert_accepted(what: &str, v: f64, res: Result<CallToolResult, McpError>) {
    if let Err(e) = res {
        panic!("{what}: {v} is inside [0.0, 1.0] and must be accepted; got {e:?}");
    }
}

async fn count(pool: &PgPool, sql: &str, bind: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn claims_with_content(pool: &PgPool, content: &str) -> i64 {
    count(
        pool,
        "SELECT COUNT(*) FROM claims WHERE content = $1",
        content,
    )
    .await
}

fn scoped_server(pool: &PgPool, scoped: epigraph_db::ScopedPool) -> EpiGraphMcpFull {
    common::build_scoped_test_server(pool.clone(), scoped)
}

// ── submit_claim (and batch_submit_claims, resolve_backlog_item, which share
//    its preparation) ─────────────────────────────────────────────────────

fn submit_params(content: &str, confidence: f64) -> SubmitClaimParams {
    SubmitClaimParams {
        content: content.into(),
        methodology: "deductive_logic".into(),
        evidence_data: "ev".into(),
        evidence_type: "logical".into(),
        confidence,
        source_url: None,
        reasoning: None,
        labels: vec![],
        novelty_threshold: None,
        visibility: Some("public".to_string()),
        group_id: None,
        dataset: None,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_claim_refuses_a_confidence_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    for v in REFUSED {
        let content = format!("unit interval submit refused {v} {}", Uuid::new_v4());
        let res =
            tools::claims::submit_claim(&server, &viewer, submit_params(&content, v), None).await;
        assert_refused("submit_claim", v, "confidence", res);
        assert_eq!(claims_with_content(&pool, &content).await, 0, "{v}");
    }
    for v in ACCEPTED {
        let content = format!("unit interval submit accepted {v} {}", Uuid::new_v4());
        let res =
            tools::claims::submit_claim(&server, &viewer, submit_params(&content, v), None).await;
        assert_accepted("submit_claim", v, res);
        assert_eq!(claims_with_content(&pool, &content).await, 1, "{v}");
    }
}

// ── memorize ──────────────────────────────────────────────────────────────

fn memorize_params(content: &str, confidence: f64) -> MemorizeParams {
    MemorizeParams {
        content: content.into(),
        confidence: Some(confidence),
        tags: None,
        novelty_threshold: None,
        visibility: Some("public".to_string()),
        group_id: None,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn memorize_refuses_a_confidence_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    for v in REFUSED {
        let content = format!("unit interval memorize refused {v} {}", Uuid::new_v4());
        let res =
            tools::memory::memorize(&server, &viewer, memorize_params(&content, v), None).await;
        assert_refused("memorize", v, "confidence", res);
        assert_eq!(claims_with_content(&pool, &content).await, 0, "{v}");
    }
    for v in ACCEPTED {
        let content = format!("unit interval memorize accepted {v} {}", Uuid::new_v4());
        let res =
            tools::memory::memorize(&server, &viewer, memorize_params(&content, v), None).await;
        assert_accepted("memorize", v, res);
        assert_eq!(claims_with_content(&pool, &content).await, 1, "{v}");
    }
}

// ── update_with_evidence ──────────────────────────────────────────────────

fn uwe_params(claim_id: Uuid, data: &str, strength: f64) -> UpdateWithEvidenceParams {
    UpdateWithEvidenceParams {
        submission_id: None,
        canonical_name: None,
        step_index: None,
        claim_id: claim_id.to_string(),
        evidence_type: "Empirical".to_string(),
        evidence_data: data.to_string(),
        source_url: None,
        supports: true,
        strength,
        labels: vec![],
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_refuses_a_strength_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    let claim =
        common::seed_claim(&pool, &format!("unit interval uwe {}", Uuid::new_v4()), 0.5).await;
    let evidence_rows = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count evidence")
    };
    for v in REFUSED {
        let res = tools::claims::update_with_evidence(
            &server,
            &viewer,
            uwe_params(claim, &format!("refused {v}"), v),
            None,
        )
        .await;
        assert_refused("update_with_evidence", v, "strength", res);
    }
    assert_eq!(
        evidence_rows(pool.clone()).await,
        0,
        "a refusal writes no evidence"
    );
    for v in ACCEPTED {
        let res = tools::claims::update_with_evidence(
            &server,
            &viewer,
            uwe_params(claim, &format!("accepted {v}"), v),
            None,
        )
        .await;
        assert_accepted("update_with_evidence", v, res);
    }
    assert_eq!(evidence_rows(pool).await, 2);
}

// ── consolidate_claims ────────────────────────────────────────────────────

async fn seed_owned_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
         VALUES ($1, sha256($1::bytea), 0.6, $2, true) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// As `consolidate_tool.rs`: the merge runs in a transaction stamped from the
/// acting agent, so the server is built FROM a `ScopedPool`.
async fn consolidate_server(pool: &PgPool) -> EpiGraphMcpFull {
    let scoped = fixture::scoped_pool(pool).await;
    let signer = AgentSigner::from_bytes(&[0u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped)
}

#[sqlx::test(migrations = "../../migrations")]
async fn consolidate_claims_refuses_a_confidence_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = consolidate_server(&pool).await;
    let agent = common::seed_agent(&pool).await;
    let merge = |merged: String, ids: [Uuid; 2], confidence: f64| ConsolidateClaimsParams {
        source_claim_ids: ids.iter().map(ToString::to_string).collect(),
        merged_content: merged,
        mode: "merge".to_string(),
        survivor_claim_id: None,
        reason: "unit interval".to_string(),
        confidence: Some(confidence),
    };
    for (i, v) in REFUSED.into_iter().chain(ACCEPTED).enumerate() {
        let ids = [
            seed_owned_claim(
                &pool,
                agent,
                &format!("unit interval src a{i} {}", Uuid::new_v4()),
            )
            .await,
            seed_owned_claim(
                &pool,
                agent,
                &format!("unit interval src b{i} {}", Uuid::new_v4()),
            )
            .await,
        ];
        let merged = format!("unit interval merged {i} {}", Uuid::new_v4());
        let res = tools::consolidate::consolidate_claims(
            &server,
            &viewer,
            merge(merged.clone(), ids, v),
            None,
        )
        .await;
        if ACCEPTED.contains(&v) {
            assert_accepted("consolidate_claims", v, res);
            assert_eq!(claims_with_content(&pool, &merged).await, 1, "{v}");
        } else {
            assert_refused("consolidate_claims", v, "confidence", res);
            assert_eq!(claims_with_content(&pool, &merged).await, 0, "{v}");
        }
    }
}

// ── submit_ds_evidence ────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_refuses_a_reliability_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    let frame_id =
        tools::ds_auto::ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &viewer)
            .await
            .expect("binary frame");
    let params = |claim: Uuid, reliability: f64| SubmitDsEvidenceParams {
        claim_id: claim.to_string(),
        frame_id: frame_id.to_string(),
        hypothesis_index: 0,
        masses: serde_json::json!({"0": 0.8, "~": 0.2}),
        reliability: Some(reliability),
        combination_method: None,
        gamma: None,
        perspective_id: None,
        // No evidence_type: the legacy branch, where `reliability` is applied.
        evidence_type: None,
        locality_tag: None,
    };
    for v in REFUSED.into_iter().chain(ACCEPTED) {
        let claim = common::seed_claim(
            &pool,
            &format!("unit interval ds {v} {}", Uuid::new_v4()),
            0.5,
        )
        .await;
        let res = tools::ds::submit_ds_evidence(&server, &viewer, params(claim, v), None).await;
        let bbas: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mass_functions WHERE claim_id = $1")
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("count BBAs");
        if ACCEPTED.contains(&v) {
            assert_accepted("submit_ds_evidence", v, res);
            assert_eq!(bbas, 1, "{v}");
        } else {
            assert_refused("submit_ds_evidence", v, "reliability", res);
            assert_eq!(bbas, 0, "{v}");
        }
    }
}

// ── store_workflow ────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn store_workflow_refuses_a_confidence_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    let tenancy = common::stdio_public_tenancy(&server).await;
    for v in REFUSED.into_iter().chain(ACCEPTED) {
        let goal = format!("unit interval store workflow {v} {}", Uuid::new_v4());
        let res = tools::workflows::store_workflow(
            &server,
            &viewer,
            StoreWorkflowParams {
                force_new: None,
                tenancy: Some(tenancy),
                goal: goal.clone(),
                steps: vec!["gather the inputs".into(), "run the transform".into()],
                prerequisites: None,
                expected_outcome: None,
                confidence: Some(v),
                tags: None,
            },
            None,
        )
        .await;
        let rows = count(
            &pool,
            "SELECT COUNT(*) FROM workflows WHERE goal = $1",
            &goal,
        )
        .await;
        if ACCEPTED.contains(&v) {
            assert_accepted("store_workflow", v, res);
            assert_eq!(rows, 1, "{v}");
        } else {
            assert_refused("store_workflow", v, "confidence", res);
            assert_eq!(rows, 0, "{v}");
        }
    }
}

// ── ingest_workflow (a step's confidence inside the extraction) ───────────

fn workflow_extraction(
    canonical_name: &str,
    confidence: f64,
) -> epigraph_ingest::workflow::WorkflowExtraction {
    let mut extraction: epigraph_ingest::workflow::WorkflowExtraction =
        serde_json::from_value(serde_json::json!({
            "source": {
                "canonical_name": canonical_name,
                "goal": format!("unit interval ingest {canonical_name}"),
                "generation": 0,
                "authors": []
            },
            "thesis": format!("Thesis of {canonical_name}"),
            "thesis_derivation": "TopDown",
            "phases": [{
                "title": "Phase One",
                "summary": format!("The only phase of {canonical_name}"),
                "steps": [{
                    "compound": format!("The only step of {canonical_name}"),
                    "rationale": "fixture",
                    "operations": [format!("The only operation of {canonical_name}")],
                    "generality": [1],
                    "confidence": 0.5
                }]
            }],
            "relationships": []
        }))
        .expect("fixture parses");
    // Set on the struct, not in the JSON: JSON cannot carry NaN or infinity.
    extraction.phases[0].steps[0].confidence = confidence;
    extraction
}

#[sqlx::test(migrations = "../../migrations")]
async fn ingest_workflow_refuses_a_step_confidence_outside_the_unit_interval(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    let tenancy = common::stdio_public_tenancy(&server).await;
    for (i, v) in REFUSED.into_iter().chain(ACCEPTED).enumerate() {
        let name = format!("unit-interval-ingest-{i}-{}", Uuid::new_v4());
        let res = tools::workflow_ingest::ingest_workflow(
            &server,
            &viewer,
            IngestWorkflowParams {
                extraction: workflow_extraction(&name, v),
                tenancy: Some(tenancy),
                embed: Some(false),
                force_new: None,
            },
            None,
        )
        .await;
        let rows = count(
            &pool,
            "SELECT COUNT(*) FROM workflows WHERE canonical_name = $1",
            &name,
        )
        .await;
        if ACCEPTED.contains(&v) {
            assert_accepted("ingest_workflow", v, res);
            assert_eq!(rows, 1, "{v}");
        } else {
            assert_refused("ingest_workflow", v, "phases[0].steps[0]", res);
            assert_eq!(rows, 0, "{v}");
        }
    }
}

// ── ingest_document_inline (a paragraph's confidence) ─────────────────────

fn document_extraction(
    tag: &str,
    atom: &str,
    confidence: f64,
) -> epigraph_ingest::document::schema::DocumentExtraction {
    let mut extraction: epigraph_ingest::document::schema::DocumentExtraction =
        serde_json::from_value(serde_json::json!({
            "source": {
                "title": format!("Unit interval {tag}"),
                "doi": format!("10.0000/unit-interval-{tag}"),
                "source_type": "Paper",
                "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
            },
            "thesis": format!("Thesis of {tag}."),
            "thesis_derivation": "TopDown",
            "sections": [{
                "title": "S",
                "paragraphs": [{
                    "text": format!("Paragraph of {tag}."),
                    "atoms": [atom],
                    "generality": [1],
                    "confidence": 0.5
                }]
            }],
            "relationships": []
        }))
        .expect("fixture parses");
    extraction.sections[0].paragraphs[0].confidence = confidence;
    extraction
}

#[sqlx::test(migrations = "../../migrations")]
async fn ingest_document_inline_refuses_a_paragraph_confidence_outside_the_unit_interval(
    pool: PgPool,
) {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let scoped = fixture::scoped_pool(&pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .with_scoped_pool(scoped);
    for (i, v) in REFUSED.into_iter().chain(ACCEPTED).enumerate() {
        let tag = format!("{i}-{}", Uuid::new_v4());
        let atom = format!("The unit interval atom {tag} holds.");
        let res = tools::ingestion::ingest_document_inline(
            &server,
            &viewer,
            IngestDocumentInlineParams {
                wait: Some(true),
                extraction: document_extraction(&tag, &atom, v),
                visibility: Some("public".to_string()),
                group_id: None,
                workflow_id: None,
                refuse_other_scope_copy: None,
            },
            None,
        )
        .await;
        if ACCEPTED.contains(&v) {
            assert_accepted("ingest_document_inline", v, res);
            assert_eq!(claims_with_content(&pool, &atom).await, 1, "{v}");
        } else {
            assert_refused(
                "ingest_document_inline",
                v,
                "sections[0].paragraphs[0].confidence",
                res,
            );
            assert_eq!(claims_with_content(&pool, &atom).await, 0, "{v}");
        }
    }
}

// ── ingest_document_spine (the walk's own check: this entry point has no
//    handler-level check, so it pins the one inside `walk_document`, which
//    the CLI's document ingest also reaches) ──────────────────────────────

fn spine_extraction(
    tag: &str,
    paragraph: &str,
    confidence: f64,
) -> epigraph_ingest::document::schema::DocumentExtraction {
    let mut extraction: epigraph_ingest::document::schema::DocumentExtraction =
        serde_json::from_value(serde_json::json!({
            "source": {
                "title": format!("Unit interval spine {tag}"),
                "doi": format!("10.0000/unit-interval-spine-{tag}"),
                "source_type": "Paper",
                "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
            },
            "thesis": format!("Spine thesis of {tag}."),
            "thesis_derivation": "TopDown",
            "sections": [{
                "title": "S",
                "paragraphs": [{
                    "text": paragraph,
                    "atoms": [],
                    "generality": [],
                    "confidence": 0.5
                }]
            }],
            "relationships": []
        }))
        .expect("fixture parses");
    extraction.sections[0].paragraphs[0].confidence = confidence;
    extraction
}

#[sqlx::test(migrations = "../../migrations")]
async fn ingest_document_spine_refuses_a_paragraph_confidence_outside_the_unit_interval(
    pool: PgPool,
) {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let scoped = fixture::scoped_pool(&pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .with_scoped_pool(scoped);
    for (i, v) in REFUSED.into_iter().chain(ACCEPTED).enumerate() {
        let tag = format!("{i}-{}", Uuid::new_v4());
        let paragraph = format!("The unit interval spine paragraph {tag}.");
        let res = tools::ingestion::ingest_document_spine(
            &server,
            &viewer,
            IngestDocumentSpineParams {
                extraction: spine_extraction(&tag, &paragraph, v),
                visibility: Some("public".to_string()),
                group_id: None,
                workflow_id: None,
                refuse_other_scope_copy: None,
            },
            None,
        )
        .await;
        if ACCEPTED.contains(&v) {
            assert_accepted("ingest_document_spine", v, res);
            assert_eq!(claims_with_content(&pool, &paragraph).await, 1, "{v}");
        } else {
            assert_refused(
                "ingest_document_spine",
                v,
                "sections[0].paragraphs[0].confidence",
                res,
            );
            assert_eq!(claims_with_content(&pool, &paragraph).await, 0, "{v}");
        }
    }
}

// ── suggest_alternative_sets (read; its HTTP twin is pinned in
//    epigraph-api's mcp_twin_read_routes.rs) ──────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn suggest_alternative_sets_refuses_a_min_pair_strength_outside_the_unit_interval(
    pool: PgPool,
) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = scoped_server(&pool, fixture::scoped_pool(&pool).await);
    let params = |v: f64| SuggestAlternativeSetsParams {
        target_claim_id: None,
        min_pair_strength: v,
        exclude_settled: true,
        surface_reconsiderations: false,
    };
    for v in REFUSED {
        let res =
            tools::alternative_sets::suggest_alternative_sets(&server, &viewer, params(v)).await;
        assert_refused("suggest_alternative_sets", v, "min_pair_strength", res);
    }
    for v in ACCEPTED {
        let res =
            tools::alternative_sets::suggest_alternative_sets(&server, &viewer, params(v)).await;
        assert_accepted("suggest_alternative_sets", v, res);
    }
}

// ── supersede_claim ───────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn supersede_claim_refuses_a_truth_value_outside_the_unit_interval(pool: PgPool) {
    let server = scoped_server(
        &pool,
        fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(pool.clone()),
    );
    let (auth, admin_viewer) = common::granted_server_admin(&server, &pool).await;
    for (i, v) in REFUSED.into_iter().chain(ACCEPTED).enumerate() {
        let old = common::seed_claim(
            &pool,
            &format!("unit interval supersede v1 {i} {}", Uuid::new_v4()),
            0.5,
        )
        .await;
        let replacement = format!("unit interval supersede v2 {i} {}", Uuid::new_v4());
        let res = tools::supersede::supersede_claim(
            &server,
            &admin_viewer,
            SupersedeClaimParams {
                claim_id: old.to_string(),
                content: replacement.clone(),
                truth_value: v,
                reason: "unit interval".into(),
                cause: None,
            },
            Some(&auth),
        )
        .await;
        let old_current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
            .bind(old)
            .fetch_one(&pool)
            .await
            .expect("old claim");
        if ACCEPTED.contains(&v) {
            assert_accepted("supersede_claim", v, res);
            assert!(
                !old_current,
                "{v}: an accepted supersede retires the old claim"
            );
        } else {
            assert_refused("supersede_claim", v, "truth_value", res);
            assert!(old_current, "{v}: a refused supersede retires nothing");
            assert_eq!(claims_with_content(&pool, &replacement).await, 0, "{v}");
        }
    }
}
