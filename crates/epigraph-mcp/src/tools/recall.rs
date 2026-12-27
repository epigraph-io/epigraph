//! `recall_with_context` and `claim_context` MCP tools: the transport half.
//!
//! The pipeline (retrieval, post-passes, batched structural context, audit
//! write) and its parameter and answer types are
//! [`epigraph_service::recall_context`] (backlog e4437f4d), shared with
//! `POST /api/v1/recall/context`; they are re-exported here so this module's
//! paths stay what callers and tests import. This file keeps what is MCP's:
//! the query embedding (`McpEmbedder`), the `claim_context` tool and the JSON
//! rendering.

use rmcp::model::{CallToolResult, ContentBlock};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{
    from_service, internal_error, internal_error_logged, invalid_params, McpError,
};
use crate::server::EpiGraphMcpFull;
use crate::tools::memory::resolve_space;

pub use epigraph_service::recall_context::{
    assemble_neighbor_paragraphs, fetch_batched_context, AtomChild, BatchedContext, CorpusScope,
    CorroboratesEdge, EdgeDirection, EpistemicEdgeNeighbor, NeighborParagraph, NeighborPath,
    PaperMeta, ParagraphCore, RecallHit, RecallWithContextParams, RecallWithContextResponse,
    SectionMeta, SiblingParagraph,
};

/// A `recall_with_context` step failed on the server: the caller reads which
/// step (designed text), and the error itself goes to the server log
/// (`internal_error_logged`). Replaces `internal_error(format!("step: {e}"))`,
/// which sent the caller only the fixed redacted message and so discarded the
/// step too (backlog e0f0cb68 (2), tests/internal_error_format_ratchet.rs).
/// The service core's steps answer the same text
/// ([`epigraph_service::recall_context::recall_fault`]).
fn recall_fault(step: &str, cause: impl std::fmt::Display) -> McpError {
    internal_error_logged(
        format!("recall_with_context: {step}; the detail is in the server log"),
        cause,
    )
}

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// [`epigraph_service::recall_context::reject_diverse_with_paper_doi_filter`]
/// with this crate's error shape.
fn reject_diverse_with_paper_doi_filter(params: &RecallWithContextParams) -> Result<(), McpError> {
    epigraph_service::recall_context::reject_diverse_with_paper_doi_filter(params)
        .map_err(from_service)
}

/// The post-embed pipeline (`epigraph_service::recall_context`), rendered:
/// shared by [`recall_with_context`] and
/// `__test_only::recall_with_context_with_pgvec`, the entry point that lets
/// integration tests skip the OpenAI embedder.
async fn render_post_embed(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: &RecallWithContextParams,
    centroid_dim: u32,
    space: Option<&epigraph_db::StoredSpace>,
    pgvec: &str,
) -> Result<CallToolResult, McpError> {
    let response = epigraph_service::recall_context::recall_with_context_post_embed(
        &**server,
        viewer,
        params,
        centroid_dim,
        space,
        pgvec,
    )
    .await
    .map_err(from_service)?;
    success_json(&response)
}

pub async fn recall_with_context(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RecallWithContextParams,
) -> Result<CallToolResult, McpError> {
    // Also before any read or the embedding call (it runs again in the core,
    // for the test entry point), so a refused combination costs no embedding
    // and is reported as invalid_params even with the embedder down.
    reject_diverse_with_paper_doi_filter(&params)?;

    // Stage 1: centroid_dim, refused before the embedding is paid for.
    let centroid_dim =
        epigraph_service::recall_context::resolve_centroid_dim(&params).map_err(from_service)?;

    // The space, and what cannot be combined with it, also before the
    // embedding.
    let space = resolve_space(server, viewer, params.space.as_deref()).await?;
    epigraph_service::recall_context::reject_space_combinations(&params, space.as_ref())
        .map_err(from_service)?;

    // Stage 2: embed the query, with the space's own provider (`generate` is
    // the default space's 1536-d -small model).
    let query_embedding = match &space {
        None => server
            .embedder
            .generate(&params.query)
            .await
            .map_err(|e| recall_fault("could not embed the query", e))?,
        Some(space) => server.embed_in_space(space, &params.query).await?,
    };
    let pgvec = epigraph_db::pgvector_literal(&query_embedding);

    // The lens is resolved and existence-checked once, in the service's
    // post-embed step, before the page loop.
    render_post_embed(
        server,
        viewer,
        &params,
        centroid_dim,
        space.as_ref(),
        &pgvec,
    )
    .await
}

/// Weight applied to `in_epistemic_degree` in the graph-expansion rerank
/// formula: `similarity * (1 + GRAPH_EXPANSION_DEGREE_WEIGHT * in_degree)`.
/// Matches the coefficient named in claim 29e789fd's design sketch.
/// Parameters of `claim_context`: the structural context of ONE claim, by id.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ClaimContextParams {
    #[schemars(
        description = "UUID of the claim to describe: a paragraph, atom, section, workflow step or any submit_claim / memorize claim. Embedded or not."
    )]
    pub claim_id: String,
    #[schemars(
        description = "Sibling paragraphs to return (default 8), as in recall_with_context."
    )]
    pub siblings_limit: Option<u32>,
    #[schemars(
        description = "Corroborating neighbours to return (default 4), as in recall_with_context."
    )]
    pub corroborates_limit: Option<u32>,
    #[schemars(
        description = "Epistemic edges to return (default 4, minimum 1), as in recall_with_context."
    )]
    pub epistemic_limit: Option<u32>,
    #[schemars(
        description = "Neighbour paragraphs to return (default 16), as in recall_with_context."
    )]
    pub neighbor_paragraphs_limit: Option<u32>,
    #[schemars(
        description = "Optional lens frame UUID. Give it together with perspective_id to annotate the hit with that lens, as in recall_with_context."
    )]
    pub frame_id: Option<String>,
    #[schemars(description = "Optional lens perspective UUID (with frame_id).")]
    pub perspective_id: Option<String>,
}

/// What `claim_context` returns: the claim id asked for and that claim's hit,
/// built by the same pipeline as a `recall_with_context` hit. `context` has
/// every field such a hit has except `similarity`: nothing was searched, so
/// there is no similarity to report. `degraded` lists the optional reads that
/// failed, as in a `recall_with_context` answer; it is absent when none did.
#[derive(Debug, Clone, Serialize)]
pub struct ClaimContextResponse {
    pub claim_id: Uuid,
    pub context: serde_json::Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<&'static str>,
}

/// `claim_context`: the document context of one claim (paper, section, atoms,
/// siblings, epistemic edges), looked up BY ID.
///
/// `recall_with_context` returns this block only for search hits, so getting
/// it for a known claim meant searching for the claim's own text and hoping it
/// ranked first; a near-duplicate sometimes did, and a claim with no embedding
/// was never returned at all (backlog 0720d208). This runs the same pipeline
/// with the candidate pinned to `claim_id`, so the answer is that claim or
/// nothing.
///
/// # Errors
/// `invalid_params` for a malformed id, a half-given lens, and a claim that is
/// absent or that the viewer cannot read (one answer for both, so the tool is
/// not an existence oracle).
pub async fn claim_context(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ClaimContextParams,
) -> Result<CallToolResult, McpError> {
    let claim_id = crate::errors::parse_uuid(&params.claim_id)?;
    let lens = crate::tools::lens::resolve_lens(
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    if let Some((frame_id, perspective_id)) = lens {
        let mut read = server.read_as(viewer, "claim_context").await?;
        crate::tools::lens::validate_lens_exists(&mut read, viewer, frame_id, perspective_id)
            .await?;
        read.commit().await.map_err(internal_error)?;
    }
    // The recall request with every retrieval option off. The query is empty
    // and no vector is passed: a pinned read never reaches the kNN.
    let recall_params: RecallWithContextParams = serde_json::from_value(serde_json::json!({
        "query": "",
        "frame_id": params.frame_id,
        "perspective_id": params.perspective_id,
    }))
    .map_err(internal_error)?;
    let response = epigraph_service::recall_context::recall_with_context_core(
        &**server,
        viewer,
        &recall_params,
        1536,
        None,
        "",
        1,
        // No belief gate: the caller asked for this claim, whatever it scores.
        f64::NEG_INFINITY,
        params.siblings_limit.unwrap_or(8),
        params.corroborates_limit.unwrap_or(4),
        params.epistemic_limit.unwrap_or(4).max(1),
        params.neighbor_paragraphs_limit.unwrap_or(16),
        lens,
        Some(claim_id),
    )
    .await
    .map_err(from_service)?;
    let hit = response
        .results
        .unwrap_or_default()
        .into_iter()
        .find(|h| h.paragraph_id == claim_id)
        .ok_or_else(|| invalid_params(format!("claim {claim_id} not found")))?;
    let mut context = serde_json::to_value(&hit).map_err(internal_error)?;
    if let Some(map) = context.as_object_mut() {
        map.remove("similarity");
    }
    success_json(&ClaimContextResponse {
        claim_id,
        context,
        degraded: response.degraded,
    })
}

pub mod __test_only {
    pub use super::{assemble_neighbor_paragraphs, BatchedContext, ParagraphCore};

    /// [`super::fetch_batched_context`] for a test holding a pool (or any
    /// [`sqlx::Acquire`]): one connection, acquired here, carries every
    /// statement, as the tool's stamped read does.
    ///
    /// # Errors
    /// As [`super::fetch_batched_context`], plus the acquire.
    pub async fn fetch_batched_context<'a, A>(
        executor: A,
        viewer: &epigraph_db::visibility::Viewer,
        paragraph_ids: &[uuid::Uuid],
        siblings_limit: u32,
        corroborates_limit: u32,
        epistemic_limit: u32,
    ) -> Result<BatchedContext, sqlx::Error>
    where
        A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
    {
        let mut conn = executor.acquire().await?;
        super::fetch_batched_context(
            &mut conn,
            viewer,
            paragraph_ids,
            siblings_limit,
            corroborates_limit,
            epistemic_limit,
        )
        .await
    }
    use super::{render_post_embed, EpiGraphMcpFull, McpError, RecallWithContextParams};
    use rmcp::model::CallToolResult;

    /// Integration-test entry point that skips the OpenAI embedder.
    ///
    /// Tests cannot call the real embedder (no API key in CI / sandbox),
    /// so they pre-format a known pgvector literal and dispatch directly
    /// into the post-embed pipeline. This is the same code that
    /// `recall_with_context` runs after `embedder.generate`, lens validation
    /// included.
    pub async fn recall_with_context_with_pgvec(
        server: &EpiGraphMcpFull,
        viewer: &epigraph_db::visibility::Viewer,
        params: RecallWithContextParams,
        centroid_dim: u32,
        pgvec: &str,
    ) -> Result<CallToolResult, McpError> {
        let space = super::resolve_space(server, viewer, params.space.as_deref()).await?;
        render_post_embed(server, viewer, &params, centroid_dim, space.as_ref(), pgvec).await
    }
}

/// Unit tests for the recall audit owner helper.
///
/// **The module MUST be named `tests`.** `no_inline_sql_in_tools.rs`'s
/// `the_cfg_test_boundary_is_the_last_item_in_every_file_that_has_one` splits
/// production from test sites on the first test-cfg attribute in a file and
/// refuses any other module name, because a differently-named module would make
/// that split wrong for every site below it. That lint finds the boundary with
/// a plain substring search, so this comment deliberately does NOT spell the
/// attribute out — a mention inside a doc comment IS the first match.
#[cfg(test)]
mod tests {
    use epigraph_db::{AgentRepository, GroupMembershipRepository, GroupRepository, ScopedPool};
    use epigraph_service::recall::{recall_audit_owner_group, AuditOwnerUnresolved};
    use sqlx::PgPool;
    use uuid::Uuid;

    /// `diverse=true` used to drop `paper_doi_filter` silently (backlog
    /// a2991ea6): the caller got claims from any paper. The combination is
    /// refused; each option alone is not.
    #[test]
    fn diverse_with_paper_doi_filter_is_refused() {
        let params = |v: serde_json::Value| -> super::RecallWithContextParams {
            serde_json::from_value(v).expect("params deserialize")
        };

        let err = super::reject_diverse_with_paper_doi_filter(&params(serde_json::json!({
            "query": "q", "diverse": true, "paper_doi_filter": "10.1000/example"
        })))
        .expect_err("diverse=true with paper_doi_filter must be refused");
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(
            err.message.contains("paper_doi_filter") && err.message.contains("diverse"),
            "the error must name both options: {}",
            err.message
        );

        for ok in [
            serde_json::json!({"query": "q", "diverse": true}),
            serde_json::json!({"query": "q", "paper_doi_filter": "10.1000/example"}),
            serde_json::json!({"query": "q", "diverse": false, "paper_doi_filter": "10.1000/example"}),
            serde_json::json!({"query": "q"}),
        ] {
            assert!(
                super::reject_diverse_with_paper_doi_filter(&params(ok.clone())).is_ok(),
                "must stay accepted: {ok}"
            );
        }
    }

    /// A `ScopedPool` over the `#[sqlx::test]` database. The URL is derived from
    /// the pool's connect options rather than `SELECT current_database()`
    /// because `no_inline_sql_in_tools.rs` counts every `sqlx::query*` under
    /// `src/tools/`, test modules included, and `recall.rs` is registered at
    /// zero test sites. Same derivation as `maintenance.rs`'s fixture.
    async fn scoped(pool: &PgPool) -> ScopedPool {
        let db = pool
            .connect_options()
            .get_database()
            .expect("the #[sqlx::test] pool names its ephemeral database")
            .to_string();
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let (authority, query) = match base.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (base.as_str(), None),
        };
        let prefix = authority
            .trim_end_matches('/')
            .rsplit_once('/')
            .expect("DATABASE_URL must carry a database path")
            .0;
        let url = match query {
            Some(q) => format!("{prefix}/{db}?{q}"),
            None => format!("{prefix}/{db}"),
        };
        ScopedPool::connect(&url, epigraph_db::SessionGucMode::Session)
            .await
            .expect("ScopedPool::connect over the ephemeral test database")
    }

    /// Seeded through the repo layer, not an inline INSERT: `recall.rs` is
    /// registered in `no_inline_sql_in_tools.rs` at zero cfg(test) SQL sites,
    /// and a fixture is not a reason to move that number.
    async fn seed_agent(pool: &PgPool, label: &str) -> Uuid {
        let pk: [u8; 32] = *Uuid::new_v4().as_bytes().repeat(2).first_chunk().unwrap();
        AgentRepository::create(
            pool,
            &epigraph_core::Agent::new(pk, Some(label.to_string())),
        )
        .await
        .expect("seed agent")
        .id
        .as_uuid()
    }

    async fn personal_group_row(pool: &PgPool, agent: Uuid) -> Option<Uuid> {
        GroupRepository::get_by_did_key(pool, &format!("did:epigraph:personal:{agent}"))
            .await
            .expect("group lookup")
            .map(|g| g.id)
    }

    /// The DROP arms, asserted directly rather than through a handler.
    ///
    /// A handler-level version of this — "poll for a second and assert no row
    /// appeared" — would pass whenever the spawned write is merely slow, which
    /// is the false-green shape this suite rejects elsewhere. At the helper the
    /// answer is a value, not a race.
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_unresolvable_principal_is_an_error_not_a_widening(pool: PgPool) {
        let scoped = scoped(&pool).await;
        assert!(
            matches!(
                recall_audit_owner_group(Some(&scoped), None)
                    .await
                    .map(|(g, _)| g),
                Err(AuditOwnerUnresolved::NoPrincipal)
            ),
            "no principal must be an error the caller has to handle, never an \
             owner-less row"
        );
        assert!(
            matches!(
                recall_audit_owner_group(None, Some(Uuid::new_v4()))
                    .await
                    .map(|(g, _)| g),
                Err(AuditOwnerUnresolved::NoScopedPool)
            ),
            "without a ScopedPool the only remaining read is the blind unstamped one \
             (#493); it must drop instead"
        );
        // A uuid that is not an `agents` row has no live personal group, and
        // this read path mints nothing for it.
        assert!(
            matches!(
                recall_audit_owner_group(Some(&scoped), Some(Uuid::new_v4()))
                    .await
                    .map(|(g, _)| g),
                Err(AuditOwnerUnresolved::NoLivePersonalGroup)
            ),
            "a principal with no live personal group must take the drop path"
        );
    }

    /// The positive direction: a live member resolves to its personal group,
    /// and to the SAME group on every call.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_live_principal_resolves_to_its_personal_group(pool: PgPool) {
        let scoped = scoped(&pool).await;
        let agent = seed_agent(&pool, "audit-owner-live").await;
        let mut conn = pool.acquire().await.unwrap();
        let group = AgentRepository::ensure_personal_group(&mut conn, agent)
            .await
            .expect("provision");
        drop(conn);

        let first = recall_audit_owner_group(Some(&scoped), Some(agent))
            .await
            .map(|(g, _)| g)
            .expect("a live principal resolves");
        let second = recall_audit_owner_group(Some(&scoped), Some(agent))
            .await
            .map(|(g, _)| g)
            .expect("and resolves again");
        assert_eq!(first, group, "the owner is the principal's personal group");
        assert_eq!(first, second, "one agent, one personal group, every call");
    }

    /// #493, the mint half: a recall by a principal with no personal group must
    /// not provision one. The old helper was read-first-then-MINT.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_recall_never_provisions_a_personal_group(pool: PgPool) {
        let scoped = scoped(&pool).await;
        let agent = seed_agent(&pool, "audit-owner-unprovisioned").await;
        assert!(personal_group_row(&pool, agent).await.is_none());

        let res = recall_audit_owner_group(Some(&scoped), Some(agent))
            .await
            .map(|(g, _)| g);
        assert!(
            matches!(res, Err(AuditOwnerUnresolved::NoLivePersonalGroup)),
            "an unprovisioned principal's audit is dropped, got {res:?}"
        );
        assert!(
            personal_group_row(&pool, agent).await.is_none(),
            "a recall must not mint a personal group"
        );
    }

    /// #493, the revive half: revoke, recall, and the membership is still
    /// revoked and the audit is dropped rather than owned by the group the
    /// principal was revoked from.
    ///
    /// Under `#[sqlx::test]`'s BYPASSRLS superuser the old helper's read was
    /// NOT blind, so it found the group and returned it without minting; this
    /// arm therefore catches the old helper by its `Ok` for a revoked principal.
    /// The revival itself needs the blind `epigraph_app` read and is measured
    /// on the real binary by `scripts/e2e/probe-unit-e.sh`'s RECALL arm.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_revoked_principal_is_dropped_and_stays_revoked(pool: PgPool) {
        let scoped = scoped(&pool).await;
        let agent = seed_agent(&pool, "audit-owner-revoked").await;
        let mut conn = pool.acquire().await.unwrap();
        let group = AgentRepository::ensure_personal_group(&mut conn, agent)
            .await
            .expect("provision");
        drop(conn);
        assert_eq!(
            GroupMembershipRepository::remove_member(&pool, group, agent)
                .await
                .unwrap(),
            1,
            "revoke"
        );

        let res = recall_audit_owner_group(Some(&scoped), Some(agent))
            .await
            .map(|(g, _)| g);
        assert!(
            matches!(res, Err(AuditOwnerUnresolved::NoLivePersonalGroup)),
            "a revoked principal's audit is dropped, got {res:?}"
        );
        assert!(
            !GroupMembershipRepository::is_member(&pool, group, agent)
                .await
                .unwrap(),
            "the revocation must stand"
        );
    }

    /// A failed recall step tells the caller WHICH step failed and keeps the
    /// error itself server-side (backlog e0f0cb68 (2)). Before, these sites
    /// were `internal_error(format!("step: {e}"))`, whose reply was the fixed
    /// redacted message alone, so the step was lost along with the error.
    #[test]
    #[tracing_test::traced_test]
    fn a_failed_recall_step_names_the_step_and_logs_the_cause() {
        let e = super::recall_fault(
            "the kNN search failed",
            "relation \"claims_ann_9d2f\" does not exist at db-host-9d2f",
        );
        assert_eq!(e.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            e.message,
            "recall_with_context: the kNN search failed; the detail is in the server log"
        );
        assert!(
            !e.message.contains("db-host-9d2f"),
            "the cause reached the caller: {}",
            e.message
        );
        assert!(
            logs_contain("db-host-9d2f"),
            "the withheld cause must reach the server log"
        );
    }
}
