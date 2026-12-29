//! HTTP twins of MCP read tools that had no `/api/v1` route (backlog
//! fff61b9e; the Explorer spec, 2026-09-15, section 8.2):
//!
//! | route | MCP tool |
//! |---|---|
//! | `POST /api/v1/ingest/structure-source` | `structure_source` |
//! | `GET /api/v1/ingest/already-ingested?doi=&pipeline_version=` | `check_already_ingested` |
//! | `GET /api/v1/claims/undecomposed?limit=&offset=` | `query_undecomposed_claims` |
//! | `GET /api/v1/claims/:id/verify` | `verify_claim` |
//! | `GET /api/v1/alternative-sets/suggestions?target_claim_id=&min_pair_strength=&exclude_settled=&surface_reconsiderations=` | `suggest_alternative_sets` |
//! | `POST /api/v1/admin/agents/:id/identity-links` (in `routes::agents`) | `link_agent_identity` |
//! | `DELETE /api/v1/admin/agents/:id/identity-links/:link_id` (in `routes::agents`) | `unlink_agent_identity` |
//! | `PUT /api/v1/admin/agents/:id/author-name` (in `routes::agents`) | `correct_author_name` |
//! | `GET /api/v1/claims/:id/compare-methods?frame_id=&hypothesis_index=&perspective_id=` | `compare_methods` |
//! | `GET /api/v1/claims/:id/bbas?frame_id=&after=&limit=` | `list_claim_bbas` |
//! | `POST /api/v1/recall` | `recall` |
//! | `POST /api/v1/recall/context` | `recall_with_context` |
//! | `GET /api/v1/resolve/external?scheme=&id=&limit=` | `resolve_external_id` |
//! | `GET /api/v1/resolve/prefix?prefix=&kind=&limit=` | `resolve_claim_id_prefix` |
//!
//! # `/api/v1/recall` is not `/search/semantic`
//!
//! `POST /api/v1/recall` is the agent-parity surface: it takes the tool's
//! `RecallParams` and returns the tool's envelope, computed by the one core
//! both call (`epigraph_service::recall::recall_post_embed`, backlog
//! 6c79d2df, 371a91aa). `POST /api/v1/search/semantic` is a DIFFERENT
//! operation (the Explorer spec, section 8.3): vector-distance filtering and
//! theme-diverse retrieval, with no belief threshold and no perspective lens.
//! Neither is a skin of the other, and neither should be "fixed" to look like
//! the other; a client that wants what an agent gets from MCP `recall` calls
//! `/api/v1/recall`.
//!
//! # One implementation, two surfaces
//!
//! Each handler calls the SAME function its tool calls, in the service crate
//! (`epigraph_service::ingest::{structure_source_extraction,
//! check_already_ingested_on}`, `epigraph_service::claims_read::{
//! undecomposed_claims_page, verify_claim_report}`,
//! `epigraph_service::alternative_sets::suggest_alternative_sets_on`,
//! `epigraph_service::claim_bbas::list_claim_bbas_on`;
//! backlog 22c9321e, 36c354e5, 5d0f3d49), deserializes the request into the tool's own
//! parameter type and serializes the tool's own response type, both defined
//! beside that function. The MCP server re-exports all of them, so this module
//! needs nothing from it. A field
//! added on one side is therefore on the other, and the answer cannot drift
//! the way `recall` and `/search/semantic` did (spec section 8.3).
//! `compare_methods` goes one step further: tool and route both call the
//! engine's `rule_comparison::compare_rules_conn` and serialize its
//! `RuleComparison`, so neither surface holds the computation; its claim is
//! the path's, so its query ([`CompareMethodsQuery`]) is the tool's other
//! parameters.
//!
//! Each read runs on ONE connection stamped with the caller's viewer
//! (`routes::open_scoped_read`), as the tool's runs on
//! `EpiGraphMcpFull::read_as`, and each handler requires the scope the tool's
//! entry in the scope table names (`epigraph_service::catalog::SCOPE_MAP`:
//! `claims:read` for the read twins, pinned by a unit test below), checked before
//! anything is read.
//!
//! # Errors
//!
//! A core's error maps by its class (`epigraph_service::errors::HttpClass`),
//! the class the MCP tool answers it with a JSON-RPC code for:
//! `InvalidParams` (the tool's `invalid_params`) is a 400 carrying the same
//! message verbatim, `Denied` (`invalid_request`) a 403, anything else a 500
//! whose detail stays in the server log. One deliberate difference:
//! `verify_claim` reports a claim the caller cannot read (or that does not
//! exist) as `invalid_params` "not found"; the route answers 404, the same for
//! both cases. So do `list_claim_bbas` and `compare_methods` (its engine error
//! `CompareRulesError::ClaimNotFound`).
//!
//! `recall` is the one twin whose core takes no connection: it opens its own
//! stamped read, and writes its audit row detached, through the
//! [`RecallHost`] this module implements for [`AppState`]
//! (`routes::open_scoped_read`, the state's `ScopedPool`, `tokio::spawn`).
//! Its query embedding is the route's: the configured embedding service's
//! `generate_query`, at 1536 dimensions only, and no dense leg at all (never
//! the mock vector) when there is no such service or it fails, as the tool
//! degrades to its lexical leg when its embedder fails.
//!
//! `recall_with_context` runs the same way, on the core its tool calls
//! (`epigraph_service::recall_context::recall_with_context_post_embed`,
//! backlog e4437f4d), with one difference in the embedding: that tool has no
//! lexical leg and fails when its embedder does, so the route answers a
//! missing, mis-sized or failing embedding service with the tool's
//! "could not embed the query" 500, again never the mock vector.
//!
//! The module is `#[cfg(feature = "db")]` as a whole and registered only in
//! the db router, so it needs no `cfg(not(db))` stub.

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};

use crate::errors::ApiError;
use crate::middleware::bearer::{AuthContext, ViewerExtractor};
use crate::state::AppState;
use epigraph_engine::rule_comparison::{
    compare_rules_conn, parse_id, CompareRulesError, RuleComparison,
};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_service::alternative_sets::{
    SuggestAlternativeSetsParams, SuggestAlternativeSetsResponse,
};
use epigraph_service::claim_bbas::{list_claim_bbas_on, ClaimBbaPage, ListClaimBbasParams};
use epigraph_service::claims_read::{
    QueryUndecomposedClaimsParams, UndecomposedClaimResponse, VerifyClaimReport,
};
use epigraph_service::errors::{HttpClass, ServiceError};
use epigraph_service::identifiers::{
    ExternalIdResolution, PrefixResolution, ResolveExternalIdParams, ResolveIdPrefixParams,
};
use epigraph_service::ingest::{
    CheckAlreadyIngestedParams, CheckAlreadyIngestedResponse, StructureSourceParams,
};
use epigraph_service::recall::{RecallEnvelope, RecallHost, RecallParams};
use epigraph_service::recall_context::{RecallWithContextParams, RecallWithContextResponse};

/// Every twin here: its route, and the MCP tool it answers for. Each tool's
/// `scope_map` entry must be the scope its route checks: `claims:read`
/// ([`require_claims_read`]) for the read twins, `claims:admin` for a route
/// under `/api/v1/admin/` (unit test `every_twin_requires_its_tools_scope`).
pub const TWINS: &[(&str, &str)] = &[
    ("POST /api/v1/ingest/structure-source", "structure_source"),
    (
        "GET /api/v1/ingest/already-ingested",
        "check_already_ingested",
    ),
    (
        "GET /api/v1/claims/undecomposed",
        "query_undecomposed_claims",
    ),
    ("GET /api/v1/claims/:id/verify", "verify_claim"),
    (
        "GET /api/v1/alternative-sets/suggestions",
        "suggest_alternative_sets",
    ),
    // Migration 371 (backlog 9e24553e): the identity-link admin pair. Their
    // handlers live in `routes::agents` and call the repository the tools
    // call (`epigraph_db::repos::agent::AgentIdentityLinkRepository`); they
    // require `claims:admin`, as their `scope_map` entries do.
    (
        "POST /api/v1/admin/agents/:id/identity-links",
        "link_agent_identity",
    ),
    (
        "DELETE /api/v1/admin/agents/:id/identity-links/:link_id",
        "unlink_agent_identity",
    ),
    // Migration 556: the author name correction, likewise.
    (
        "PUT /api/v1/admin/agents/:id/author-name",
        "correct_author_name",
    ),
    // Backlog 171acd37: the combination-rule comparison, on the engine
    // function the tool calls.
    ("GET /api/v1/claims/:id/compare-methods", "compare_methods"),
    // Backlog 5d0f3d49: one claim's stored BBAs, on the core the tool calls.
    ("GET /api/v1/claims/:id/bbas", "list_claim_bbas"),
    // Backlog 371a91aa: recall, on the core the tool calls (6c79d2df).
    ("POST /api/v1/recall", "recall"),
    // Backlog e4437f4d: recall_with_context, on the core the tool calls.
    ("POST /api/v1/recall/context", "recall_with_context"),
    // Backlog 16f30831 (K9): identifier resolution, on the cores in
    // `epigraph_service::identifiers`.
    ("GET /api/v1/resolve/external", "resolve_external_id"),
    ("GET /api/v1/resolve/prefix", "resolve_claim_id_prefix"),
];

/// The scope every twin requires: its tool's
/// (`epigraph_service::catalog::required_scope`).
fn require_claims_read(
    auth_ctx: Option<Extension<AuthContext>>,
    handler: &str,
) -> Result<(), ApiError> {
    let auth = auth_ctx
        .ok_or_else(|| ApiError::Unauthorized {
            reason: format!("{handler} requires authentication"),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:read"])
}

/// A service error, answered over HTTP by its class
/// ([`ServiceError::http_class`]): a 400 or a 403 carries the error's
/// designed, caller-facing message verbatim. An error with no such message,
/// and every server fault, is a 500 whose detail (the error's own rendering,
/// and an `InternalLogged` cause) goes to the server log only; the body is
/// `ApiError`'s fixed literal.
///
/// So a [`ServiceError::Repository`] is a 500 here even when its class is 400
/// or 403, where the MCP server answers the same error as a caller error
/// (`visibility_caller_error`). A twin core whose repository error the caller
/// may have caused must therefore convert it to `InvalidParams` or `Denied`
/// with designed text before returning, or the two surfaces disagree. None of
/// the cores these twins call returns a `Repository` error today.
pub(crate) fn from_service(e: ServiceError) -> ApiError {
    match (e.http_class(), e.message()) {
        (HttpClass::BadRequest, Some(m)) => ApiError::BadRequest {
            message: m.to_owned(),
        },
        (HttpClass::Forbidden, Some(m)) => ApiError::Forbidden {
            reason: m.to_owned(),
        },
        _ => ApiError::InternalError {
            message: match e {
                ServiceError::InternalLogged { message, cause } => format!("{message}: {cause}"),
                other => other.to_string(),
            },
        },
    }
}

/// `POST /api/v1/ingest/structure-source`: MCP `structure_source`. Pure
/// computation over the body; nothing is read or written.
///
/// One difference from the tool: a token carrying an elevation claim is
/// refused 403 here, because the elevated-access layer refuses every non-GET
/// route outside `ELEVATED_NON_GET_ALLOWLIST`. The route is deliberately not
/// on that list (it is for writes); an elevated caller uses an ordinary token.
pub async fn structure_source(
    auth_ctx: Option<Extension<AuthContext>>,
    Json(params): Json<StructureSourceParams>,
) -> Result<Json<DocumentExtraction>, ApiError> {
    require_claims_read(auth_ctx, "structure_source")?;
    epigraph_service::ingest::structure_source_extraction(params)
        .map(Json)
        .map_err(from_service)
}

/// `GET /api/v1/ingest/already-ingested`: MCP `check_already_ingested`.
pub async fn check_already_ingested(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Query(params): Query<CheckAlreadyIngestedParams>,
) -> Result<Json<CheckAlreadyIngestedResponse>, ApiError> {
    require_claims_read(auth_ctx, "check_already_ingested")?;
    // Refused before a connection is taken, as the tool refuses it.
    epigraph_service::ingest::refuse_placeholder_document_key(&params.doi).map_err(from_service)?;
    let mut read = super::open_scoped_read(&state, &viewer, "check_already_ingested").await?;
    let answer = epigraph_service::ingest::check_already_ingested_on(&mut read, &viewer, params)
        .await
        .map_err(from_service)?;
    super::finish_scoped_read(read, "check_already_ingested").await?;
    Ok(Json(answer))
}

/// `GET /api/v1/claims/undecomposed`: MCP `query_undecomposed_claims`.
pub async fn query_undecomposed_claims(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Query(params): Query<QueryUndecomposedClaimsParams>,
) -> Result<Json<Vec<UndecomposedClaimResponse>>, ApiError> {
    require_claims_read(auth_ctx, "query_undecomposed_claims")?;
    let mut read = super::open_scoped_read(&state, &viewer, "query_undecomposed_claims").await?;
    let page = epigraph_service::claims_read::undecomposed_claims_page(&mut read, &viewer, params)
        .await
        .map_err(from_service)?;
    super::finish_scoped_read(read, "query_undecomposed_claims").await?;
    Ok(Json(page))
}

/// `GET /api/v1/resolve/external`: MCP `resolve_external_id` (backlog
/// 16f30831). An id naming only records the caller cannot read answers the
/// same 200 with no match as an id nobody declared.
pub async fn resolve_external_id(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Query(params): Query<ResolveExternalIdParams>,
) -> Result<Json<ExternalIdResolution>, ApiError> {
    require_claims_read(auth_ctx, "resolve_external_id")?;
    let mut read = super::open_scoped_read(&state, &viewer, "resolve_external_id").await?;
    let answer = epigraph_service::identifiers::resolve_external_id_on(&mut read, &viewer, params)
        .await
        .map_err(from_service)?;
    super::finish_scoped_read(read, "resolve_external_id").await?;
    Ok(Json(answer))
}

/// `GET /api/v1/resolve/prefix`: MCP `resolve_claim_id_prefix` (backlog
/// 30d8b667; `kind` since 16f30831).
pub async fn resolve_id_prefix(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Query(params): Query<ResolveIdPrefixParams>,
) -> Result<Json<PrefixResolution>, ApiError> {
    require_claims_read(auth_ctx, "resolve_claim_id_prefix")?;
    let mut read = super::open_scoped_read(&state, &viewer, "resolve_claim_id_prefix").await?;
    let answer = epigraph_service::identifiers::resolve_id_prefix_on(&mut read, &viewer, params)
        .await
        .map_err(from_service)?;
    super::finish_scoped_read(read, "resolve_claim_id_prefix").await?;
    Ok(Json(answer))
}

/// `GET /api/v1/claims/:id/verify`: MCP `verify_claim`.
///
/// The id is taken as text and parsed the way the tool parses it, so a
/// malformed one is the tool's `invalid UUID` 400 rather than axum's
/// plain-text rejection. A claim the caller may not read is a 404, exactly as
/// one that does not exist.
pub async fn verify_claim(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Path(claim_id): Path<String>,
) -> Result<Json<VerifyClaimReport>, ApiError> {
    require_claims_read(auth_ctx, "verify_claim")?;
    let id = epigraph_service::errors::parse_uuid(&claim_id).map_err(from_service)?;
    let mut read = super::open_scoped_read(&state, &viewer, "verify_claim").await?;
    let report = epigraph_service::claims_read::verify_claim_report(&mut read, &viewer, id)
        .await
        .map_err(from_service)?;
    super::finish_scoped_read(read, "verify_claim").await?;
    report.map(Json).ok_or_else(|| ApiError::NotFound {
        entity: "Claim".to_string(),
        id: id.to_string(),
    })
}

/// `GET /api/v1/alternative-sets/suggestions`: MCP `suggest_alternative_sets`.
pub async fn suggest_alternative_sets(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Query(params): Query<SuggestAlternativeSetsParams>,
) -> Result<Json<SuggestAlternativeSetsResponse>, ApiError> {
    require_claims_read(auth_ctx, "suggest_alternative_sets")?;
    let mut read = super::open_scoped_read(&state, &viewer, "suggest_alternative_sets").await?;
    let answer = epigraph_service::alternative_sets::suggest_alternative_sets_on(
        &mut read, &viewer, &params,
    )
    .await
    .map_err(from_service)?;
    super::finish_scoped_read(read, "suggest_alternative_sets").await?;
    Ok(Json(answer))
}

/// The query of `GET /api/v1/claims/:id/compare-methods`: the tool's
/// parameters other than the claim, which is the path's.
#[derive(Debug, serde::Deserialize)]
pub struct CompareMethodsQuery {
    pub frame_id: String,
    pub hypothesis_index: i32,
    #[serde(default)]
    pub perspective_id: Option<String>,
}

/// A refused comparison over HTTP: a claim the caller cannot read is a 404
/// exactly as one that does not exist; a request the tool refuses as invalid
/// is a 400 with the tool's text.
fn from_compare(e: CompareRulesError) -> ApiError {
    match e {
        CompareRulesError::ClaimNotFound(id) => ApiError::NotFound {
            entity: "Claim".to_string(),
            id: id.to_string(),
        },
        CompareRulesError::Invalid(message) => ApiError::BadRequest { message },
        // Logged by `ApiError`'s responder; the body is a fixed literal.
        CompareRulesError::Internal(inner) => ApiError::InternalError {
            message: inner.to_string(),
        },
    }
}

/// `GET /api/v1/claims/:id/compare-methods`: MCP `compare_methods`. Every
/// combination rule on the claim's BBAs the caller may read, under an
/// optional perspective lens; Dempster's row is the served value, the others
/// a read-only research lens (see `epigraph_engine::rule_comparison`).
pub async fn compare_methods(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Path(claim_id): Path<String>,
    Query(query): Query<CompareMethodsQuery>,
) -> Result<Json<RuleComparison>, ApiError> {
    require_claims_read(auth_ctx, "compare_methods")?;
    let claim_id = parse_id(&claim_id).map_err(from_compare)?;
    let frame_id = parse_id(&query.frame_id).map_err(from_compare)?;
    let perspective_id = query
        .perspective_id
        .as_deref()
        .map(parse_id)
        .transpose()
        .map_err(from_compare)?;
    let mut read = super::open_scoped_read(&state, &viewer, "compare_methods").await?;
    let comparison = compare_rules_conn(
        &mut read,
        &viewer,
        claim_id,
        frame_id,
        perspective_id,
        query.hypothesis_index,
    )
    .await
    .map_err(from_compare)?;
    super::finish_scoped_read(read, "compare_methods").await?;
    Ok(Json(comparison))
}

/// The query of `GET /api/v1/claims/:id/bbas`: the tool's parameters other
/// than the claim, which is the path's.
#[derive(Debug, serde::Deserialize)]
pub struct ListClaimBbasQuery {
    pub frame_id: String,
    #[serde(flatten)]
    pub paging: super::pagination::PageParams,
}

/// `GET /api/v1/claims/:id/bbas`: MCP `list_claim_bbas`. The claim's stored
/// BBAs on one frame, those the caller may read, oldest first
/// (`epigraph_service::claim_bbas`). A claim the caller may not read is a 404,
/// exactly as one that does not exist.
pub async fn list_claim_bbas(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Path(claim_id): Path<String>,
    Query(query): Query<ListClaimBbasQuery>,
) -> Result<Json<ClaimBbaPage>, ApiError> {
    require_claims_read(auth_ctx, "list_claim_bbas")?;
    let params = ListClaimBbasParams {
        claim_id,
        frame_id: query.frame_id,
        after: query.paging.after,
        limit: query.paging.limit,
    };
    let mut read = super::open_scoped_read(&state, &viewer, "list_claim_bbas").await?;
    let page = list_claim_bbas_on(&mut read, &viewer, &params)
        .await
        .map_err(from_service)?;
    super::finish_scoped_read(read, "list_claim_bbas").await?;
    page.map(Json).ok_or_else(|| ApiError::NotFound {
        entity: "Claim".to_string(),
        id: params.claim_id,
    })
}

/// What the HTTP front end lends the recall core: the viewer-stamped read
/// every twin uses, the state's `ScopedPool` for the audit row, and a plain
/// detached task for that write (the request server has no tracked task set;
/// a row lost to a shutdown is the best-effort audit's documented loss).
impl RecallHost for AppState {
    async fn read_as<'a>(
        &'a self,
        viewer: &'a epigraph_db::visibility::Viewer,
        tool: &'static str,
    ) -> Result<epigraph_db::ScopedRead<'a>, ServiceError> {
        // `open_scoped_read` has already logged the cause under the handler's
        // name; a 500's body is opaque whatever its text.
        super::open_scoped_read(self, viewer, tool)
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))
    }

    fn audit_scoped(&self) -> Option<epigraph_db::ScopedPool> {
        self.scoped.clone()
    }

    fn spawn_detached<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        tokio::spawn(future);
    }
}

/// The dimension of the `claims.embedding` column recall's dense leg ranks.
const RECALL_EMBEDDING_DIM: usize = 1536;

/// The embedding service whose query vectors may rank `claims.embedding`, or
/// why there is none.
///
/// `embedding_service_from_env` always installs a service: OpenAI, else Jina,
/// else a deterministic 1536-d mock. Only OpenAI's vectors are in the space the
/// stored column holds, which is the rule
/// [`AppState::may_store_embeddings`] states for writes (backlog 211bd623). A
/// query vector ranks against that same column, so the rule is the read's
/// too: a mock or Jina query vector passes the dimension check and ranks the
/// dense leg by nothing the query means. MCP's embedder is OpenAI's only, so
/// without this the twins would rank where the tools degrade or refuse.
fn claims_space_embedding_service(
    state: &AppState,
) -> Result<&crate::state::SharedEmbeddingService, &'static str> {
    if !state.may_store_embeddings() {
        return Err("the embedding provider does not own the claims vector space");
    }
    state
        .embedding_service()
        .ok_or("no embedding service is configured")
}

/// The query embedding for `POST /api/v1/recall`, as the pgvector literal the
/// core takes; `None` runs the lexical leg only.
///
/// Unlike `/search/semantic`, never a mock or Jina vector: the tool's
/// embedder is OpenAI's only, and a query vector from any other provider
/// would rank the dense leg by an order unrelated to the stored vectors (see
/// [`claims_space_embedding_service`]), where the tool's answer without an
/// embedder is the lexical leg alone.
async fn recall_query_embedding(state: &AppState, query: &str) -> Option<String> {
    let service = match claims_space_embedding_service(state) {
        Ok(service) => service,
        Err(why) => {
            tracing::warn!(reason = why, "recall: no query embedding; lexical leg only");
            return None;
        }
    };
    if service.dimension() != RECALL_EMBEDDING_DIM {
        tracing::warn!(
            service_dim = service.dimension(),
            target_dim = RECALL_EMBEDDING_DIM,
            "recall: the embedding service's dimension is not the claims column's; lexical leg only"
        );
        return None;
    }
    match service.generate_query(query).await {
        Ok(v) => Some(epigraph_db::pgvector_literal(&v)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "recall: embedding service failed; lexical leg only"
            );
            None
        }
    }
}

/// Refuse a `space` other than the default: this server's one embedding
/// service is the default space's (or none that may rank stored vectors, see
/// [`claims_space_embedding_service`]), so it can embed a query into no other.
/// A name the registry does not hold gets the tool's own text.
async fn refuse_other_space(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    name: Option<&str>,
) -> Result<(), ApiError> {
    use epigraph_service::spaces::{no_provider, resolve_space};
    match resolve_space(state, viewer, name)
        .await
        .map_err(from_service)?
    {
        None => Ok(()),
        Some(space) => Err(from_service(no_provider(&space))),
    }
}

/// `POST /api/v1/recall`: MCP `recall`. The body is the tool's
/// `RecallParams`, the answer the tool's envelope, both from the core they
/// share (`epigraph_service::recall::recall_post_embed`).
///
/// Errors map as every twin's do ([`from_service`]): the tool's
/// `invalid_params` (a bad `since`, an unknown lens or theme, ...) is a 400
/// with its text, anything else a 500 whose detail is logged.
///
/// One difference from the tool, the same as `structure_source`'s: a token
/// carrying an elevation claim is refused 403 by the elevated-access layer,
/// which refuses every non-GET route outside `ELEVATED_NON_GET_ALLOWLIST`.
/// Recall reads, so the route is not on that list.
pub async fn recall(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Json(params): Json<RecallParams>,
) -> Result<Json<RecallEnvelope>, ApiError> {
    require_claims_read(auth_ctx, "recall")?;
    refuse_other_space(&state, &viewer, params.space.as_deref()).await?;
    let pgvec = recall_query_embedding(&state, &params.query).await;
    epigraph_service::recall::recall_post_embed(&state, &viewer, params, None, pgvec)
        .await
        .map(Json)
        .map_err(from_service)
}

/// The query embedding for `POST /api/v1/recall/context`, as the pgvector
/// literal the core takes. Unlike [`recall_query_embedding`] there is no
/// lexical fallback to degrade to: MCP `recall_with_context` fails with
/// `recall_fault("could not embed the query", ..)` when its embedder does, and
/// so does this. Never a mock or Jina vector, for the reason `recall`'s
/// gives.
async fn recall_with_context_query_embedding(
    state: &AppState,
    query: &str,
) -> Result<String, ServiceError> {
    use epigraph_service::recall_context::recall_fault;
    const STEP: &str = "could not embed the query";
    let service = claims_space_embedding_service(state).map_err(|why| recall_fault(STEP, why))?;
    if service.dimension() != RECALL_EMBEDDING_DIM {
        return Err(recall_fault(
            STEP,
            format!(
                "the embedding service's dimension is {}, not the claims column's {RECALL_EMBEDDING_DIM}",
                service.dimension()
            ),
        ));
    }
    service
        .generate_query(query)
        .await
        .map(|v| epigraph_db::pgvector_literal(&v))
        .map_err(|e| recall_fault(STEP, e))
}

/// `POST /api/v1/recall/context`: MCP `recall_with_context`. The body is the
/// tool's `RecallWithContextParams`, the answer the tool's response, both from
/// the core they share (`epigraph_service::recall_context`, backlog e4437f4d).
/// The refusals the tool makes before it embeds (`diverse` beside
/// `paper_doi_filter`, a `centroid_dim` other than 1536) are made here before
/// the embedding too, so a refused request costs no embedding call.
///
/// Errors map as every twin's do ([`from_service`]): the tool's
/// `invalid_params` is a 400 with its text, anything else (a failed
/// embedding included) a 500 whose detail is logged. A token carrying an
/// elevation claim is refused 403 by the elevated-access layer, as for
/// [`recall`].
pub async fn recall_with_context(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<Extension<AuthContext>>,
    Json(params): Json<RecallWithContextParams>,
) -> Result<Json<RecallWithContextResponse>, ApiError> {
    use epigraph_service::recall_context as core;
    require_claims_read(auth_ctx, "recall_with_context")?;
    core::reject_diverse_with_paper_doi_filter(&params).map_err(from_service)?;
    let centroid_dim = core::resolve_centroid_dim(&params).map_err(from_service)?;
    refuse_other_space(&state, &viewer, params.space.as_deref()).await?;
    let pgvec = recall_with_context_query_embedding(&state, &params.query)
        .await
        .map_err(from_service)?;
    core::recall_with_context_post_embed(&state, &viewer, &params, centroid_dim, None, &pgvec)
        .await
        .map(Json)
        .map_err(from_service)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A twin requires exactly its tool's scope. `require_claims_read` checks
    /// `claims:read`, and an admin route (`/api/v1/admin/`) `claims:admin`; a
    /// tool whose `scope_map` entry moves fails here rather than leaving its
    /// HTTP twin weaker or stronger than it.
    #[test]
    fn every_twin_requires_its_tools_scope() {
        for (route, tool) in TWINS {
            let path = route.split_once(' ').map_or(*route, |(_, p)| p);
            let expected = if path.starts_with("/api/v1/admin/") {
                epigraph_core::canonical_scopes::CLAIMS_ADMIN
            } else {
                "claims:read"
            };
            assert_eq!(
                epigraph_service::catalog::required_scope(tool),
                Some(expected),
                "{route} answers for `{tool}` and checks {expected}"
            );
        }
    }

    /// A service error keeps its class and its designed text over HTTP; a
    /// fault, and an error with no designed text, is a 500 that sends the
    /// caller none of its detail.
    #[test]
    fn a_service_error_maps_by_its_class() {
        match from_service(ServiceError::InvalidParams("bad key".into())) {
            ApiError::BadRequest { message } => assert_eq!(message, "bad key"),
            other => panic!("invalid params must be a 400, got {other:?}"),
        }
        match from_service(ServiceError::Denied("not yours".into())) {
            ApiError::Forbidden { reason } => assert_eq!(reason, "not yours"),
            other => panic!("a denial must be a 403, got {other:?}"),
        }
        match from_service(epigraph_service::errors::db_fault(
            epigraph_db::DbError::QueryFailed {
                source: sqlx::Error::PoolTimedOut,
            },
        )) {
            ApiError::InternalError { .. } => {}
            other => panic!("a read fault must be a 500, got {other:?}"),
        }
        // A repository error the caller may have caused classifies as a 400,
        // but carries no designed text: it is answered as a fault rather
        // than with the repository's own rendering.
        match from_service(ServiceError::Repository(epigraph_db::DbError::NotFound {
            entity: "claim".into(),
            id: uuid::Uuid::nil(),
        })) {
            ApiError::InternalError { .. } => {}
            other => panic!("no designed text must not reach the caller, got {other:?}"),
        }
        match from_service(ServiceError::InternalLogged {
            message: "designed".into(),
            cause: "driver detail".into(),
        }) {
            ApiError::InternalError { message } => {
                assert_eq!(
                    message, "designed: driver detail",
                    "the log keeps the cause"
                );
            }
            other => panic!("a logged fault must be a 500, got {other:?}"),
        }
    }
}
