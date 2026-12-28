//! Papers CRUD endpoints
//!
//! Provides REST endpoints for the `papers` table (migration 030).
//! Papers track research paper sources linked to claims via `asserts` edges.
//!
//! - `POST /api/v1/papers` — Create or upsert a paper by DOI
//! - `GET  /api/v1/papers` — List papers with optional `?doi=` filter
//! - `GET  /api/v1/papers/:id` — One paper
//!
//! # Tenancy
//!
//! Since migration 246 a `papers` row carries the tenancy of the ingest that
//! wrote it, under FORCEd row security (a team's or agent's private ingest
//! writes a row only its group reads).
//!
//! `list_papers` takes a `ViewerExtractor` (its items carry per-viewer
//! authors, claim counts and ingests) and runs every statement, the paper rows
//! included, on the caller's stamped connection, whose row security admits
//! only the papers the caller may read.
//!
//! `create_paper` takes a `ViewerExtractor` too and registers a PUBLIC row
//! owned by the caller's home group, written and read back on the caller's
//! stamped transaction (`AppState::begin_claim_write`); the one pool site left
//! (`epigraph-db/tests/no_unscoped_pool.rs`) is the home-group resolution.

use crate::errors::ApiError;
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// Request to create (or upsert) a paper
#[derive(Deserialize)]
pub struct CreatePaperRequest {
    /// DOI (required, unique key)
    pub doi: String,
    /// Paper title
    #[serde(default)]
    pub title: Option<String>,
    /// Journal name
    #[serde(default)]
    pub journal: Option<String>,
    /// Publication year (stored as integer for easy filtering)
    #[serde(default)]
    pub year: Option<i32>,
}

/// Paper response
#[derive(Serialize, Debug)]
pub struct PaperResponse {
    pub id: Uuid,
    pub doi: String,
    pub title: Option<String>,
    pub journal: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Who wrote the paper and how much of it is in the graph, as the caller
    /// may read it. Present on `GET /api/v1/papers` and
    /// `GET /api/v1/papers/:id`; absent from the upsert's response, which reads
    /// nothing but the registry row.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub listing: Option<PaperListing>,
}

/// The claim-derived part of a paper in `GET /api/v1/papers` (backlog
/// fe75ef36): the fields MCP `query_paper` returns and this route did not.
///
/// Everything here is read on the caller's stamped connection through the same
/// `PaperRepository` functions `query_paper` uses, so the two surfaces agree
/// and neither counts nor lists a row the caller may not read.
#[derive(Serialize, Debug)]
pub struct PaperListing {
    /// The paper's authors, in the order the extraction recorded them: the
    /// author list of the paper's FIRST ingest (an ingest's authors go with
    /// that ingest's claims, never another's; see `query_paper`). At most
    /// [`MAX_LISTED_AUTHORS`].
    pub authors: Vec<PaperAuthorView>,
    /// More than [`MAX_LISTED_AUTHORS`] authors exist for that ingest.
    pub authors_truncated: bool,
    /// Claims of this paper the caller may read: the larger of the claims
    /// linked by an `asserts` edge and the claims labelled `doi:<doi>` (a
    /// partial ingest has the label before the edge), as in `query_paper`.
    pub claim_count: i64,
    /// Each ingest of the paper the caller may read, oldest first, at most
    /// [`MAX_LISTED_INGESTS`].
    pub ingests: Vec<PaperIngestView>,
    /// More than [`MAX_LISTED_INGESTS`] ingests exist.
    pub ingests_truncated: bool,
}

/// One author of a paper.
#[derive(Serialize, Debug)]
pub struct PaperAuthorView {
    pub agent_id: Uuid,
    /// The author's display name; empty when the agent has none.
    pub name: String,
    /// The extraction's index of the author, when it recorded one.
    pub position: Option<i64>,
    /// `"author"` unless the ingest recorded another role.
    pub role: String,
    pub affiliations: Vec<String>,
    /// The authorship is an ingester's word awaiting the person's
    /// countersignature: show it as pending, not as a plain author.
    pub pending_countersign: bool,
}

/// One ingest of a paper: the principal whose document ingest wrote it, with
/// the human it acted for, the model it ran and the ingest workflow it
/// followed (backlog b7354adc), so a reader can show "ingested by <human>
/// using <model> on <date>".
///
/// `agent`, `human` and `prompt_snapshot` are the parts
/// `GET /api/v1/claims/:id` gives a claim's filer in `authored_by`, each
/// under the caller's viewer (`epigraph_db::AuthoredByRepository::
/// for_paper_ingests`). A RECORDED entry (`derived: false`) carries what the
/// ingest wrote when it ran; a DERIVED one (`derived: true`, an ingest that
/// ran before ingests were recorded) reads them for the pair (this
/// principal, `ingested_at`) from the binding and snapshot history:
///
/// * `agent`: every reader of the ingest;
/// * `human`: every reader of the ingest; the human the agent was bound to at
///   `ingested_at` (its binding record), `null` when it was bound to nobody
///   then and on a human's own ingest (`agent` is that human);
/// * `prompt_snapshot`: the audience `epigraph_db::PROMPT_SNAPSHOT_AUDIENCE`
///   names (ruled: the agent's linked human and admins), otherwise `null`,
///   exactly as when no snapshot was recorded. Never any prompt text;
/// * `workflow_id`: a recorded entry's ingest workflow, for a caller who may
///   read that workflow; otherwise `null`, as for an ingest that named none
///   and for every derived entry.
#[derive(Serialize, Debug)]
pub struct PaperIngestView {
    /// The ingesting agent's id (the same id as `agent.id`).
    pub ingested_by: Uuid,
    /// The principal's oldest ingest-written edge on the paper that the
    /// caller may read (the same instant as `ingested_at`).
    pub first_written_at: chrono::DateTime<chrono::Utc>,
    /// The ingesting agent.
    pub agent: crate::routes::claims::AuthorRefView,
    /// The human the agent was bound to at `ingested_at`.
    pub human: Option<crate::routes::claims::AuthorRefView>,
    /// The prompt snapshot (model, identity prompt hash, start) the agent was
    /// running at `ingested_at`, for a caller the snapshot gate admits.
    pub prompt_snapshot: Option<crate::routes::claims::PromptSnapshotView>,
    /// When the paper was ingested by this principal: the recorded instant,
    /// or `first_written_at` for a derived entry.
    pub ingested_at: chrono::DateTime<chrono::Utc>,
    /// The `workflows` row the ingest recorded it followed, for a caller who
    /// may read it; otherwise `null`.
    pub workflow_id: Option<Uuid>,
    /// `false`: the ingest recorded this entry when it ran. `true`: no record
    /// exists (the ingest ran before ingests were recorded), so the entry is
    /// DERIVED from the paper's first ingest activity (the principal's oldest
    /// readable ingest-written edge, and the binding and snapshot history at
    /// that instant), and `workflow_id` is `null`.
    pub derived: bool,
}

/// Most authors listed per paper.
pub const MAX_LISTED_AUTHORS: i64 = 100;
/// Most ingests listed per paper.
pub const MAX_LISTED_INGESTS: i64 = 10;

/// Read the claim-derived listing of each paper in `papers` on `read`, the
/// caller's stamped connection.
#[cfg(feature = "db")]
async fn paper_listings(
    read: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    papers: &[(Uuid, String)],
) -> Result<Vec<PaperListing>, ApiError> {
    use epigraph_db::repos::paper::PaperRepository;
    let db = |e: epigraph_db::DbError| ApiError::DatabaseError {
        message: format!("Failed to read a paper's listing: {e}"),
    };
    let mut out = Vec::with_capacity(papers.len());
    for (paper_id, doi) in papers {
        let asserted = PaperRepository::count_asserted_claims(&mut *read, viewer, *paper_id)
            .await
            .map_err(db)?;
        let labelled = PaperRepository::count_claims_by_doi_label(&mut *read, viewer, doi)
            .await
            .map_err(db)?;
        // Each ingest the caller may read, with its agent, the human it was
        // bound to and the snapshot it ran at its first write: the claim
        // read's own repo code and snapshot gate, for (principal, instant).
        let mut principals = epigraph_db::AuthoredByRepository::for_paper_ingests(
            &mut *read,
            viewer,
            *paper_id,
            MAX_LISTED_INGESTS + 1,
            epigraph_db::PROMPT_SNAPSHOT_AUDIENCE,
        )
        .await
        .map_err(db)?;
        let ingests_truncated =
            principals.len() > usize::try_from(MAX_LISTED_INGESTS).unwrap_or(usize::MAX);
        principals.truncate(usize::try_from(MAX_LISTED_INGESTS).unwrap_or(usize::MAX));
        let (authors, authors_truncated) = match principals.first() {
            None => (Vec::new(), false),
            Some(first) => {
                let mut rows = PaperRepository::list_authors_by(
                    &mut *read,
                    viewer,
                    *paper_id,
                    first.ingested_by.agent.id,
                    MAX_LISTED_AUTHORS + 1,
                )
                .await
                .map_err(db)?;
                let truncated =
                    rows.len() > usize::try_from(MAX_LISTED_AUTHORS).unwrap_or(usize::MAX);
                rows.truncate(usize::try_from(MAX_LISTED_AUTHORS).unwrap_or(usize::MAX));
                (rows, truncated)
            }
        };
        out.push(PaperListing {
            authors: authors
                .into_iter()
                .map(|a| PaperAuthorView {
                    agent_id: a.agent_id,
                    name: a.display_name.unwrap_or_default(),
                    position: a.position,
                    role: a.role,
                    affiliations: a.affiliations,
                    pending_countersign: a.pending_countersign,
                })
                .collect(),
            authors_truncated,
            claim_count: asserted.max(labelled),
            ingests: principals
                .into_iter()
                .map(|p| {
                    let by = crate::routes::claims::FilerView::from(p.ingested_by);
                    PaperIngestView {
                        ingested_by: by.agent.id,
                        first_written_at: p.first_written_at,
                        agent: by.agent,
                        human: by.human,
                        prompt_snapshot: by.prompt_snapshot,
                        ingested_at: p.ingested_at,
                        workflow_id: p.workflow_id,
                        derived: p.derived,
                    }
                })
                .collect(),
            ingests_truncated,
        });
    }
    Ok(out)
}

/// Query parameters for paper listing
#[derive(Deserialize, Debug)]
pub struct PaperListParams {
    /// Filter by DOI: any spelling of one document key (`https://doi.org/…`,
    /// `doi:…` or bare) matches the same paper
    #[serde(default)]
    pub doi: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    20
}

/// Paginated paper response
#[derive(Serialize, Debug)]
pub struct PaginatedPaperResponse {
    pub items: Vec<PaperResponse>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

// =============================================================================
// HANDLERS
// =============================================================================

/// Create or upsert a paper
///
/// POST /api/v1/papers
///
/// Registers a PUBLIC paper under the canonical document key
/// (`epigraph_db::repos::paper::canonical_document_key`), or returns the
/// existing public row of that document found under any spelling of the key,
/// filling title/journal only where the stored value is NULL and the caller
/// writes the paper's owner group (an existing value is never overwritten;
/// backlog 62ce37ca). The answer gives the row as it is stored. A team's or agent's private
/// copy of the document (a non-public ingest's row, migration 246) is neither
/// returned nor touched. An empty DOI, or a placeholder such as `"unknown"`,
/// also behind a resolver prefix or with a trailing `/` (`doi:unknown`,
/// `https://doi.org/unknown`, `unknown/`;
/// [`epigraph_db::repos::paper::is_placeholder_document_key`]), is refused
/// with 400 and writes nothing. `title` may be left out for a document that is
/// registered; for a new one it is refused with 400 where the `papers` table
/// requires a title (`epigraph_db::PaperRepository::is_missing_title`).
///
/// The row is owned by the caller's home group, and written on a transaction
/// stamped from the caller (`AppState::begin_claim_write`): since migration
/// 246 `papers` has row security, and an unstamped write carries no writable
/// group. A request with no `ViewerExtractor` principal is refused.
#[cfg(feature = "db")]
pub async fn create_paper(
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    Json(request): Json<CreatePaperRequest>,
) -> Result<Json<PaperResponse>, ApiError> {
    // Enforce scope unconditionally: a request with no AuthContext is refused
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".to_string(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["claims:write"])?;

    if request.doi.trim().is_empty() {
        return Err(ApiError::ValidationError {
            field: "doi".to_string(),
            reason: "DOI cannot be empty".to_string(),
        });
    }
    // A placeholder ("unknown", "n/a", ...) means "this document has no DOI";
    // it is not an identity. Keyed on it, every caller posting one got the
    // same row and unrelated documents collapsed onto one paper node
    // (backlog 8ef80a04). The test peels DOI resolver prefixes and a trailing
    // `/` first, so `doi:unknown`, `https://doi.org/unknown` and `unknown/`
    // are placeholders too (backlog cc71759f). Same test, and same first
    // sentence, as the MCP ingestion tools' refusal.
    if epigraph_db::repos::paper::is_placeholder_document_key(&request.doi) {
        return Err(ApiError::ValidationError {
            field: "doi".to_string(),
            reason: format!(
                "{:?} is a placeholder, not a document identity. A document with no DOI \
                 needs a stable key of its own (for example a `urn:epigraph:doc:*` key).",
                request.doi
            ),
        });
    }

    let principal = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "a paper must be registered by a principal".into(),
    })?;
    // The caller's home group owns the row (the same owner rule as a claim the
    // caller writes); the row is public, as every row this route wrote before
    // migration 246 was.
    let home =
        epigraph_db::ClaimRepository::default_decl_for_author_pool(&state.db_pool, principal)
            .await?
            .owner_group_bind()
            .ok_or_else(|| ApiError::InternalError {
                message: "the caller's home group did not resolve".to_string(),
            })?;
    let decl = epigraph_core::TenancyDecl::public(home);

    // One document key per paper, shared with the MCP ingestion tools
    // (backlog 90756d26): `https://doi.org/10.x/y`, `doi:10.x/y` and `10.x/y`
    // are one paper. `get_or_create` stores a new row under the canonical
    // (bare) key and finds an existing one under any of its spellings, so a
    // row an older writer keyed on the resolver URL is reused rather than
    // twinned; a concurrent POST of the same new document under another
    // spelling waits on the insert and gets the winner's row.
    let mut tx = state.begin_claim_write(&viewer, "create_paper").await?;
    let id = epigraph_db::PaperRepository::get_or_create(
        &mut tx,
        &request.doi,
        request.title.as_deref(),
        request.journal.as_deref(),
        decl,
    )
    .await
    .map_err(|e| {
        if e.is_write_authority_refusal() {
            ApiError::from(e)
        } else if epigraph_db::PaperRepository::is_missing_title(&e) {
            ApiError::ValidationError {
                field: "title".to_string(),
                reason: "this document is not registered yet, and a new paper needs a title"
                    .to_string(),
            }
        } else {
            ApiError::DatabaseError {
                message: format!("Failed to register paper: {e}"),
            }
        }
    })?;
    let row = epigraph_db::PaperRepository::registered_row(&mut *tx, id)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to re-fetch paper: {e}"),
        })?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit paper: {e}"),
    })?;

    Ok(Json(PaperResponse {
        id: row.id,
        doi: row.doi,
        title: row.title,
        journal: row.journal,
        created_at: row.created_at,
        listing: None,
    }))
}

/// Create a paper (placeholder - no database)
#[cfg(not(feature = "db"))]
pub async fn create_paper(
    State(_state): State<AppState>,
    Json(_request): Json<CreatePaperRequest>,
) -> Result<Json<PaperResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Papers require database".to_string(),
    })
}

/// List papers with optional DOI filter
///
/// GET /api/v1/papers?doi=10.1234/example&limit=20&offset=0
///
/// Each item carries its authors, its claim count and its ingests
/// ([`PaperListing`]) as the caller may read them; each ingest names its
/// agent, that agent's human and, for a caller the prompt-history gate admits,
/// the model it ran ([`PaperIngestView`]). Every read, the registry rows
/// included, runs on the caller's one stamped connection, so the page is one
/// snapshot under `SessionGucMode::Transaction`. Since migration 246 a
/// `papers` row carries the tenancy of the ingest that wrote it: the registry
/// statements carry the viewer's predicate as well as the row security that
/// admits the same rows, so a non-member's list and count omit a group's
/// private copy. The full list is ordered `created_at DESC, id DESC`, so
/// `offset` paging is stable across papers registered in the same instant.
#[cfg(feature = "db")]
pub async fn list_papers(
    State(state): State<AppState>,
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    Query(params): Query<PaperListParams>,
) -> Result<Json<PaginatedPaperResponse>, ApiError> {
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_papers",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let page = match params.doi.as_deref() {
        // Under every spelling of the document key: the same normalizer and
        // lookup the writer and the MCP tools use.
        Some(doi) => {
            epigraph_db::PaperRepository::list_visible_by_document_key(
                &mut read, &viewer, doi, limit, offset,
            )
            .await
        }
        None => epigraph_db::PaperRepository::list_visible(&mut read, &viewer, limit, offset).await,
    };
    let (rows, total) = page.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to list papers: {e}"),
    })?;

    let keys: Vec<(Uuid, String)> = rows.iter().map(|r| (r.id, r.doi.clone())).collect();
    let listings = paper_listings(&mut read, &viewer, &keys).await?;
    crate::routes::finish_scoped_read(read, "list_papers").await?;

    let items = rows
        .into_iter()
        .zip(listings)
        .map(|(r, listing)| PaperResponse {
            id: r.id,
            doi: r.doi,
            title: r.title,
            journal: r.journal,
            created_at: r.created_at,
            listing: Some(listing),
        })
        .collect();

    Ok(Json(PaginatedPaperResponse {
        items,
        total,
        limit,
        offset,
    }))
}

/// A paper read by id: a row of `GET /api/v1/papers`, and where it went.
#[cfg(feature = "db")]
#[derive(Serialize, Debug)]
pub struct PaperDetail {
    #[serde(flatten)]
    pub paper: PaperResponse,
    /// The copy of the document this paper was merged into, for a caller who
    /// may read both; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<Uuid>,
}

/// One paper by id.
///
/// `GET /api/v1/papers/:id`
///
/// # Errors
/// 404 when no paper has this id or the caller cannot read it, the same answer
/// for both.
#[cfg(feature = "db")]
pub async fn get_paper(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    axum::extract::Path(paper_id): axum::extract::Path<Uuid>,
) -> Result<Json<PaperDetail>, ApiError> {
    use epigraph_db::PaperRepository;
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "get_paper").await?;
    let row = PaperRepository::get_visible(&mut read, &viewer, paper_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "paper".to_string(),
            id: paper_id.to_string(),
        })?;
    let survivor = PaperRepository::resolve_merged_conn(&mut read, paper_id).await?;
    let listing = paper_listings(&mut read, &viewer, &[(row.id, row.doi.clone())])
        .await?
        .pop();
    crate::routes::finish_scoped_read(read, "get_paper").await?;
    Ok(Json(PaperDetail {
        paper: PaperResponse {
            id: row.id,
            doi: row.doi,
            title: row.title,
            journal: row.journal,
            created_at: row.created_at,
            listing,
        },
        merged_into: (survivor != paper_id).then_some(survivor),
    }))
}

/// List papers (placeholder - no database)
#[cfg(not(feature = "db"))]
pub async fn list_papers(
    State(_state): State<AppState>,
    Query(_params): Query<PaperListParams>,
) -> Result<Json<PaginatedPaperResponse>, ApiError> {
    Ok(Json(PaginatedPaperResponse {
        items: vec![],
        total: 0,
        limit: 20,
        offset: 0,
    }))
}
