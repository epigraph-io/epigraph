//! The Rulings Docket read API (backlog f717ae8c, wave 1 of 4): the open,
//! ruled, moot and resolved decision items, each with its dossier and its rulings, and
//! the conflict clusters. It writes nothing.
//!
//! # The data it reads (the shared contract of the four waves)
//!
//! * **Docket item** (operator ruling on backlog 5ac26a10, part c): a CURRENT
//!   claim the caller reads that is NOT labelled `operator-ruling` and NOT
//!   labelled `decision-record`, and that carries `docket`, or carries BOTH
//!   `decision` and `backlog`, or carries `decision-needed` or
//!   `graph_conflict`, or has a dossier, or has a ruling (each as defined
//!   below, and readable by the caller). A claim labelled `decision` alone is
//!   a record of a decision already taken, not a question, until a dossier or
//!   a ruling puts it on the docket; a ruled item stays listed through its
//!   ruling. A claim labelled `operator-ruling` (a record of a ruling) or
//!   `decision-record` is never an item, whatever else it carries: the list
//!   never shows it and the detail answers it 404. The one implementation is
//!   `epigraph_db::repos::rulings_docket::item_predicate`, which the list, the
//!   detail, the clusters and the record gate all run. (`GET
//!   /api/v1/claims/by-labels` is AND-only, so it cannot list them.) Nothing
//!   is ever written on the item.
//! * **Dossier**: a separate current claim labelled `ruling-dossier`, owned by
//!   the owning team group with team visibility, whose `properties.dossier` is
//!   [`Dossier`]: `{item_id, question, background, options: [{key, label,
//!   consequence, effort, follow_up}], recommendation: {option_key, rationale}
//!   | null, cluster: string | null}`. The NEWEST such claim for an item (by
//!   `created_at`, ties by id) is THE dossier; older ones are its history.
//! * **Ruling**: a current claim labelled `operator-ruling`, owned by the
//!   owning team group with team visibility, authored by the ruling operator,
//!   whose `properties.ruling` is `{item_id, choice, note, ruled_at}`. The
//!   item's CURRENT RULING is its newest ruling by `ruled_at` (an RFC 3339
//!   string; a missing or unparseable one, or one later than the ruling
//!   claim's own `created_at` plus [`RULED_AT_SKEW`], falls back to that
//!   `created_at`), ties by id (the larger id wins); every other ruling is
//!   history. A ruling is filed after it is made (the write path stamps
//!   `ruled_at` with the server's now, an import carries past dates), so a
//!   `ruled_at` after the filing is not a time a ruling was made; honouring
//!   it would let a ruling outrank every ruling filed before that date.
//! * **Status**: `moot` when the current ruling's choice is the literal
//!   `moot`, `ruled` when there is a current ruling; with no ruling,
//!   `resolved` when the item carries the label `resolved` (its question was
//!   answered by work, e.g. `resolve_backlog_item`), else `open`. A ruling
//!   outranks the label. A resolved item is still an item: the detail serves
//!   it and a ruling may be recorded on it.
//! * **Conflict cluster**: the `graph_conflict` items grouped by their
//!   dossier's `cluster`. An item with no dossier, or a null or blank
//!   `cluster`, is a singleton cluster keyed by its item id. Named clusters
//!   and singletons share one key space, so a dossier whose `cluster` is
//!   another conflict item's id joins that item's cluster (only team-visible
//!   dossiers name a cluster, see below).
//!
//! Dossiers and rulings are joined to their item by the `item_id` in their
//! properties (matched case-insensitively), not by an edge. Only claims
//! carrying the label AND filed with group (team) visibility count: a PUBLIC
//! claim labelled `operator-ruling` or `ruling-dossier` is ignored, since any
//! `claims:write` caller can file one and it would otherwise rule or
//! re-cluster an item for every viewer. A dossier or ruling
//! whose object does not parse (a ruling with no `choice`, a dossier with no
//! `question`) is skipped, the same way in every read.
//!
//! # Routes
//!
//! * `GET /api/v1/rulings/docket?status=open|ruled|moot|resolved|all`
//!   (default `open`)
//!   `&label=decision|decision-needed|graph_conflict` (optional: only the
//!   docket items that also carry that label)
//!   `&limit=` (default 20, max 100) `&after=` (the previous page's
//!   `next_cursor`) answers `200 {items: [DocketItem], next_cursor}`, items
//!   newest first (`created_at DESC, id DESC`). `next_cursor` is `null` on the
//!   last page.
//! * `GET /api/v1/rulings/docket/:item_id` answers `200 {item: DocketItem,
//!   rulings: [Ruling], dossiers: [{claim_id, created_at, dossier}]}`: every
//!   ruling, the current one first and the rest newest first; every dossier,
//!   newest first. `404` when the claim is absent, not visible, superseded, or
//!   not a docket item (including a claim labelled `operator-ruling`).
//! * `GET /api/v1/rulings/clusters?status=...` (default `all`) answers
//!   `200 {clusters: [{cluster, items: [DocketItem]}]}`: the docket items
//!   labelled `graph_conflict` that pass the status filter, grouped,
//!   clusters in ascending key order and items newest first within one. A cluster with no item left
//!   after the filter is omitted.
//!
//! `DocketItem` is `{item_id, content, labels, agent_id, created_at, status,
//! dossier_claim_id, dossier, current_ruling, ruling_count}`; `Ruling` is
//! `{claim_id, item_id, choice, note, ruled_at, option_label?,
//! author_agent_id, owner_group_id, created_at, is_current}`, its `ruled_at`
//! the value the order used and `option_label` present only when the ruling
//! was recorded with one.
//!
//! # Who sees what
//!
//! Every read runs on the caller's viewer-stamped connection
//! ([`crate::AppState::read_as`]). A caller outside the owning team sees the
//! items it can read with no dossier and no rulings, so every item is `open`
//! (or `resolved`, from the item's own label) to it and every conflict item
//! is a singleton cluster. A `decision`-only claim that is an item only by a
//! dossier or a ruling the caller cannot read is not an item to that caller.
//!
//! # Paging under a status filter
//!
//! Status is derived from the rulings the viewer reads, so it is not a column
//! the item read can filter on. Under a status filter the list reads items in
//! batches of `(limit + 1) * SCAN_FACTOR`, at least [`MIN_SCAN_BATCH`], and
//! keeps those whose status passes, until it has one past the page or the
//! items run out; `status=all` reads `limit + 1`. The cursor names the last item
//! RETURNED, so the next page resumes right after it.
//!
//! # Where the core lives
//!
//! The reads are `epigraph_service::rulings_docket::read`, which the MCP
//! docket tools run too; these handlers parse the query, open and finish the
//! caller's stamped read, and answer the core's errors with the status they
//! name ([`from_docket`]).

use axum::extract::{Path, Query, State};
use axum::Json;
use epigraph_service::rulings_docket::read as core;
use epigraph_service::rulings_docket::DocketError;
use serde::Deserialize;
use uuid::Uuid;

pub use core::{
    ClustersResponse, ConflictCluster, DocketItem, DocketItemDetail, DocketStatus, Dossier,
    DossierEntry, DossierOption, DossierRecommendation, Ruling, MIN_SCAN_BATCH, RULED_AT_SKEW,
};

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::routes::pagination::{Page, PageParams, DEFAULT_LIMIT, MAX_LIMIT};
use crate::state::AppState;

/// Query of `GET /api/v1/rulings/docket`.
#[derive(Debug, Default, Deserialize)]
pub struct DocketQuery {
    /// `open` (default), `ruled`, `moot`, `resolved` or `all`.
    #[serde(default)]
    pub status: Option<String>,
    /// One docket label; absent lists items carrying any of them.
    #[serde(default)]
    pub label: Option<String>,
    /// `after` and `limit`.
    #[serde(flatten)]
    pub paging: PageParams,
}

/// Query of `GET /api/v1/rulings/clusters`.
#[derive(Debug, Default, Deserialize)]
pub struct ClustersQuery {
    /// `all` (default), `open`, `ruled`, `moot` or `resolved`.
    #[serde(default)]
    pub status: Option<String>,
}

/// The status a docket core error is answered with: 400 on its field, 401,
/// 403, 404, 409, or 500; a repository error as every route maps one.
pub(crate) fn from_docket(e: DocketError) -> ApiError {
    match e {
        DocketError::Invalid { field, reason } => ApiError::ValidationError { field, reason },
        DocketError::Unauthorized(reason) => ApiError::Unauthorized { reason },
        DocketError::Forbidden(reason) => ApiError::Forbidden { reason },
        DocketError::WriteRefused(what) => crate::errors::write_refused(what),
        DocketError::NotFound { entity, id } => ApiError::NotFound { entity, id },
        DocketError::Conflict(reason) => ApiError::Conflict { reason },
        DocketError::Internal(message) => ApiError::InternalError { message },
        DocketError::Db(e) => ApiError::from(e),
    }
}

/// GET /api/v1/rulings/docket: see the module doc.
pub async fn list_docket(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(q): Query<DocketQuery>,
) -> Result<Json<Page<DocketItem>>, ApiError> {
    const HANDLER: &str = "rulings_list_docket";
    let limit = q.paging.limit(DEFAULT_LIMIT, MAX_LIMIT);
    let after = q.paging.position()?;
    let mut read = super::open_scoped_read(&state, &viewer, HANDLER).await?;
    let page = core::list_docket_on(
        &mut read,
        &viewer,
        q.status.as_deref(),
        q.label.as_deref(),
        limit,
        after,
        HANDLER,
    )
    .await
    .map_err(from_docket)?;
    super::finish_scoped_read(read, HANDLER).await?;
    Ok(Json(Page {
        items: page.items,
        next_cursor: page.next_cursor,
    }))
}

/// GET /api/v1/rulings/docket/:item_id: see the module doc.
pub async fn get_docket_item(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(item_id): Path<Uuid>,
) -> Result<Json<DocketItemDetail>, ApiError> {
    const HANDLER: &str = "rulings_get_docket_item";
    let mut read = super::open_scoped_read(&state, &viewer, HANDLER).await?;
    let detail = core::docket_item_on(&mut read, &viewer, item_id, HANDLER)
        .await
        .map_err(from_docket)?;
    super::finish_scoped_read(read, HANDLER).await?;
    Ok(Json(detail))
}

/// GET /api/v1/rulings/clusters: see the module doc.
pub async fn list_clusters(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(q): Query<ClustersQuery>,
) -> Result<Json<ClustersResponse>, ApiError> {
    const HANDLER: &str = "rulings_list_clusters";
    let mut read = super::open_scoped_read(&state, &viewer, HANDLER).await?;
    let clusters = core::clusters_on(&mut read, &viewer, q.status.as_deref(), HANDLER)
        .await
        .map_err(from_docket)?;
    super::finish_scoped_read(read, HANDLER).await?;
    Ok(Json(clusters))
}
