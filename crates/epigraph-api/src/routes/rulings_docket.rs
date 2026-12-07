//! The Rulings Docket read API (backlog f717ae8c, wave 1 of 4): the open,
//! ruled and moot decision items, each with its dossier and its rulings, and
//! the conflict clusters. It writes nothing.
//!
//! # The data it reads (the shared contract of the four waves)
//!
//! * **Docket item**: a CURRENT claim carrying ANY of the labels `decision`,
//!   `decision-needed`, `graph_conflict`. (`GET /api/v1/claims/by-labels` is
//!   AND-only, so it cannot list them.) Nothing is ever written on the item.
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
//!   `moot`, `ruled` when there is a current ruling, else `open`.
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
//! * `GET /api/v1/rulings/docket?status=open|ruled|moot|all` (default `open`)
//!   `&label=decision|decision-needed|graph_conflict` (optional)
//!   `&limit=` (default 20, max 100) `&after=` (the previous page's
//!   `next_cursor`) answers `200 {items: [DocketItem], next_cursor}`, items
//!   newest first (`created_at DESC, id DESC`). `next_cursor` is `null` on the
//!   last page.
//! * `GET /api/v1/rulings/docket/:item_id` answers `200 {item: DocketItem,
//!   rulings: [Ruling], dossiers: [{claim_id, created_at, dossier}]}`: every
//!   ruling, the current one first and the rest newest first; every dossier,
//!   newest first. `404` when the claim is absent, not visible, superseded, or
//!   not a docket item.
//! * `GET /api/v1/rulings/clusters?status=...` (default `all`) answers
//!   `200 {clusters: [{cluster, items: [DocketItem]}]}`: the `graph_conflict`
//!   items that pass the status filter, grouped, clusters in ascending key
//!   order and items newest first within one. A cluster with no item left
//!   after the filter is omitted.
//!
//! `DocketItem` is `{item_id, content, labels, agent_id, created_at, status,
//! dossier_claim_id, dossier, current_ruling, ruling_count}`; `Ruling` is
//! `{claim_id, item_id, choice, note, ruled_at, author_agent_id,
//! owner_group_id, created_at, is_current}`, its `ruled_at` the value the
//! order used.
//!
//! # Who sees what
//!
//! Every read runs on the caller's viewer-stamped connection
//! ([`crate::AppState::read_as`]). A caller outside the owning team sees the
//! items it can read with no dossier and no rulings, so every item is `open`
//! to it and every conflict item is a singleton cluster.
//!
//! # Paging under a status filter
//!
//! Status is derived from the rulings the viewer reads, so it is not a column
//! the item read can filter on. Under a status filter the list reads items in
//! batches of `(limit + 1) * SCAN_FACTOR`, at least [`MIN_SCAN_BATCH`], and
//! keeps those whose status passes, until it has one past the page or the
//! items run out; `status=all` reads `limit + 1`. The cursor names the last item
//! RETURNED, so the next page resumes right after it.

use std::collections::{BTreeMap, HashMap};

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::repos::rulings_docket::{
    DocketCompanionRow, DocketItemRow, RulingsDocketRepository, CONFLICT_LABEL, DOCKET_LABELS,
};
use epigraph_db::DbError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::routes::pagination::{Page, PageParams, DEFAULT_LIMIT, MAX_LIMIT};
use crate::state::AppState;

/// A status-filtered list reads `(limit + 1) * SCAN_FACTOR` items per batch,
/// and never fewer than [`MIN_SCAN_BATCH`].
const SCAN_FACTOR: i64 = 4;

/// The smallest batch a status-filtered list reads. Without it a small
/// `limit` over a rare status (e.g. `status=moot&limit=1`) walks the whole
/// docket in batches of 8, two queries per batch.
pub const MIN_SCAN_BATCH: i64 = 200;

/// The cluster read's batch size.
const CLUSTER_BATCH: i64 = 500;

/// How far a ruling's `ruled_at` may run past its claim's `created_at` and
/// still be honoured: the clock skew between the server that stamps
/// `ruled_at` and the database that stamps `created_at`.
pub const RULED_AT_SKEW: chrono::Duration = chrono::Duration::minutes(5);

/// The choice that makes a ruled item `moot`.
const MOOT_CHOICE: &str = "moot";

/// An item's status, derived from its current ruling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DocketStatus {
    Open,
    Ruled,
    Moot,
}

/// The `status` query parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusFilter {
    Only(DocketStatus),
    All,
}

impl StatusFilter {
    fn parse(raw: Option<&str>, default: Self) -> Result<Self, ApiError> {
        match raw.map(str::trim) {
            None | Some("") => Ok(default),
            Some("open") => Ok(Self::Only(DocketStatus::Open)),
            Some("ruled") => Ok(Self::Only(DocketStatus::Ruled)),
            Some("moot") => Ok(Self::Only(DocketStatus::Moot)),
            Some("all") => Ok(Self::All),
            Some(_) => Err(ApiError::ValidationError {
                field: "status".to_string(),
                reason: "must be one of open, ruled, moot, all".to_string(),
            }),
        }
    }

    fn admits(self, status: DocketStatus) -> bool {
        match self {
            Self::All => true,
            Self::Only(s) => s == status,
        }
    }
}

/// Query of `GET /api/v1/rulings/docket`.
#[derive(Debug, Default, Deserialize)]
pub struct DocketQuery {
    /// `open` (default), `ruled`, `moot` or `all`.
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
    /// `all` (default), `open`, `ruled` or `moot`.
    #[serde(default)]
    pub status: Option<String>,
}

/// One option of a dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierOption {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub consequence: String,
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub follow_up: String,
}

/// A dossier's recommendation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierRecommendation {
    pub option_key: String,
    #[serde(default)]
    pub rationale: String,
}

/// `properties.dossier` of a dossier claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dossier {
    pub item_id: Uuid,
    pub question: String,
    #[serde(default)]
    pub background: String,
    #[serde(default)]
    pub options: Vec<DossierOption>,
    #[serde(default)]
    pub recommendation: Option<DossierRecommendation>,
    #[serde(default)]
    pub cluster: Option<String>,
}

/// One dossier claim of an item.
#[derive(Debug, Clone, Serialize)]
pub struct DossierEntry {
    pub claim_id: Uuid,
    pub created_at: String,
    pub dossier: Dossier,
}

/// One ruling claim of an item.
#[derive(Debug, Clone, Serialize)]
pub struct Ruling {
    pub claim_id: Uuid,
    pub item_id: Uuid,
    pub choice: String,
    pub note: String,
    pub ruled_at: String,
    pub author_agent_id: Uuid,
    pub owner_group_id: Uuid,
    pub created_at: String,
    pub is_current: bool,
}

/// One docket item.
#[derive(Debug, Clone, Serialize)]
pub struct DocketItem {
    pub item_id: Uuid,
    pub content: String,
    pub labels: Vec<String>,
    pub agent_id: Uuid,
    pub created_at: String,
    pub status: DocketStatus,
    pub dossier_claim_id: Option<Uuid>,
    pub dossier: Option<Dossier>,
    pub current_ruling: Option<Ruling>,
    pub ruling_count: usize,
}

/// Body of `GET /api/v1/rulings/docket/:item_id`.
#[derive(Debug, Serialize)]
pub struct DocketItemDetail {
    pub item: DocketItem,
    pub rulings: Vec<Ruling>,
    pub dossiers: Vec<DossierEntry>,
}

/// One conflict cluster.
#[derive(Debug, Serialize)]
pub struct ConflictCluster {
    pub cluster: String,
    pub items: Vec<DocketItem>,
}

/// Body of `GET /api/v1/rulings/clusters`.
#[derive(Debug, Serialize)]
pub struct ClustersResponse {
    pub clusters: Vec<ConflictCluster>,
}

/// `properties.ruling` of a ruling claim, as far as this read needs it.
#[derive(Deserialize)]
struct RulingBody {
    choice: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    ruled_at: Option<String>,
}

fn db_failure(handler: &'static str) -> impl FnOnce(DbError) -> ApiError {
    move |e| {
        tracing::error!(target: "rulings_docket.route", error = %e, handler, "docket read failed");
        ApiError::InternalError {
            message: "rulings docket: could not read the docket".to_string(),
        }
    }
}

fn parse_label(raw: Option<&str>) -> Result<Vec<String>, ApiError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(DOCKET_LABELS.iter().map(|s| (*s).to_string()).collect()),
        Some(l) if DOCKET_LABELS.contains(&l) => Ok(vec![l.to_string()]),
        Some(_) => Err(ApiError::ValidationError {
            field: "label".to_string(),
            reason: format!("must be one of {}", DOCKET_LABELS.join(", ")),
        }),
    }
}

/// Each item's rulings, ordered current first: `ruled_at` (else `created_at`)
/// DESC, then id DESC. The first is flagged `is_current`. A `ruled_at` later
/// than the claim's `created_at` plus [`RULED_AT_SKEW`] is treated as
/// unparseable, so it falls back to `created_at`.
fn rulings_by_item(rows: Vec<DocketCompanionRow>) -> HashMap<Uuid, Vec<Ruling>> {
    let mut keyed: HashMap<Uuid, Vec<(DateTime<Utc>, Ruling)>> = HashMap::new();
    for row in rows {
        let Ok(item_id) = Uuid::parse_str(&row.item_id) else {
            continue;
        };
        let Ok(body) = serde_json::from_value::<RulingBody>(row.body) else {
            tracing::warn!(target: "rulings_docket.route", claim = %row.id, "ruling skipped: properties.ruling does not parse");
            continue;
        };
        let ruled_at = body
            .ruled_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
            .map(|d| d.with_timezone(&Utc))
            .filter(|d| *d <= row.created_at + RULED_AT_SKEW)
            .unwrap_or(row.created_at);
        keyed.entry(item_id).or_default().push((
            ruled_at,
            Ruling {
                claim_id: row.id,
                item_id,
                choice: body.choice,
                note: body.note,
                ruled_at: ruled_at.to_rfc3339(),
                author_agent_id: row.agent_id,
                owner_group_id: row.owner_group_id,
                created_at: row.created_at.to_rfc3339(),
                is_current: false,
            },
        ));
    }
    keyed
        .into_iter()
        .map(|(item, mut rs)| {
            rs.sort_by_key(|(at, r)| std::cmp::Reverse((*at, r.claim_id)));
            let mut rulings: Vec<Ruling> = rs.into_iter().map(|(_, r)| r).collect();
            if let Some(first) = rulings.first_mut() {
                first.is_current = true;
            }
            (item, rulings)
        })
        .collect()
}

/// Each item's dossiers, newest first (`created_at` DESC, id DESC).
fn dossiers_by_item(rows: Vec<DocketCompanionRow>) -> HashMap<Uuid, Vec<DossierEntry>> {
    let mut keyed: HashMap<Uuid, Vec<(DateTime<Utc>, DossierEntry)>> = HashMap::new();
    for row in rows {
        let Ok(item_id) = Uuid::parse_str(&row.item_id) else {
            continue;
        };
        let Ok(dossier) = serde_json::from_value::<Dossier>(row.body) else {
            tracing::warn!(target: "rulings_docket.route", claim = %row.id, "dossier skipped: properties.dossier does not parse");
            continue;
        };
        keyed.entry(item_id).or_default().push((
            row.created_at,
            DossierEntry {
                claim_id: row.id,
                created_at: row.created_at.to_rfc3339(),
                dossier,
            },
        ));
    }
    keyed
        .into_iter()
        .map(|(item, mut ds)| {
            ds.sort_by_key(|(at, d)| std::cmp::Reverse((*at, d.claim_id)));
            (item, ds.into_iter().map(|(_, d)| d).collect())
        })
        .collect()
}

fn status_of(rulings: &[Ruling]) -> DocketStatus {
    match rulings.first() {
        None => DocketStatus::Open,
        Some(r) if r.choice == MOOT_CHOICE => DocketStatus::Moot,
        Some(_) => DocketStatus::Ruled,
    }
}

fn docket_item(
    row: DocketItemRow,
    rulings: &[Ruling],
    dossiers: Option<&Vec<DossierEntry>>,
) -> DocketItem {
    let newest = dossiers.and_then(|d| d.first());
    DocketItem {
        item_id: row.id,
        content: row.content,
        labels: row.labels,
        agent_id: row.agent_id,
        created_at: row.created_at.to_rfc3339(),
        status: status_of(rulings),
        dossier_claim_id: newest.map(|d| d.claim_id),
        dossier: newest.map(|d| d.dossier.clone()),
        current_ruling: rulings.first().cloned(),
        ruling_count: rulings.len(),
    }
}

fn cursor_of(row: &DocketItemRow) -> KeysetPosition {
    KeysetPosition {
        created_at: row.created_at,
        id: row.id,
    }
}

/// GET /api/v1/rulings/docket: see the module doc.
pub async fn list_docket(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(q): Query<DocketQuery>,
) -> Result<Json<Page<DocketItem>>, ApiError> {
    const HANDLER: &str = "rulings_list_docket";
    let status = StatusFilter::parse(q.status.as_deref(), StatusFilter::Only(DocketStatus::Open))?;
    let labels = parse_label(q.label.as_deref())?;
    let limit = q.paging.limit(DEFAULT_LIMIT, MAX_LIMIT);
    let mut after = q.paging.position()?;
    let page_len = usize::try_from(limit).unwrap_or(1);
    // `all` keeps every item read, so it needs only the one-past-the-page
    // read-ahead; a status filter reads wider batches to fill a page.
    let batch = if status == StatusFilter::All {
        limit + 1
    } else {
        ((limit + 1) * SCAN_FACTOR).max(MIN_SCAN_BATCH)
    };

    let mut read = super::open_scoped_read(&state, &viewer, HANDLER).await?;
    let mut kept: Vec<(DocketItemRow, Vec<Ruling>)> = Vec::new();
    loop {
        let rows = RulingsDocketRepository::items_page(&mut *read, &viewer, &labels, after, batch)
            .await
            .map_err(db_failure(HANDLER))?;
        let exhausted = i64::try_from(rows.len()).unwrap_or(i64::MAX) < batch;
        after = rows.last().map(cursor_of).or(after);
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let mut rulings = rulings_by_item(
            RulingsDocketRepository::rulings_for(&mut *read, &viewer, &ids)
                .await
                .map_err(db_failure(HANDLER))?,
        );
        for row in rows {
            let rs = rulings.remove(&row.id).unwrap_or_default();
            if status.admits(status_of(&rs)) {
                kept.push((row, rs));
                if kept.len() > page_len {
                    break;
                }
            }
        }
        if kept.len() > page_len || exhausted {
            break;
        }
    }
    let page = Page::from_overfetch(kept, page_len, |(row, _)| cursor_of(row).encode());
    let ids: Vec<Uuid> = page.items.iter().map(|(r, _)| r.id).collect();
    let dossiers = dossiers_by_item(
        RulingsDocketRepository::dossiers_for(&mut *read, &viewer, &ids)
            .await
            .map_err(db_failure(HANDLER))?,
    );
    super::finish_scoped_read(read, HANDLER).await?;

    Ok(Json(Page {
        items: page
            .items
            .into_iter()
            .map(|(row, rs)| {
                let d = dossiers.get(&row.id);
                docket_item(row, &rs, d)
            })
            .collect(),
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
    let row = RulingsDocketRepository::item_by_id(&mut *read, &viewer, item_id)
        .await
        .map_err(db_failure(HANDLER))?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Docket item".to_string(),
            id: item_id.to_string(),
        })?;
    let rulings = rulings_by_item(
        RulingsDocketRepository::rulings_for(&mut *read, &viewer, &[item_id])
            .await
            .map_err(db_failure(HANDLER))?,
    )
    .remove(&item_id)
    .unwrap_or_default();
    let dossiers = dossiers_by_item(
        RulingsDocketRepository::dossiers_for(&mut *read, &viewer, &[item_id])
            .await
            .map_err(db_failure(HANDLER))?,
    )
    .remove(&item_id)
    .unwrap_or_default();
    super::finish_scoped_read(read, HANDLER).await?;

    Ok(Json(DocketItemDetail {
        item: docket_item(row, &rulings, Some(&dossiers)),
        rulings,
        dossiers,
    }))
}

/// GET /api/v1/rulings/clusters: see the module doc.
pub async fn list_clusters(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(q): Query<ClustersQuery>,
) -> Result<Json<ClustersResponse>, ApiError> {
    const HANDLER: &str = "rulings_list_clusters";
    let status = StatusFilter::parse(q.status.as_deref(), StatusFilter::All)?;
    let labels = vec![CONFLICT_LABEL.to_string()];

    let mut read = super::open_scoped_read(&state, &viewer, HANDLER).await?;
    let mut kept: Vec<(DocketItemRow, Vec<Ruling>)> = Vec::new();
    let mut after: Option<KeysetPosition> = None;
    loop {
        let rows =
            RulingsDocketRepository::items_page(&mut *read, &viewer, &labels, after, CLUSTER_BATCH)
                .await
                .map_err(db_failure(HANDLER))?;
        let exhausted = i64::try_from(rows.len()).unwrap_or(i64::MAX) < CLUSTER_BATCH;
        after = rows.last().map(cursor_of).or(after);
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let mut rulings = rulings_by_item(
            RulingsDocketRepository::rulings_for(&mut *read, &viewer, &ids)
                .await
                .map_err(db_failure(HANDLER))?,
        );
        for row in rows {
            let rs = rulings.remove(&row.id).unwrap_or_default();
            if status.admits(status_of(&rs)) {
                kept.push((row, rs));
            }
        }
        if exhausted {
            break;
        }
    }
    let ids: Vec<Uuid> = kept.iter().map(|(r, _)| r.id).collect();
    let dossiers = dossiers_by_item(
        RulingsDocketRepository::dossiers_for(&mut *read, &viewer, &ids)
            .await
            .map_err(db_failure(HANDLER))?,
    );
    super::finish_scoped_read(read, HANDLER).await?;

    let mut clusters: BTreeMap<String, Vec<DocketItem>> = BTreeMap::new();
    for (row, rs) in kept {
        let d = dossiers.get(&row.id);
        let item = docket_item(row, &rs, d);
        clusters.entry(cluster_key(&item)).or_default().push(item);
    }
    Ok(Json(ClustersResponse {
        clusters: clusters
            .into_iter()
            .map(|(cluster, items)| ConflictCluster { cluster, items })
            .collect(),
    }))
}

/// The cluster key of an item: its dossier's non-blank `cluster`, else its id.
fn cluster_key(item: &DocketItem) -> String {
    item.dossier
        .as_ref()
        .and_then(|d| d.cluster.as_deref())
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map_or_else(|| item.item_id.to_string(), str::to_string)
}
