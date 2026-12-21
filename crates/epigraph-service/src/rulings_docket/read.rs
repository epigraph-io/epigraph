//! The Rulings Docket read core (backlog f717ae8c, wave W01): the docket
//! list, one item with its rulings and dossiers, and the conflict clusters.
//! It writes nothing.
//!
//! The contract (what an item, a dossier, a ruling, a status and a cluster
//! are, who sees what, and how a status-filtered list pages) is documented
//! on the HTTP routes that serve it, `epigraph-api` `routes/rulings_docket.rs`;
//! this module is that contract's one implementation, run by those routes
//! and by the MCP tools `docket_list` and `docket_item`.
//!
//! Every function takes a viewer-stamped read connection the front end
//! opened and finishes.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::repos::rulings_docket::{
    DocketCompanionRow, DocketItemRow, RulingsDocketRepository, CONFLICT_LABEL, DOCKET_LABELS,
    RESOLVED_LABEL,
};
use epigraph_db::visibility::Viewer;
use epigraph_db::DbError;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use super::DocketError;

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
pub const MOOT_CHOICE: &str = "moot";

/// An item's status, derived from its current ruling, else from its own
/// labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DocketStatus {
    Open,
    Ruled,
    Moot,
    /// No ruling, but the item carries [`RESOLVED_LABEL`]: its question was
    /// answered by work. A ruling outranks it.
    Resolved,
}

/// The `status` filter of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusFilter {
    /// Only items in this status.
    Only(DocketStatus),
    /// Every item.
    All,
}

impl StatusFilter {
    /// `open`, `ruled`, `moot`, `resolved` or `all`; absent or blank is
    /// `default`.
    ///
    /// # Errors
    /// [`DocketError::Invalid`] on field `status` for any other value.
    pub fn parse(raw: Option<&str>, default: Self) -> Result<Self, DocketError> {
        match raw.map(str::trim) {
            None | Some("") => Ok(default),
            Some("open") => Ok(Self::Only(DocketStatus::Open)),
            Some("ruled") => Ok(Self::Only(DocketStatus::Ruled)),
            Some("moot") => Ok(Self::Only(DocketStatus::Moot)),
            Some("resolved") => Ok(Self::Only(DocketStatus::Resolved)),
            Some("all") => Ok(Self::All),
            Some(_) => Err(DocketError::invalid(
                "status",
                "must be one of open, ruled, moot, resolved, all",
            )),
        }
    }

    fn admits(self, status: DocketStatus) -> bool {
        match self {
            Self::All => true,
            Self::Only(s) => s == status,
        }
    }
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

/// One evidence entry of a dossier's `context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierContext {
    #[serde(default)]
    pub kind: String,
    #[serde(default, rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<Uuid>,
}

/// `properties.dossier` of a dossier claim. `stakes` and `context` are
/// omitted when absent, as they are stored.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stakes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<DossierContext>,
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
    /// The chosen option's label, when the ruling was recorded with one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub option_label: Option<String>,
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

/// One page of the docket list: `{items, next_cursor}`, `next_cursor`
/// `null` on the last page.
#[derive(Debug, Serialize)]
pub struct DocketPage {
    pub items: Vec<DocketItem>,
    pub next_cursor: Option<String>,
}

/// One item with every ruling (current first) and every dossier (newest
/// first).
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

/// The conflict clusters.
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
    #[serde(default)]
    option_label: Option<String>,
}

fn db_failure(handler: &'static str) -> impl FnOnce(DbError) -> DocketError {
    move |e| {
        tracing::error!(target: "rulings_docket.route", error = %e, handler, "docket read failed");
        DocketError::Internal("rulings docket: could not read the docket".to_string())
    }
}

/// The `label` filter: one of [`DOCKET_LABELS`], which narrows the list to
/// the docket items that also carry it, or `None` (absent or blank) for every
/// docket item. The filter never widens the docket: an item is still one only
/// by `epigraph_db::repos::rulings_docket::item_predicate`.
///
/// # Errors
/// [`DocketError::Invalid`] on field `label` for a label that is not one of
/// [`DOCKET_LABELS`].
pub fn parse_label(raw: Option<&str>) -> Result<Option<String>, DocketError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(l) if DOCKET_LABELS.contains(&l) => Ok(Some(l.to_string())),
        Some(_) => Err(DocketError::invalid(
            "label",
            format!("must be one of {}", DOCKET_LABELS.join(", ")),
        )),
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
                option_label: body.option_label,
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

/// The status of an item with `labels` and `rulings` (current first): its
/// current ruling decides; with none, [`RESOLVED_LABEL`] makes it `resolved`,
/// else it is `open`.
fn status_of(labels: &[String], rulings: &[Ruling]) -> DocketStatus {
    match rulings.first() {
        None if labels.iter().any(|l| l == RESOLVED_LABEL) => DocketStatus::Resolved,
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
    let status = status_of(&row.labels, rulings);
    DocketItem {
        item_id: row.id,
        content: row.content,
        labels: row.labels,
        agent_id: row.agent_id,
        created_at: row.created_at.to_rfc3339(),
        status,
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

/// One page of the docket, newest first, on `read` (stamped with `viewer`).
///
/// `status` and `label` are the raw filters ([`StatusFilter::parse`] with
/// default `open`, [`parse_label`]); `limit` is the page size the front end
/// already clamped; `after` is the decoded cursor of the previous page.
///
/// # Errors
/// [`DocketError::Invalid`] for a bad filter; [`DocketError::Internal`] for a
/// failed read (logged under `handler`).
pub async fn list_docket_on(
    read: &mut PgConnection,
    viewer: &Viewer,
    status: Option<&str>,
    label: Option<&str>,
    limit: i64,
    mut after: Option<KeysetPosition>,
    handler: &'static str,
) -> Result<DocketPage, DocketError> {
    let status = StatusFilter::parse(status, StatusFilter::Only(DocketStatus::Open))?;
    let label = parse_label(label)?;
    let limit = limit.max(1);
    let page_len = usize::try_from(limit).unwrap_or(1);
    // `all` keeps every item read, so it needs only the one-past-the-page
    // read-ahead; a status filter reads wider batches to fill a page.
    let batch = if status == StatusFilter::All {
        limit + 1
    } else {
        ((limit + 1) * SCAN_FACTOR).max(MIN_SCAN_BATCH)
    };

    let mut kept: Vec<(DocketItemRow, Vec<Ruling>)> = Vec::new();
    loop {
        let rows =
            RulingsDocketRepository::items_page(&mut *read, viewer, label.as_deref(), after, batch)
                .await
                .map_err(db_failure(handler))?;
        let exhausted = i64::try_from(rows.len()).unwrap_or(i64::MAX) < batch;
        after = rows.last().map(cursor_of).or(after);
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let mut rulings = rulings_by_item(
            RulingsDocketRepository::rulings_for(&mut *read, viewer, &ids)
                .await
                .map_err(db_failure(handler))?,
        );
        for row in rows {
            let rs = rulings.remove(&row.id).unwrap_or_default();
            if status.admits(status_of(&row.labels, &rs)) {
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
    let more = kept.len() > page_len;
    kept.truncate(page_len);
    let next_cursor = if more {
        kept.last().map(|(row, _)| cursor_of(row).encode())
    } else {
        None
    };
    let ids: Vec<Uuid> = kept.iter().map(|(r, _)| r.id).collect();
    let dossiers = dossiers_by_item(
        RulingsDocketRepository::dossiers_for(&mut *read, viewer, &ids)
            .await
            .map_err(db_failure(handler))?,
    );

    Ok(DocketPage {
        items: kept
            .into_iter()
            .map(|(row, rs)| {
                let d = dossiers.get(&row.id);
                docket_item(row, &rs, d)
            })
            .collect(),
        next_cursor,
    })
}

/// One docket item with every ruling and dossier, on `read` (stamped with
/// `viewer`).
///
/// # Errors
/// [`DocketError::NotFound`] when the claim is absent, not visible,
/// superseded or not a docket item; [`DocketError::Internal`] for a failed
/// read (logged under `handler`).
pub async fn docket_item_on(
    read: &mut PgConnection,
    viewer: &Viewer,
    item_id: Uuid,
    handler: &'static str,
) -> Result<DocketItemDetail, DocketError> {
    let row = RulingsDocketRepository::item_by_id(&mut *read, viewer, item_id)
        .await
        .map_err(db_failure(handler))?
        .ok_or_else(|| DocketError::NotFound {
            entity: "Docket item".to_string(),
            id: item_id.to_string(),
        })?;
    let rulings = rulings_by_item(
        RulingsDocketRepository::rulings_for(&mut *read, viewer, &[item_id])
            .await
            .map_err(db_failure(handler))?,
    )
    .remove(&item_id)
    .unwrap_or_default();
    let dossiers = dossiers_by_item(
        RulingsDocketRepository::dossiers_for(&mut *read, viewer, &[item_id])
            .await
            .map_err(db_failure(handler))?,
    )
    .remove(&item_id)
    .unwrap_or_default();

    Ok(DocketItemDetail {
        item: docket_item(row, &rulings, Some(&dossiers)),
        rulings,
        dossiers,
    })
}

/// The docket items labelled `graph_conflict` (the docket predicate, narrowed
/// to that label) that pass `status` (default `all`), grouped by cluster, on `read` (stamped with `viewer`).
///
/// # Errors
/// [`DocketError::Invalid`] for a bad filter; [`DocketError::Internal`] for a
/// failed read (logged under `handler`).
pub async fn clusters_on(
    read: &mut PgConnection,
    viewer: &Viewer,
    status: Option<&str>,
    handler: &'static str,
) -> Result<ClustersResponse, DocketError> {
    let status = StatusFilter::parse(status, StatusFilter::All)?;

    let mut kept: Vec<(DocketItemRow, Vec<Ruling>)> = Vec::new();
    let mut after: Option<KeysetPosition> = None;
    loop {
        let rows = RulingsDocketRepository::items_page(
            &mut *read,
            viewer,
            Some(CONFLICT_LABEL),
            after,
            CLUSTER_BATCH,
        )
        .await
        .map_err(db_failure(handler))?;
        let exhausted = i64::try_from(rows.len()).unwrap_or(i64::MAX) < CLUSTER_BATCH;
        after = rows.last().map(cursor_of).or(after);
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let mut rulings = rulings_by_item(
            RulingsDocketRepository::rulings_for(&mut *read, viewer, &ids)
                .await
                .map_err(db_failure(handler))?,
        );
        for row in rows {
            let rs = rulings.remove(&row.id).unwrap_or_default();
            if status.admits(status_of(&row.labels, &rs)) {
                kept.push((row, rs));
            }
        }
        if exhausted {
            break;
        }
    }
    let ids: Vec<Uuid> = kept.iter().map(|(r, _)| r.id).collect();
    let dossiers = dossiers_by_item(
        RulingsDocketRepository::dossiers_for(&mut *read, viewer, &ids)
            .await
            .map_err(db_failure(handler))?,
    );

    let mut clusters: BTreeMap<String, Vec<DocketItem>> = BTreeMap::new();
    for (row, rs) in kept {
        let d = dossiers.get(&row.id);
        let item = docket_item(row, &rs, d);
        clusters.entry(cluster_key(&item)).or_default().push(item);
    }
    Ok(ClustersResponse {
        clusters: clusters
            .into_iter()
            .map(|(cluster, items)| ConflictCluster { cluster, items })
            .collect(),
    })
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
