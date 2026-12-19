//! Viewer-scoped reads behind the Rulings Docket API
//! (`epigraph-api` `routes/rulings_docket.rs`, which documents the contract).
//!
//! Three row sources, each one spliced statement on the caller's stamped
//! connection:
//!
//! * **docket items**: current claims carrying ANY of [`DOCKET_LABELS`] and
//!   not [`RULING_LABEL`], in `(created_at DESC, id DESC)` order, keyset-paged
//!   by a [`KeysetPosition`];
//! * **rulings**: current claims labelled [`RULING_LABEL`] whose
//!   `properties.ruling.item_id` names one of a set of items;
//! * **dossiers**: current claims labelled [`DOSSIER_LABEL`] whose
//!   `properties.dossier.item_id` names one of a set of items.
//!
//! Nothing here derives status, picks the current ruling or groups clusters:
//! the route does that over these rows, so one rule serves the list, the
//! detail and the cluster reads. A companion the viewer cannot read is absent
//! (the `{VISIBILITY}` predicate plus row security), never flagged as hidden.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::KeysetPosition;
use crate::visibility::Viewer;

/// The labels that make a current claim a docket item (ANY of them).
pub const DOCKET_LABELS: [&str; 3] = ["decision", "decision-needed", "graph_conflict"];

/// The label of a docket item that may belong to a conflict cluster.
pub const CONFLICT_LABEL: &str = "graph_conflict";

/// The label of a ruling claim. A claim carrying it is a record of a ruling,
/// never a docket item, whatever docket label it also carries: the rulings
/// filed before the docket existed are labelled `decision` as well, and
/// listing them would put every past ruling back on the docket as open work.
pub const RULING_LABEL: &str = "operator-ruling";

/// The label that marks a docket item's question as answered by work rather
/// than by a ruling (`resolve_backlog_item` adds it). The read derives the
/// `resolved` status from it; it does not hide the item.
pub const RESOLVED_LABEL: &str = "resolved";

/// The label of a dossier claim.
pub const DOSSIER_LABEL: &str = "ruling-dossier";

/// One docket item.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocketItemRow {
    pub id: Uuid,
    pub content: String,
    pub labels: Vec<String>,
    pub agent_id: Uuid,
    pub created_at: DateTime<Utc>,
}

/// One ruling or dossier claim: its `properties.ruling` (or
/// `properties.dossier`) object, unparsed, and the claim columns the API
/// reports. `item_id` is the lower-cased text of the object's `item_id`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocketCompanionRow {
    pub id: Uuid,
    pub item_id: String,
    pub body: serde_json::Value,
    pub agent_id: Uuid,
    pub owner_group_id: Uuid,
    pub created_at: DateTime<Utc>,
}

/// Reads for the Rulings Docket.
pub struct RulingsDocketRepository;

impl RulingsDocketRepository {
    /// Up to `limit` current docket items carrying ANY of `labels` (and not
    /// [`RULING_LABEL`]), strictly after `after` in `(created_at DESC, id
    /// DESC)` order.
    ///
    /// `labels` must be a non-empty subset of [`DOCKET_LABELS`]; the caller
    /// passes all three, or the one a `label` filter names.
    ///
    /// # Errors
    /// `DbError::InvalidData` for an empty label set or a non-positive limit;
    /// `DbError::QueryFailed` on a database failure.
    pub async fn items_page<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        labels: &[String],
        after: Option<KeysetPosition>,
        limit: i64,
    ) -> Result<Vec<DocketItemRow>, DbError> {
        if labels.is_empty() || limit < 1 {
            return Err(DbError::InvalidData {
                reason: "a docket read needs at least one label and a positive limit".to_string(),
            });
        }
        let sql = viewer.splice(
            r#"
            SELECT c.id, c.content, COALESCE(c.labels, ARRAY[]::text[]) AS labels,
                   c.agent_id, c.created_at
            FROM claims c
            WHERE c.labels && $1::text[]
              AND NOT c.labels @> ARRAY[$5::text]
              AND COALESCE(c.is_current, true)
              AND ($2::timestamptz IS NULL OR (c.created_at, c.id) < ($2::timestamptz, $3::uuid))
              /* {VISIBILITY:c} */
            ORDER BY c.created_at DESC, c.id DESC
            LIMIT $4
            "#,
            6,
        );
        let mut q = sqlx::query_as::<_, DocketItemRow>(&sql)
            .bind(labels)
            .bind(after.map(|a| a.created_at))
            .bind(after.map(|a| a.id))
            .bind(limit)
            .bind(RULING_LABEL);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The docket item `id`: `None` when it is absent, hidden from `viewer`,
    /// superseded, carries none of [`DOCKET_LABELS`], or carries
    /// [`RULING_LABEL`].
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database failure.
    pub async fn item_by_id<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        id: Uuid,
    ) -> Result<Option<DocketItemRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT c.id, c.content, COALESCE(c.labels, ARRAY[]::text[]) AS labels,
                   c.agent_id, c.created_at
            FROM claims c
            WHERE c.id = $1
              AND c.labels && $2::text[]
              AND NOT c.labels @> ARRAY[$3::text]
              AND COALESCE(c.is_current, true)
              /* {VISIBILITY:c} */
            "#,
            4,
        );
        let labels: Vec<String> = DOCKET_LABELS.iter().map(|s| (*s).to_string()).collect();
        let mut q = sqlx::query_as::<_, DocketItemRow>(&sql)
            .bind(id)
            .bind(labels)
            .bind(RULING_LABEL);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// Every current ruling claim `viewer` reads for any of `item_ids`, in no
    /// particular order (the route orders them).
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database failure.
    pub async fn rulings_for<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        item_ids: &[Uuid],
    ) -> Result<Vec<DocketCompanionRow>, DbError> {
        Self::companions_for(executor, viewer, RULING_LABEL, "ruling", item_ids).await
    }

    /// Every current dossier claim `viewer` reads for any of `item_ids`, in no
    /// particular order (the route orders them).
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database failure.
    pub async fn dossiers_for<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        item_ids: &[Uuid],
    ) -> Result<Vec<DocketCompanionRow>, DbError> {
        Self::companions_for(executor, viewer, DOSSIER_LABEL, "dossier", item_ids).await
    }

    /// The shared companion read: current, GROUP-visible claims labelled
    /// `label` whose `properties -> key -> item_id` names one of `item_ids`.
    /// `key` is one of two literals chosen above, bound as a parameter all the
    /// same.
    ///
    /// Only `visibility = 'group'` claims count: the contract files every
    /// dossier and ruling with team visibility, and `POST /api/v1/claims`
    /// lets any `claims:write` caller file a PUBLIC claim with any label and
    /// properties. Counting public companions would let such a caller mark
    /// any item `moot` (or move its dossier and cluster) for every viewer.
    async fn companions_for<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        label: &str,
        key: &str,
        item_ids: &[Uuid],
    ) -> Result<Vec<DocketCompanionRow>, DbError> {
        if item_ids.is_empty() {
            return Ok(Vec::new());
        }
        // Matched as lower-cased text: the property is a JSON string, and
        // `Uuid`'s Display is the lower-case hyphenated form.
        let ids: Vec<String> = item_ids.iter().map(Uuid::to_string).collect();
        let sql = viewer.splice(
            r#"
            SELECT c.id,
                   lower(c.properties -> $2::text ->> 'item_id') AS item_id,
                   c.properties -> $2::text AS body,
                   c.agent_id, c.owner_group_id, c.created_at
            FROM claims c
            WHERE c.labels @> ARRAY[$1::text]
              AND c.visibility = 'group'
              AND COALESCE(c.is_current, true)
              AND jsonb_typeof(c.properties -> $2::text) = 'object'
              AND lower(c.properties -> $2::text ->> 'item_id') = ANY($3::text[])
              /* {VISIBILITY:c} */
            "#,
            4,
        );
        let mut q = sqlx::query_as::<_, DocketCompanionRow>(&sql)
            .bind(label)
            .bind(key)
            .bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }
}
