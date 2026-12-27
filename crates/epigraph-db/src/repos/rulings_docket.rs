//! Viewer-scoped reads behind the Rulings Docket API
//! (`epigraph-api` `routes/rulings_docket.rs`, which documents the contract).
//!
//! Three row sources, each one spliced statement on the caller's stamped
//! connection:
//!
//! * **docket items**: current claims that pass [`item_predicate`] (the ONE
//!   definition of a docket item, which the list, the item read and the
//!   record gate all run), in `(created_at DESC, id DESC)` order, keyset-paged
//!   by a [`KeysetPosition`];
//! * **rulings**: current claims labelled [`RULING_LABEL`] whose
//!   `properties.ruling.item_id` names one of a set of items;
//! * **dossiers**: current claims labelled [`DOSSIER_LABEL`] whose
//!   `properties.dossier.item_id` names one of a set of items.
//!
//! # What a docket item is (operator ruling on backlog 5ac26a10, part c)
//!
//! A current, committed claim the viewer reads is a docket item iff it is NOT labelled
//! [`RULING_LABEL`], is NOT labelled [`DECISION_RECORD_LABEL`], and ANY of:
//!
//! 1. it carries [`DOCKET_LABEL`];
//! 2. it carries BOTH `decision` and [`BACKLOG_LABEL`];
//! 3. it carries `decision-needed` or [`CONFLICT_LABEL`];
//! 4. it has a dossier: a companion (see below) labelled [`DOSSIER_LABEL`]
//!    whose `properties.dossier.item_id` names it;
//! 5. it has a ruling: a companion labelled [`RULING_LABEL`] whose
//!    `properties.ruling.item_id` names it (so ruled history stays listed).
//!
//! A claim labelled `decision` alone is a RECORD of a decision already taken,
//! not a question, until a dossier or a ruling puts it on the docket. Terms 4
//! and 5 count exactly the companions [`RulingsDocketRepository::rulings_for`]
//! and [`RulingsDocketRepository::dossiers_for`] read: current, committed,
//! group visibility, and readable by the viewer. A viewer who cannot read an
//! item's only dossier therefore does not see a `decision`-only item.
//!
//! The predicate starts with a GIN-usable prefilter, `labels &&` [`DOCKET_LABELS`]
//! plus [`DOCKET_LABEL`], so the read never walks every claim. Under it, terms
//! 4 and 5 only decide `decision`-only claims. That loses nothing: a dossier
//! or a ruling is only ever written on a claim that passes the record gate,
//! which needs one of those labels.
//!
//! # What waits for review is not on the docket
//!
//! The item and both companions must be `committed` (migration 417). A ruling
//! or a dossier that waits for review, or was rejected, decides nothing about
//! its item: the item keeps the status it has without it. A question that waits
//! is listed once it is committed. Until then all three are in the review
//! queue (`CandidateStateRepository::list_queue`), and any reader that returns
//! the claim itself marks it.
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

/// The question labels: a list's `label` filter takes one of them, and a
/// dossier may be filed on a current claim carrying any of them. They no
/// longer make a claim a docket item on their own: `decision` needs
/// [`BACKLOG_LABEL`] too, or a dossier or a ruling (see the module doc and
/// [`item_predicate`]).
pub const DOCKET_LABELS: [&str; 3] = ["decision", "decision-needed", "graph_conflict"];

/// The label that puts a claim on the docket by itself (term 1).
pub const DOCKET_LABEL: &str = "docket";

/// With `decision`, the label that makes an open decision a docket item
/// (term 2): an open backlog decision, not a record of one already taken.
pub const BACKLOG_LABEL: &str = "backlog";

/// The label of a decision RECORD: a claim carrying it is never a docket
/// item, whatever else it carries.
pub const DECISION_RECORD_LABEL: &str = "decision-record";

/// The label of a docket item that may belong to a conflict cluster.
pub const CONFLICT_LABEL: &str = "graph_conflict";

/// The label of a ruling claim. A claim carrying it is a record of a ruling,
/// never a docket item, whatever docket label it also carries: the rulings
/// filed before the docket existed are labelled `decision` as well, and
/// listing them would put every past ruling back on the docket as open work.
/// A current group-visibility claim carrying it whose `properties.ruling`
/// names an item is that item's ruling, and keeps the item on the docket.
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

/// The docket-item predicate over the claim alias `c`, with its two
/// companion subqueries (`d`, `r`): the ONE definition of a docket item (see
/// the module doc). It carries the companions' `{VISIBILITY}` markers; the
/// caller's statement carries the `c` marker itself, so every function that
/// splices names its own read's visibility (`visibility_lint`). Every marker
/// in a statement splices to the same bind, so the caller binds the viewer's
/// groups once.
///
/// The companion subqueries copy [`RulingsDocketRepository::rulings_for`]'s
/// filter exactly (label, `visibility = 'group'`, current, committed, an
/// object body, the lower-cased `item_id` text): a PUBLIC claim shaped like a ruling must
/// not put a record on the docket for every viewer, and a dossier filed with
/// an upper-case item id still counts.
#[must_use]
pub fn item_predicate() -> String {
    let [decision, needed, conflict] = DOCKET_LABELS;
    format!(
        r#"c.labels && ARRAY['{DOCKET_LABEL}', '{decision}', '{needed}', '{conflict}']::text[]
              AND NOT c.labels && ARRAY['{RULING_LABEL}', '{DECISION_RECORD_LABEL}']::text[]
              AND COALESCE(c.is_current, true)
              AND c.candidate_state = 'committed'
              AND (c.labels && ARRAY['{DOCKET_LABEL}', '{needed}', '{conflict}']::text[]
                   OR c.labels @> ARRAY['{decision}', '{BACKLOG_LABEL}']::text[]
                   OR EXISTS (
                       SELECT 1 FROM claims d
                       WHERE d.labels @> ARRAY['{DOSSIER_LABEL}']::text[]
                         AND d.visibility = 'group'
                         AND COALESCE(d.is_current, true)
                         AND d.candidate_state = 'committed'
                         AND jsonb_typeof(d.properties -> 'dossier') = 'object'
                         AND lower(d.properties -> 'dossier' ->> 'item_id') = c.id::text
                         /* {{VISIBILITY:d}} */)
                   OR EXISTS (
                       SELECT 1 FROM claims r
                       WHERE r.labels @> ARRAY['{RULING_LABEL}']::text[]
                         AND r.visibility = 'group'
                         AND COALESCE(r.is_current, true)
                         AND r.candidate_state = 'committed'
                         AND jsonb_typeof(r.properties -> 'ruling') = 'object'
                         AND lower(r.properties -> 'ruling' ->> 'item_id') = c.id::text
                         /* {{VISIBILITY:r}} */))"#
    )
}

/// Reads for the Rulings Docket.
pub struct RulingsDocketRepository;

impl RulingsDocketRepository {
    /// Up to `limit` docket items ([`item_predicate`]), strictly after
    /// `after` in `(created_at DESC, id DESC)` order. `label`, when given,
    /// narrows them to the items that also carry it (the list's `label`
    /// filter, one of [`DOCKET_LABELS`]; the caller validates it).
    ///
    /// # Errors
    /// `DbError::InvalidData` for a non-positive limit;
    /// `DbError::QueryFailed` on a database failure.
    pub async fn items_page<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        label: Option<&str>,
        after: Option<KeysetPosition>,
        limit: i64,
    ) -> Result<Vec<DocketItemRow>, DbError> {
        if limit < 1 {
            return Err(DbError::InvalidData {
                reason: "a docket read needs a positive limit".to_string(),
            });
        }
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT c.id, c.content, COALESCE(c.labels, ARRAY[]::text[]) AS labels,
                   c.agent_id, c.created_at
            FROM claims c
            WHERE {predicate}
              AND ($1::text IS NULL OR c.labels @> ARRAY[$1::text])
              AND ($2::timestamptz IS NULL OR (c.created_at, c.id) < ($2::timestamptz, $3::uuid))
              /* {{VISIBILITY:c}} */
            ORDER BY c.created_at DESC, c.id DESC
            LIMIT $4
            "#,
                predicate = item_predicate()
            ),
            5,
        );
        let mut q = sqlx::query_as::<_, DocketItemRow>(&sql)
            .bind(label)
            .bind(after.map(|a| a.created_at))
            .bind(after.map(|a| a.id))
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The docket item `id`: `None` when it is absent, hidden from `viewer`,
    /// superseded, not committed, or not a docket item ([`item_predicate`]).
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database failure.
    pub async fn item_by_id<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        id: Uuid,
    ) -> Result<Option<DocketItemRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT c.id, c.content, COALESCE(c.labels, ARRAY[]::text[]) AS labels,
                   c.agent_id, c.created_at
            FROM claims c
            WHERE c.id = $1
              AND {predicate}
              /* {{VISIBILITY:c}} */
            "#,
                predicate = item_predicate()
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, DocketItemRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// Every current, committed ruling claim `viewer` reads for any of `item_ids`, in no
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

    /// Every current, committed dossier claim `viewer` reads for any of `item_ids`, in no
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

    /// The shared companion read: current, committed, GROUP-visible claims labelled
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
              AND c.candidate_state = 'committed'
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
