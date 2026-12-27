//! Repository for analysis record operations.
//!
//! Analyses represent interpretive reasoning over evidence,
//! linked to claims via `concludes` edges and to evidence via `interpreted_by` edges.
//!
//! # An analysis's inputs
//!
//! The `evidence --interpreted_by--> analysis` edges are the record of what an
//! analysis interpreted, and the only one (`input_links_sql`, backlog
//! 93184de6). Migration 483 dropped the older array column
//! `analyses.input_evidence_ids`.

use crate::errors::DbError;
use crate::repos::claim_role::is_compound_sql;
use crate::repos::edge::{EdgeRepository, EDGE_IN_FORCE};
use crate::repos::edge_signature::EdgeSigningKey;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// An analysis to file. It has no field for its inputs: they are the
/// `interpreted_by` edges its writer creates beside it.
#[derive(Debug, Clone)]
pub struct NewAnalysis {
    pub id: Uuid,
    pub analysis_type: String,
    pub method_description: String,
    pub inference_path: String,
    pub constraints: Option<String>,
    pub coverage_context: serde_json::Value,
    pub agent_id: Uuid,
    pub properties: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Public analysis record.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AnalysisRecord {
    pub id: Uuid,
    pub analysis_type: String,
    pub method_description: String,
    pub inference_path: String,
    pub constraints: Option<String>,
    pub coverage_context: serde_json::Value,
    /// The evidence it interpreted, as far as the reader can read it: the
    /// sources of its `interpreted_by` edges in force, by first link, then by
    /// id.
    pub input_evidence_ids: Vec<Uuid>,
    pub agent_id: Uuid,
    pub properties: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct AnalysisRow {
    id: Uuid,
    analysis_type: String,
    method_description: String,
    inference_path: String,
    constraints: Option<String>,
    coverage_context: serde_json::Value,
    input_evidence_ids: Vec<Uuid>,
    agent_id: Uuid,
    properties: serde_json::Value,
    created_at: DateTime<Utc>,
}

/// Lightweight claim summary for analysis results.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClaimSummary {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct ClaimSummaryRow {
    id: Uuid,
    content: String,
    truth_value: f64,
    created_at: DateTime<Utc>,
}

/// Appended to the edge marker by every viewer-taking read of an analysis's
/// inputs: the viewer reads the evidence row too. The link and the row carry
/// their own tenancy, so neither answers for the other.
const INPUT_READABLE: &str = "AND EXISTS (SELECT 1 FROM evidence ev \
     WHERE ev.id = ie.source_id /* {VISIBILITY:ev} */)";

/// The inputs of `analysis` (a column or a bind): the source of every
/// `evidence --interpreted_by--> analysis` edge in force ([`EDGE_IN_FORCE`]: a
/// link that ends later still counts), once each (backlog 6e68279f).
///
/// ORDER: by when the input was first linked, then by evidence id. Every link
/// filed in one transaction carries that transaction's time, so the inputs of
/// one request come back by id, not in the order the request listed them.
///
/// `edge_filter` is appended to the `WHERE`: a viewer-taking read passes the
/// `/* {EDGE_VISIBILITY:ie} */` marker and [`INPUT_READABLE`]; a viewer-less
/// read passes `""` and the connection's own row security decides.
fn input_links_sql(analysis: &str, edge_filter: &str) -> String {
    let in_force = EDGE_IN_FORCE.replace("e.", "ie.");
    format!(
        "SELECT ie.source_id FROM edges ie \
          WHERE ie.target_id = {analysis} \
            AND ie.target_type = 'analysis' \
            AND ie.source_type = 'evidence' \
            AND ie.relationship = 'interpreted_by' \
            AND {in_force} \
            {edge_filter} \
          GROUP BY ie.source_id \
          ORDER BY min(ie.created_at), ie.source_id"
    )
}

/// The `input_evidence_ids` projection of an analysis aliased `a`.
fn inputs_sql(edge_filter: &str) -> String {
    format!(
        "ARRAY({}) AS input_evidence_ids",
        input_links_sql("a.id", edge_filter)
    )
}

fn from_row(row: AnalysisRow) -> AnalysisRecord {
    AnalysisRecord {
        id: row.id,
        analysis_type: row.analysis_type,
        method_description: row.method_description,
        inference_path: row.inference_path,
        constraints: row.constraints,
        coverage_context: row.coverage_context,
        input_evidence_ids: row.input_evidence_ids,
        agent_id: row.agent_id,
        properties: row.properties,
        created_at: row.created_at,
    }
}

pub struct AnalysisRepository;

impl AnalysisRepository {
    /// Insert a single analysis record. Generic over the executor so the
    /// experiment loop files it on the transaction that also writes its edges.
    ///
    /// `concluded_claim_ids` are the claims it concludes on. They decide who
    /// reads the row (migration 472): the database derives its tenancy from
    /// them at INSERT, and a `concludes` edge written afterwards changes
    /// nothing. With none, the analysis is readable to the writer's own group
    /// only.
    ///
    /// # Errors
    /// `DbError` if the statement fails: a conclusion that names no claim, or
    /// a session that does not write the group the conclusions give the row.
    pub async fn insert<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        analysis: &NewAnalysis,
        concluded_claim_ids: &[Uuid],
    ) -> Result<Uuid, DbError> {
        sqlx::query(
            "INSERT INTO analyses (id, analysis_type, method_description, inference_path, \
             constraints, coverage_context, agent_id, properties, created_at, \
             concluded_claim_ids) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(analysis.id)
        .bind(&analysis.analysis_type)
        .bind(&analysis.method_description)
        .bind(&analysis.inference_path)
        .bind(analysis.constraints.as_deref())
        .bind(&analysis.coverage_context)
        .bind(analysis.agent_id)
        .bind(&analysis.properties)
        .bind(analysis.created_at)
        .bind(concluded_claim_ids)
        .execute(executor)
        .await?;
        Ok(analysis.id)
    }

    /// Retrieve an analysis by ID. Its inputs are its `interpreted_by` edges,
    /// read under the connection's own row security.
    pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<AnalysisRecord>, DbError> {
        let sql = format!(
            "SELECT a.id, a.analysis_type, a.method_description, a.inference_path, \
             a.constraints, a.coverage_context, {}, a.agent_id, \
             a.properties, a.created_at \
             FROM analyses a WHERE a.id = $1",
            inputs_sql("")
        );
        let row: Option<AnalysisRow> = sqlx::query_as(&sql).bind(id).fetch_optional(pool).await?;
        Ok(row.map(from_row))
    }

    /// The analysis `id` as `viewer` reads it (whoever reads its conclusions,
    /// migration 472), with the inputs the viewer can see; `None` when no
    /// analysis has this id and when the viewer cannot read the one that does.
    ///
    /// # Errors
    /// `DbError` if the query fails.
    pub async fn get_visible<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<AnalysisRecord>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT a.id, a.analysis_type, a.method_description, a.inference_path, \
                 a.constraints, a.coverage_context, {}, a.agent_id, \
                 a.properties, a.created_at \
                 FROM analyses a WHERE a.id = $1 /* {{VISIBILITY:a}} */",
                inputs_sql(&format!("/* {{EDGE_VISIBILITY:ie}} */ {INPUT_READABLE}"))
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, AnalysisRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?.map(from_row))
    }

    /// Find all analyses that produced a given claim (via `concludes` edges).
    /// Each one's inputs are those the viewer can read.
    pub async fn get_for_claim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Vec<AnalysisRecord>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT a.id, a.analysis_type, a.method_description, a.inference_path, \
                 a.constraints, a.coverage_context, {}, a.agent_id, \
                 a.properties, a.created_at \
                 FROM analyses a \
                 JOIN edges e ON e.source_id = a.id \
                 WHERE e.target_id = $1 \
                   AND e.relationship = 'concludes' \
                   AND e.source_type = 'analysis' \
                   AND e.target_type = 'claim' \
                   /* {{EDGE_VISIBILITY:e}} */ \
                 ORDER BY a.created_at DESC",
                inputs_sql(&format!("/* {{EDGE_VISIBILITY:ie}} */ {INPUT_READABLE}"))
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, AnalysisRow>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<AnalysisRow> = q.fetch_all(executor).await?;
        Ok(rows.into_iter().map(from_row).collect())
    }

    /// The evidence an analysis interpreted: the source of every
    /// `interpreted_by` edge in force onto it, where `viewer` can read both the
    /// edge and the evidence, once each, by first link, then by id.
    pub async fn visible_input_ids<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        analysis_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            &input_links_sql(
                "$1",
                &format!("/* {{EDGE_VISIBILITY:ie}} */ {INPUT_READABLE}"),
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(analysis_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Find all claims produced by an analysis (via `concludes` edges in force).
    pub async fn get_claims_for_analysis<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        analysis_id: Uuid,
    ) -> Result<Vec<ClaimSummary>, DbError> {
        // Role-aware (backlog fe1cdcdf): a compound's cached `truth_value` is
        // a fold of its own BBAs, not a belief, so the order ranks
        // non-compounds by it and lists every compound after them, by `id`.
        let compound = is_compound_sql("c");
        let sql = viewer.splice(
            &format!(
                "SELECT c.id, c.content, c.truth_value, c.created_at \
                 FROM claims c \
                 JOIN edges e ON e.target_id = c.id \
                 WHERE e.source_id = $1 \
                   AND e.relationship = 'concludes' \
                   AND e.source_type = 'analysis' \
                   AND e.target_type = 'claim' \
                   AND (e.valid_to IS NULL OR e.valid_to > now()) \
                   /* {{VISIBILITY:c}} */ /* {{EDGE_VISIBILITY:e}} */ \
                 ORDER BY {compound}, \
                          CASE WHEN {compound} THEN NULL ELSE c.truth_value END DESC, \
                          c.id"
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, ClaimSummaryRow>(&sql).bind(analysis_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<ClaimSummaryRow> = q.fetch_all(executor).await?;
        Ok(rows
            .into_iter()
            .map(|r| ClaimSummary {
                id: r.id,
                content: r.content,
                truth_value: r.truth_value,
                created_at: r.created_at,
            })
            .collect())
    }

    /// Insert an analysis and all its `concludes` and `interpreted_by` edges
    /// on `conn`, the caller's open transaction stamped from its viewer: the
    /// caller commits, so nothing of the bundle is kept unless all of it is.
    ///
    /// `claim_ids` are the analysis's conclusions, which decide who reads it
    /// ([`Self::insert`]).
    ///
    /// Every edge is attested at INSERT by `key` (backlog `dae795f8`): the
    /// request transport's own key (the API's), never the
    /// analysis' agent; unsigned with `key = None`. No unique index of `edges`
    /// covers these two relationships (migrations 091, 175), so the old
    /// `ON CONFLICT DO NOTHING` could not fire and is not carried over.
    ///
    /// # Errors
    /// `DbError` if a statement fails ([`Self::insert`]); `DbError::InvalidData`
    /// if a stored edge cannot be attested.
    pub async fn persist_bundle(
        conn: &mut PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        analysis: &NewAnalysis,
        claim_ids: &[Uuid],
        evidence_ids: &[Uuid],
    ) -> Result<Uuid, DbError> {
        Self::insert(&mut *conn, analysis, claim_ids).await?;

        for &claim_id in claim_ids {
            EdgeRepository::create_signed_conn(
                &mut *conn,
                key,
                analysis.id,
                "analysis",
                claim_id,
                "claim",
                "concludes",
                None,
                None,
                None,
            )
            .await?;
        }

        for &evidence_id in evidence_ids {
            EdgeRepository::create_signed_conn(
                &mut *conn,
                key,
                evidence_id,
                "evidence",
                analysis.id,
                "analysis",
                "interpreted_by",
                None,
                None,
                None,
            )
            .await?;
        }

        Ok(analysis.id)
    }
}
