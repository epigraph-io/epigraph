//! Repository for experimental method operations.
//!
//! Methods represent measurement/analysis techniques with capabilities,
//! linked to source claims and analyses.

use crate::errors::DbError;
use sqlx::PgPool;
use uuid::Uuid;

/// Input record for inserting a method.
#[derive(Debug, Clone)]
pub struct MethodRecord {
    pub name: String,
    pub canonical_name: String,
    pub technique_type: String,
    pub measures: Option<String>,
    pub resolution: Option<String>,
    pub sensitivity: Option<String>,
    pub limitations: Vec<String>,
    pub required_equipment: Vec<String>,
    pub typical_conditions: Option<serde_json::Value>,
    pub source_claim_ids: Vec<Uuid>,
    pub properties: serde_json::Value,
    pub embedding: Option<Vec<f32>>,
}

/// Search result for methods (includes similarity score).
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodSearchResult {
    pub id: Uuid,
    pub name: String,
    pub canonical_name: String,
    pub technique_type: String,
    pub measures: Option<String>,
    pub resolution: Option<String>,
    pub sensitivity: Option<String>,
    pub limitations: Vec<String>,
    pub required_equipment: Vec<String>,
    pub typical_conditions: Option<serde_json::Value>,
    pub source_claim_ids: Vec<Uuid>,
    pub properties: serde_json::Value,
    pub similarity: f64,
}

/// A method capability with specificity and evidence count.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodCapability {
    pub capability: String,
    pub specificity: i16,
    pub evidence_count: i32,
}

/// A method that enables a specific capability.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodForCapability {
    pub method_id: Uuid,
    pub name: String,
    pub canonical_name: String,
    pub technique_type: String,
    pub capability: String,
    pub specificity: i16,
    pub evidence_count: i32,
}

/// Evidence strength summary for a method.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodEvidenceStrength {
    pub avg_belief: f64,
    pub claim_count: i64,
    pub source_count: i64,
}

/// A source paper for a method.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodSourcePaper {
    pub paper_id: Uuid,
    pub doi: Option<String>,
    pub title: Option<String>,
    pub pub_year: Option<i32>,
    pub source_type: Option<String>,
}

/// A usage example for a method from analyses.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodUsageExample {
    pub analysis_id: Uuid,
    pub role: String,
    pub conditions_used: Option<serde_json::Value>,
    pub analysis_type: String,
    pub method_description: Option<String>,
    pub paper_doi: Option<String>,
    pub paper_title: Option<String>,
}

/// Failure modes and limitations for a method.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodFailureModes {
    pub limitations: Vec<String>,
    pub contradictions: Vec<String>,
}

// ── Internal row types ──

#[derive(sqlx::FromRow)]
struct MethodSearchRow {
    id: Uuid,
    name: String,
    canonical_name: String,
    technique_type: String,
    measures: Option<String>,
    resolution: Option<String>,
    sensitivity: Option<String>,
    limitations: Option<Vec<String>>,
    required_equipment: Option<Vec<String>>,
    typical_conditions: Option<serde_json::Value>,
    source_claim_ids: Option<Vec<Uuid>>,
    properties: serde_json::Value,
    similarity: f64,
}

#[derive(sqlx::FromRow)]
struct MethodDetailRow {
    id: Uuid,
    name: String,
    canonical_name: String,
    technique_type: String,
    measures: Option<String>,
    resolution: Option<String>,
    sensitivity: Option<String>,
    limitations: Option<Vec<String>>,
    required_equipment: Option<Vec<String>>,
    typical_conditions: Option<serde_json::Value>,
    source_claim_ids: Option<Vec<Uuid>>,
    properties: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct MethodCapabilityRow {
    #[allow(dead_code)]
    method_id: Uuid,
    capability: String,
    specificity: i16,
    evidence_count: i32,
}

#[derive(sqlx::FromRow)]
struct MethodForCapabilityRow {
    id: Uuid,
    name: String,
    canonical_name: String,
    technique_type: String,
    capability: String,
    specificity: i16,
    evidence_count: i32,
}

#[derive(sqlx::FromRow)]
struct MethodEvidenceStrengthRow {
    avg_belief: Option<f64>,
    claim_count: i64,
    source_count: i64,
}

#[derive(sqlx::FromRow)]
struct MethodSourcePaperRow {
    id: Uuid,
    doi: Option<String>,
    title: Option<String>,
    pub_year: Option<i32>,
    source_type: Option<String>,
}

#[derive(sqlx::FromRow)]
struct MethodUsageRow {
    analysis_id: Uuid,
    role: String,
    conditions_used: Option<serde_json::Value>,
    analysis_type: String,
    method_description: Option<String>,
    paper_doi: Option<String>,
    paper_title: Option<String>,
}

pub struct MethodRepository;

impl MethodRepository {
    /// Insert a new method, optionally with embedding.
    pub async fn insert<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        method: &MethodRecord,
    ) -> Result<Uuid, DbError> {
        let embedding_str = method
            .embedding
            .as_ref()
            .map(|emb| crate::pgvector_literal(emb));

        let id: Uuid = if let Some(ref emb_str) = embedding_str {
            sqlx::query_scalar(
                "INSERT INTO methods (name, canonical_name, technique_type, measures, resolution, \
                 sensitivity, limitations, required_equipment, typical_conditions, source_claim_ids, \
                 properties, embedding) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::vector) \
                 RETURNING id",
            )
            .bind(&method.name)
            .bind(&method.canonical_name)
            .bind(&method.technique_type)
            .bind(&method.measures)
            .bind(&method.resolution)
            .bind(&method.sensitivity)
            .bind(&method.limitations)
            .bind(&method.required_equipment)
            .bind(&method.typical_conditions)
            .bind(&method.source_claim_ids)
            .bind(&method.properties)
            .bind(emb_str)
            .fetch_one(executor)
            .await?
        } else {
            sqlx::query_scalar(
                "INSERT INTO methods (name, canonical_name, technique_type, measures, resolution, \
                 sensitivity, limitations, required_equipment, typical_conditions, source_claim_ids, \
                 properties) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 RETURNING id",
            )
            .bind(&method.name)
            .bind(&method.canonical_name)
            .bind(&method.technique_type)
            .bind(&method.measures)
            .bind(&method.resolution)
            .bind(&method.sensitivity)
            .bind(&method.limitations)
            .bind(&method.required_equipment)
            .bind(&method.typical_conditions)
            .bind(&method.source_claim_ids)
            .bind(&method.properties)
            .fetch_one(executor)
            .await?
        };

        Ok(id)
    }

    /// Link a method to a capability (upsert).
    pub async fn link_capability<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        method_id: Uuid,
        capability: &str,
        specificity: i16,
        evidence_count: i32,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO method_capabilities (method_id, capability, specificity, evidence_count) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (method_id, capability) DO UPDATE SET \
                 evidence_count = method_capabilities.evidence_count + $4",
        )
        .bind(method_id)
        .bind(capability)
        .bind(specificity)
        .bind(evidence_count)
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Semantic search for methods by embedding.
    pub async fn find_by_embedding<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        query_embedding: &[f32],
        technique_type: Option<&str>,
        limit: i64,
    ) -> Result<Vec<MethodSearchResult>, DbError> {
        let vec_str = crate::pgvector_literal(query_embedding);

        let rows: Vec<MethodSearchRow> = if let Some(tt) = technique_type {
            sqlx::query_as(
                "WITH query_vec AS (SELECT $1::vector AS vec) \
                 SELECT m.id, m.name, m.canonical_name, m.technique_type, m.measures, \
                        m.resolution, m.sensitivity, m.limitations, m.required_equipment, \
                        m.typical_conditions, m.source_claim_ids, m.properties, \
                        1 - (m.embedding <=> q.vec) AS similarity \
                 FROM methods m, query_vec q \
                 WHERE m.embedding IS NOT NULL AND vector_norm(m.embedding) > 0 \
                   AND m.technique_type = $2 \
                 ORDER BY m.embedding <=> q.vec \
                 LIMIT $3",
            )
            .bind(&vec_str)
            .bind(tt)
            .bind(limit)
            .fetch_all(executor)
            .await?
        } else {
            sqlx::query_as(
                "WITH query_vec AS (SELECT $1::vector AS vec) \
                 SELECT m.id, m.name, m.canonical_name, m.technique_type, m.measures, \
                        m.resolution, m.sensitivity, m.limitations, m.required_equipment, \
                        m.typical_conditions, m.source_claim_ids, m.properties, \
                        1 - (m.embedding <=> q.vec) AS similarity \
                 FROM methods m, query_vec q \
                 WHERE m.embedding IS NOT NULL AND vector_norm(m.embedding) > 0 \
                 ORDER BY m.embedding <=> q.vec \
                 LIMIT $2",
            )
            .bind(&vec_str)
            .bind(limit)
            .fetch_all(executor)
            .await?
        };

        Ok(rows.into_iter().map(search_result_from_row).collect())
    }

    /// Get method by ID.
    ///
    /// # Executor, and why this one takes no `Viewer`
    ///
    /// Generic over [`sqlx::PgExecutor`] so a caller that has already acquired a
    /// viewer-stamped connection can run this statement on it rather than
    /// reaching for the raw pool. PR-29 widened it for
    /// `routes/methods.rs::get_method`; `&PgPool` still satisfies the bound, so
    /// every pre-existing caller compiles unchanged.
    ///
    /// It takes no `&Viewer` because `methods` carries no tenancy to filter on —
    /// see the `EXECUTOR_WITHOUT_VIEWER` entry in
    /// `epigraph-db/tests/visibility_lint.rs`, which records the measurement.
    pub async fn get<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<MethodSearchResult>, DbError> {
        let row: Option<MethodDetailRow> = sqlx::query_as(
            "SELECT id, name, canonical_name, technique_type, measures, resolution, \
             sensitivity, limitations, required_equipment, typical_conditions, \
             source_claim_ids, properties \
             FROM methods WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(executor)
        .await?;

        Ok(row.map(|r| MethodSearchResult {
            id: r.id,
            name: r.name,
            canonical_name: r.canonical_name,
            technique_type: r.technique_type,
            measures: r.measures,
            resolution: r.resolution,
            sensitivity: r.sensitivity,
            limitations: r.limitations.unwrap_or_default(),
            required_equipment: r.required_equipment.unwrap_or_default(),
            typical_conditions: r.typical_conditions,
            source_claim_ids: r.source_claim_ids.unwrap_or_default(),
            properties: r.properties,
            similarity: 1.0,
        }))
    }

    /// Get capabilities for a method.
    pub async fn get_capabilities<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        method_id: Uuid,
    ) -> Result<Vec<MethodCapability>, DbError> {
        let rows: Vec<MethodCapabilityRow> = sqlx::query_as(
            "SELECT method_id, capability, specificity, evidence_count \
             FROM method_capabilities WHERE method_id = $1 \
             ORDER BY evidence_count DESC",
        )
        .bind(method_id)
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| MethodCapability {
                capability: r.capability,
                specificity: r.specificity,
                evidence_count: r.evidence_count,
            })
            .collect())
    }

    /// Find methods that enable a specific capability (pattern match).
    ///
    /// # Executor, and why this one takes no `Viewer`
    ///
    /// Generic over [`sqlx::PgExecutor`] so `routes/experiments.rs::method_gap_analysis`
    /// can run it on the same viewer-stamped connection as the two
    /// tenancy-carrying reads it interleaves with. Conversion shard 6 widened the
    /// executor ONLY; the SQL, its bind and the projected row shape are unchanged.
    ///
    /// It takes no `Viewer` because neither relation in its FROM has anything for
    /// one to filter — see this function's row in
    /// `epigraph-db/tests/visibility_lint.rs::EXECUTOR_WITHOUT_VIEWER`.
    ///
    /// # Matching and limit
    ///
    /// `capability` is matched as a case-insensitive LITERAL substring of
    /// `method_capabilities.capability`: `\`, `%` and `_` in it are escaped,
    /// so they match themselves and are not `ILIKE` wildcards. At most `limit`
    /// rows are returned, the highest `evidence_count` first (ties by method
    /// id, so the cut is deterministic). A caller that wants to know whether
    /// the cut removed anything asks for one more row than it keeps.
    pub async fn get_methods_for_capability<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        capability: &str,
        limit: i64,
    ) -> Result<Vec<MethodForCapability>, DbError> {
        let like = format!("%{}%", escape_like(capability));
        let rows: Vec<MethodForCapabilityRow> = sqlx::query_as(
            "SELECT m.id, m.name, m.canonical_name, m.technique_type, \
                    mc.capability, mc.specificity, mc.evidence_count \
             FROM methods m \
             JOIN method_capabilities mc ON mc.method_id = m.id \
             WHERE mc.capability ILIKE $1 ESCAPE '\\' \
             ORDER BY mc.evidence_count DESC, m.id \
             LIMIT $2",
        )
        .bind(&like)
        .bind(limit.max(0))
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| MethodForCapability {
                method_id: r.id,
                name: r.name,
                canonical_name: r.canonical_name,
                technique_type: r.technique_type,
                capability: r.capability,
                specificity: r.specificity,
                evidence_count: r.evidence_count,
            })
            .collect())
    }

    /// Get average DS belief strength for claims linked to a method.
    pub async fn get_evidence_strength<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        method_id: Uuid,
    ) -> Result<MethodEvidenceStrength, DbError> {
        Self::evidence_strength(executor, viewer, method_id, false, None).await
    }

    /// [`Self::get_evidence_strength`] over the rows a whole audience may
    /// read, for text stored where that audience reads it: public ones and,
    /// with `Some(group)`, that group's. It narrows what `viewer` admits, as
    /// [`crate::ClaimRepository::grounded_neighborhood`] does.
    pub async fn evidence_strength_for_audience<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        method_id: Uuid,
        audience: Option<Uuid>,
    ) -> Result<MethodEvidenceStrength, DbError> {
        Self::evidence_strength(executor, viewer, method_id, true, audience).await
    }

    /// `narrowed` applies `audience`; without it `viewer` alone decides.
    async fn evidence_strength<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        method_id: Uuid,
        narrowed: bool,
        audience: Option<Uuid>,
    ) -> Result<MethodEvidenceStrength, DbError> {
        // Committed claims only: one that waits for review is no evidence yet.
        // One row per CLAIM, then the papers counted on their own. Joining the
        // asserting edges onto the claims and aggregating the product counted
        // and averaged each claim once per asserting row (backlog 11402482):
        // a claim two papers assert, or one paper two ingest principals each
        // hold a marked row of (`crate::ingest_written`), weighed twice.
        //
        // `method_claims` carries the claims predicate; `source_count` is a
        // scalar subquery so a claim with no visible asserting paper still
        // counts toward `claim_count` and `avg_belief` (what the earlier LEFT
        // JOIN, with its edge marker in the ON, preserved).
        let sql = viewer.splice(
            "WITH method_claims AS ( \
                 SELECT DISTINCT c.id, COALESCE(c.pignistic_prob, c.truth_value) AS belief \
                 FROM methods m \
                 CROSS JOIN LATERAL unnest(m.source_claim_ids) AS scid \
                 JOIN claims c ON c.id = scid \
                 WHERE m.id = $1 AND c.candidate_state = 'committed' /* {VISIBILITY:c} */ \
                   AND (NOT $2 OR c.visibility = 'public' OR c.owner_group_id = $3) \
             ) \
             SELECT \
                 AVG(mc.belief) AS avg_belief, \
                 COUNT(*) AS claim_count, \
                 (SELECT COUNT(DISTINCT e.source_id) \
                    FROM edges e JOIN method_claims ec ON ec.id = e.target_id \
                   WHERE e.source_type = 'paper' AND e.relationship = 'asserts' \
                     AND (e.valid_to IS NULL OR e.valid_to > now()) \
                     /* {EDGE_VISIBILITY:e} */ \
                     AND (NOT $2 OR e.visibility = 'public' \
                          OR (e.owner_group_id = $3 \
                              AND (e.co_owner_group_id IS NULL \
                                   OR e.co_owner_group_id = $3)))) AS source_count \
             FROM method_claims mc",
            4,
        );
        let mut q = sqlx::query_as::<_, MethodEvidenceStrengthRow>(&sql)
            .bind(method_id)
            .bind(narrowed)
            .bind(audience);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row: Option<MethodEvidenceStrengthRow> = q.fetch_optional(executor).await?;

        Ok(row.map_or(
            MethodEvidenceStrength {
                avg_belief: 0.0,
                claim_count: 0,
                source_count: 0,
            },
            |r| MethodEvidenceStrength {
                avg_belief: r.avg_belief.unwrap_or(0.0),
                claim_count: r.claim_count,
                source_count: r.source_count,
            },
        ))
    }

    /// Get source papers for a method: the papers that `asserts` one of the
    /// method's source claims, through edges `viewer` may read.
    ///
    /// `pub_year` and `source_type` are always `None`. This statement used to
    /// read `p.properties->>'year'` when no migration declared
    /// `papers.properties`, so on a database migrated from empty it failed
    /// with `42703` whenever a method matched; the method gap analysis, its
    /// only caller, answered 500 for every capability some method covers. That
    /// was invisible while the route could not take a capability at all
    /// (backlog 97381982). Migration 355 now declares `properties` (`jsonb NOT
    /// NULL DEFAULT '{}'`, with `abstract_text`, as a deployed database carries
    /// them; backlog 158b7ce4), but no writer in this repository fills a year
    /// into it and this read still does not use it. A deployed database's
    /// rows may hold keys written elsewhere; measure them before wiring
    /// `pub_year` to `properties`. The fields stay, as `None`, so the response
    /// shape does not change.
    pub async fn get_source_papers<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        method_id: Uuid,
    ) -> Result<Vec<MethodSourcePaper>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT p.id, p.doi, p.title, \
                    NULL::int AS pub_year, \
                    NULL::text AS source_type \
             FROM methods m \
             CROSS JOIN LATERAL unnest(m.source_claim_ids) AS scid \
             JOIN edges e ON e.target_id = scid AND e.source_type = 'paper' AND e.relationship = 'asserts' \
             JOIN papers p ON p.id = e.source_id \
             WHERE m.id = $1 AND (e.valid_to IS NULL OR e.valid_to > now()) \
               /* {EDGE_VISIBILITY:e} */ \
             ORDER BY p.doi",
            2,
        );
        let mut q = sqlx::query_as::<_, MethodSourcePaperRow>(&sql).bind(method_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<MethodSourcePaperRow> = q.fetch_all(executor).await?;

        Ok(rows
            .into_iter()
            .map(|r| MethodSourcePaper {
                paper_id: r.id,
                doi: r.doi,
                title: r.title,
                pub_year: r.pub_year,
                source_type: r.source_type,
            })
            .collect())
    }

    /// Get usage examples for a method from analyses.
    pub async fn get_usage_examples<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        method_id: Uuid,
        limit: i64,
    ) -> Result<Vec<MethodUsageExample>, DbError> {
        // LEFT JOIN: the marker belongs in the ON clause. See
        // `get_evidence_strength` for why.
        let sql = viewer.splice(
            "SELECT am.analysis_id, am.role, am.conditions_used, \
                    a.analysis_type, a.method_description, \
                    p.doi AS paper_doi, p.title AS paper_title \
             FROM analysis_methods am \
             JOIN analyses a ON a.id = am.analysis_id \
             LEFT JOIN edges e ON e.target_id = am.analysis_id AND e.source_type = 'paper' \
                 AND (e.valid_to IS NULL OR e.valid_to > now()) \
                 /* {EDGE_VISIBILITY:e} */ \
             LEFT JOIN papers p ON p.id = e.source_id \
             WHERE am.method_id = $1 \
             ORDER BY a.created_at DESC \
             LIMIT $2",
            3,
        );
        let mut q = sqlx::query_as::<_, MethodUsageRow>(&sql)
            .bind(method_id)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<MethodUsageRow> = q.fetch_all(executor).await?;

        Ok(rows
            .into_iter()
            .map(|r| MethodUsageExample {
                analysis_id: r.analysis_id,
                role: r.role,
                conditions_used: r.conditions_used,
                analysis_type: r.analysis_type,
                method_description: r.method_description,
                paper_doi: r.paper_doi,
                paper_title: r.paper_title,
            })
            .collect())
    }

    /// Link a method to an analysis.
    pub async fn link_analysis(
        pool: &PgPool,
        analysis_id: Uuid,
        method_id: Uuid,
        role: &str,
        conditions_used: Option<serde_json::Value>,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO analysis_methods (analysis_id, method_id, role, conditions_used) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (analysis_id, method_id) DO NOTHING",
        )
        .bind(analysis_id)
        .bind(method_id)
        .bind(role)
        .bind(conditions_used)
        .execute(pool)
        .await?;
        Ok(())
    }
}

fn search_result_from_row(r: MethodSearchRow) -> MethodSearchResult {
    MethodSearchResult {
        id: r.id,
        name: r.name,
        canonical_name: r.canonical_name,
        technique_type: r.technique_type,
        measures: r.measures,
        resolution: r.resolution,
        sensitivity: r.sensitivity,
        limitations: r.limitations.unwrap_or_default(),
        required_equipment: r.required_equipment.unwrap_or_default(),
        typical_conditions: r.typical_conditions,
        source_claim_ids: r.source_claim_ids.unwrap_or_default(),
        properties: r.properties,
        similarity: r.similarity,
    }
}

/// `s` with the `LIKE`/`ILIKE` metacharacters (`\`, `%`, `_`) escaped by a
/// backslash, for use under `ESCAPE '\'`, so it matches only itself.
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod escape_like_tests {
    use super::escape_like;

    #[test]
    fn metacharacters_are_escaped_and_nothing_else_is() {
        assert_eq!(escape_like("xps"), "xps");
        assert_eq!(escape_like("%"), "\\%");
        assert_eq!(escape_like("_"), "\\_");
        assert_eq!(escape_like("\\"), "\\\\");
        assert_eq!(escape_like("a_b%c\\d"), "a\\_b\\%c\\\\d");
        assert_eq!(escape_like("µ-raman"), "µ-raman");
    }
}
