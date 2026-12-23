//! Repository for counterfactual scenario storage and retrieval.
//!
//! Counterfactuals are "what-if" scenarios generated during conflict
//! resolution to identify discriminating tests between competing claims.

use crate::errors::DbError;
use crate::visibility::Viewer;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Counterfactual scenario row.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct CounterfactualRow {
    pub id: Uuid,
    pub conflict_event_id: Option<Uuid>,
    pub claim_a_id: Uuid,
    pub claim_b_id: Uuid,
    pub scenario_a: serde_json::Value,
    pub scenario_b: serde_json::Value,
    pub discriminating_tests: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

pub struct CounterfactualRepository;

impl CounterfactualRepository {
    /// Store a counterfactual scenario for a pair of conflicting claims.
    #[allow(clippy::too_many_arguments)]
    pub async fn store<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        conflict_event_id: Option<Uuid>,
        claim_a_id: Uuid,
        claim_b_id: Uuid,
        scenario_a: &serde_json::Value,
        scenario_b: &serde_json::Value,
        discriminating_tests: Option<&serde_json::Value>,
    ) -> Result<Uuid, DbError> {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO counterfactual_scenarios \
             (id, conflict_event_id, claim_a_id, claim_b_id, scenario_a, scenario_b, discriminating_tests) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(conflict_event_id)
        .bind(claim_a_id)
        .bind(claim_b_id)
        .bind(scenario_a)
        .bind(scenario_b)
        .bind(discriminating_tests)
        .execute(executor)
        .await?;
        Ok(id)
    }

    /// Get counterfactual scenarios for a claim pair (order-independent).
    ///
    /// Only when `viewer` can read BOTH claims: `scenario_a` / `scenario_b` are
    /// reasoning derived from the two claims, and the table has no tenancy
    /// columns or row security of its own, so this predicate is the only
    /// control on the read. A pair the viewer cannot read answers exactly as a
    /// pair with no scenarios.
    #[allow(clippy::similar_names)]
    pub async fn get_for_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_a_id: Uuid,
        claim_b_id: Uuid,
    ) -> Result<Vec<CounterfactualRow>, DbError> {
        let sql = viewer.splice(
            "SELECT id, conflict_event_id, claim_a_id, claim_b_id, scenario_a, scenario_b, \
                    discriminating_tests, created_at \
             FROM counterfactual_scenarios cs \
             WHERE ((cs.claim_a_id = $1 AND cs.claim_b_id = $2) \
                 OR (cs.claim_a_id = $2 AND cs.claim_b_id = $1)) \
               AND EXISTS (SELECT 1 FROM claims a WHERE a.id = cs.claim_a_id \
                           /* {VISIBILITY:a} */) \
               AND EXISTS (SELECT 1 FROM claims b WHERE b.id = cs.claim_b_id \
                           /* {VISIBILITY:b} */) \
             ORDER BY cs.created_at DESC",
            3,
        );
        let mut q = sqlx::query_as::<_, CounterfactualRow>(&sql)
            .bind(claim_a_id)
            .bind(claim_b_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(executor).await.map_err(DbError::from)
    }
}
