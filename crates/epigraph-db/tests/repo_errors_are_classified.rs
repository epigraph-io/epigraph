//! Backlog 9122935f: the ten repositories that returned a raw `sqlx::Error`
//! (`workflow`, `method`, `challenge`, `analysis`, `span`, `event`,
//! `learning_event`, `gap`, `counterfactual`, `alternative_set`) return
//! `DbError`, so a constraint violation from one of them reaches its caller
//! through the central classification (`From<sqlx::Error> for DbError`)
//! rather than as an unclassified driver error every caller had to
//! re-classify itself. And a unique violation keeps the name of the
//! constraint it tripped, as a foreign-key violation already did.
//!
//! `AnalysisRepository::insert` is the probe: it writes a caller-chosen
//! primary key and a foreign key to `agents`, so both 23505 and 23503 are
//! one statement away, on a fresh database with no tenancy fixture.

use chrono::Utc;
use epigraph_db::{AnalysisRecord, AnalysisRepository, DbError};
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(id)
        .bind(key.to_vec())
        .execute(pool)
        .await
        .expect("seed agent");
    id
}

fn analysis(agent_id: Uuid) -> AnalysisRecord {
    AnalysisRecord {
        id: Uuid::new_v4(),
        analysis_type: "comparison".to_string(),
        method_description: "9122935f probe".to_string(),
        inference_path: "novel".to_string(),
        constraints: None,
        coverage_context: serde_json::json!({}),
        input_evidence_ids: Vec::new(),
        agent_id,
        properties: serde_json::json!({}),
        created_at: Utc::now(),
    }
}

/// A second insert of the same analysis id is `DuplicateKey` naming the
/// primary key it collided with, not a `QueryFailed` the caller would have
/// to pick a SQLSTATE out of.
#[sqlx::test(migrations = "../../migrations")]
async fn a_duplicate_from_a_converted_repo_is_a_duplicate_key_naming_its_constraint(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let record = analysis(agent);
    AnalysisRepository::insert(&pool, &record, &[])
        .await
        .expect("the first insert lands");
    match AnalysisRepository::insert(&pool, &record, &[]).await {
        Err(DbError::DuplicateKey { constraint, .. }) => {
            assert_eq!(constraint.as_deref(), Some("analyses_pkey"));
        }
        other => panic!("a duplicate analysis id must be DuplicateKey: {other:?}"),
    }
}

/// An analysis naming no agent is `ForeignKeyViolation` with its constraint,
/// the classification every `DbError` repository already got.
#[sqlx::test(migrations = "../../migrations")]
async fn a_missing_parent_from_a_converted_repo_is_a_foreign_key_violation(pool: PgPool) {
    match AnalysisRepository::insert(&pool, &analysis(Uuid::new_v4()), &[]).await {
        Err(DbError::ForeignKeyViolation { constraint }) => {
            assert_eq!(constraint, "analyses_agent_id_fkey");
        }
        other => panic!("an analysis naming no agent must be ForeignKeyViolation: {other:?}"),
    }
}
