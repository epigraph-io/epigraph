//! Migration 418 (backlog 4a338576): `workflow_outcome_reports.metrics`, an
//! optional flat object of non-negative numbers, refused by the database in
//! every other shape whatever the writer.
//!
//! * `the_418_check_refuses_every_shape_but_a_flat_object_of_non_negative_numbers`
//!   writes each refused shape by a direct superuser INSERT (so the CHECK is
//!   what is measured, not a transport's validation) and expects SQLSTATE
//!   23514 (check_violation), not a jsonpath error.
//! * `the_418_drift_guard_refuses_a_pre_existing_metrics_column` re-runs the
//!   migration on a database that already has the column.
//!
//! # Verified to fail
//!
//! Measured by mutating the migration: with `strict` removed from the first
//! jsonpath, `{"a":[1]}` is accepted (lax mode unwraps the array); with the
//! CASE replaced by a plain AND, `[]` raises a jsonpath error (2203C) instead
//! of a check violation. Without the migration there is no `metrics` column
//! and no file for the drift guard test to include.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

async fn workflow(pool: &PgPool) -> Uuid {
    let (_agent, group) = fixture::seed_agent_with_group(pool, "m418-owner").await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, 'm418-plan', 'a goal', 'public', $2)",
    )
    .bind(id)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a workflows row");
    id
}

/// INSERT one report carrying `metrics` (a JSON text, cast in SQL so a
/// non-object literal reaches the column as written). `Err(sqlstate)` on a
/// refusal.
async fn insert(pool: &PgPool, workflow: Uuid, metrics: Option<&str>) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO workflow_outcome_reports (workflow_id, success, result, metrics) \
         VALUES ($1, true, '{}'::jsonb, $2::jsonb)",
    )
    .bind(workflow)
    .bind(metrics)
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| match e {
        sqlx::Error::Database(d) => d.code().map_or_else(String::new, |c| c.to_string()),
        other => other.to_string(),
    })
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_418_check_refuses_every_shape_but_a_flat_object_of_non_negative_numbers(pool: PgPool) {
    let wf = workflow(&pool).await;

    for ok in [
        None,
        Some(r#"{"a":0,"b":1.5}"#),
        Some(r#"{"weighted_tokens":81234,"wall_s":412.5,"turns":37}"#),
        Some("{}"),
    ] {
        assert_eq!(insert(&pool, wf, ok).await, Ok(()), "accepted: {ok:?}");
    }

    let too_long = format!(
        "{{{}}}",
        (0..500)
            .map(|i| format!("\"k{i:04}\":1"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(
        too_long.len() > 4096,
        "PREMISE: the long object is over 4096 bytes"
    );
    for refused in [
        "[]",
        "[1]",
        r#""x""#,
        "1",
        "null",
        r#"{"a":"1"}"#,
        r#"{"a":null}"#,
        r#"{"a":{"b":1}}"#,
        r#"{"a":[1]}"#,
        r#"{"a":true}"#,
        r#"{"a":-1}"#,
        r#"{"a":1,"b":-0.5}"#,
        too_long.as_str(),
    ] {
        assert_eq!(
            insert(&pool, wf, Some(refused)).await,
            Err("23514".to_string()),
            "refused as a check violation: {}",
            &refused[..refused.len().min(40)]
        );
    }

    let stored: Vec<Option<serde_json::Value>> = sqlx::query_scalar(
        "SELECT metrics FROM workflow_outcome_reports WHERE workflow_id = $1 ORDER BY created_at",
    )
    .bind(wf)
    .fetch_all(&pool)
    .await
    .expect("read back");
    assert_eq!(stored.len(), 4, "only the accepted rows were written");
    assert!(
        stored
            .iter()
            .any(|m| m.as_ref() == Some(&serde_json::json!({"a": 0, "b": 1.5}))),
        "an accepted object round-trips: {stored:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_418_drift_guard_refuses_a_pre_existing_metrics_column(pool: PgPool) {
    let sql = include_str!("../../../migrations/418_workflow_outcome_report_metrics.sql");
    let mut tx = pool.begin().await.expect("tx");
    let err = sqlx::raw_sql(sql)
        .execute(&mut *tx)
        .await
        .expect_err("418 on a database that already has the column is refused");
    let msg = err.to_string();
    assert!(
        msg.contains("418: public.workflow_outcome_reports.metrics already exists"),
        "the drift guard names the column: {msg}"
    );
}
