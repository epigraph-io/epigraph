//! Task persistence for the orchestration engine.
//! Tasks are agent-assigned work items within workflows.
//! For system-level background work, see epigraph-jobs.
//!
//! Tasks represent units of work assigned to agents within a workflow or standalone.
//! Uses runtime sqlx queries (not compile-time macros) for SQLX_OFFLINE compatibility.

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tracing::instrument;
use uuid::Uuid;

/// A database row from the `tasks` table.
///
/// Uses primitive types to stay decoupled from higher-level domain models.
/// The API layer converts this to its task representation as needed.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TaskRow {
    pub id: Uuid,
    pub description: String,
    pub task_type: String,
    pub input: serde_json::Value,
    pub output_schema: Option<serde_json::Value>,
    pub assigned_agent: Option<Uuid>,
    pub priority: i32,
    pub state: String,
    pub parent_task_id: Option<Uuid>,
    pub workflow_id: Option<Uuid>,
    pub timeout_seconds: Option<i32>,
    pub retry_max: i32,
    pub retry_count: i32,
    pub result: Option<serde_json::Value>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Repository for `tasks` table operations.
///
/// All methods are static async and take a `&PgPool`.
pub struct TaskRepository;

impl TaskRepository {
    /// Insert a new task row, returning the persisted row.
    ///
    /// The caller is responsible for generating the `id` field and setting
    /// sensible defaults (e.g. `state = "created"`, `retry_count = 0`).
    ///
    /// # Errors
    /// Returns `DbError::DuplicateKey` if a task with the same ID already exists.
    /// Returns `DbError::QueryFailed` for other database errors.
    #[instrument(skip(pool, row))]
    pub async fn create(pool: &PgPool, row: TaskRow) -> Result<TaskRow, DbError> {
        let result: TaskRow = sqlx::query_as(
            r#"
            INSERT INTO tasks (
                id, description, task_type, input, output_schema,
                assigned_agent, priority, state, parent_task_id, workflow_id,
                timeout_seconds, retry_max, retry_count, result, error_message,
                created_at, updated_at, started_at, completed_at
            )
            VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10,
                $11, $12, $13, $14, $15,
                $16, $17, $18, $19
            )
            RETURNING *
            "#,
        )
        .bind(row.id)
        .bind(&row.description)
        .bind(&row.task_type)
        .bind(&row.input)
        .bind(&row.output_schema)
        .bind(row.assigned_agent)
        .bind(row.priority)
        .bind(&row.state)
        .bind(row.parent_task_id)
        .bind(row.workflow_id)
        .bind(row.timeout_seconds)
        .bind(row.retry_max)
        .bind(row.retry_count)
        .bind(&row.result)
        .bind(&row.error_message)
        .bind(row.created_at)
        .bind(row.updated_at)
        .bind(row.started_at)
        .bind(row.completed_at)
        .fetch_one(pool)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.is_unique_violation() {
                    return DbError::DuplicateKey {
                        entity: "Task".to_string(),
                        constraint: db_err.constraint().map(str::to_owned),
                    };
                }
            }
            DbError::from(err)
        })?;

        Ok(result)
    }

    /// Fetch a task by its UUID.
    ///
    /// Returns `None` if no task with the given ID exists.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_by_id(pool: &PgPool, id: Uuid) -> Result<Option<TaskRow>, DbError> {
        let row: Option<TaskRow> = sqlx::query_as("SELECT * FROM tasks WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;

        Ok(row)
    }

    /// Update the `state` field of a task, refreshing `updated_at` to now.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn update_state(pool: &PgPool, id: Uuid, state: &str) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE tasks
            SET state      = $2,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(state)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Assign a task to an agent, transitioning state to `'assigned'`.
    ///
    /// Sets `assigned_agent`, `state = 'assigned'`, and `updated_at = NOW()`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn assign(pool: &PgPool, task_id: Uuid, agent_id: Uuid) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE tasks
            SET assigned_agent = $2,
                state          = 'assigned',
                updated_at     = NOW()
            WHERE id = $1
            "#,
        )
        .bind(task_id)
        .bind(agent_id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Mark a task as completed, storing its result JSON.
    ///
    /// Sets `state = 'completed'`, `result`, `completed_at = NOW()`,
    /// and `updated_at = NOW()`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, result_json))]
    pub async fn complete(
        pool: &PgPool,
        id: Uuid,
        result_json: serde_json::Value,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE tasks
            SET state        = 'completed',
                result       = $2,
                completed_at = NOW(),
                updated_at   = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(result_json)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Mark a task as failed, recording the error message and incrementing retry count.
    ///
    /// Sets `state = 'failed'`, `error_message`, increments `retry_count`,
    /// and refreshes `updated_at = NOW()`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn fail(pool: &PgPool, id: Uuid, error: &str) -> Result<(), DbError> {
        sqlx::query(
            r#"
            UPDATE tasks
            SET state         = 'failed',
                error_message = $2,
                retry_count   = retry_count + 1,
                updated_at    = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(error)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// List pending tasks (state `'created'` or `'queued'`), ordered by priority
    /// descending then creation time ascending, up to `limit` rows.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_pending(pool: &PgPool, limit: i64) -> Result<Vec<TaskRow>, DbError> {
        let rows: Vec<TaskRow> = sqlx::query_as(
            r#"
            SELECT * FROM tasks
            WHERE state IN ('created', 'queued')
            ORDER BY priority DESC, created_at ASC
            LIMIT $1
            "#,
        )
        .bind(limit)
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// List tasks in exactly `state`, ordered by priority descending then
    /// creation time ascending (the order of [`Self::list_pending`]), up to
    /// `limit` rows.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_by_state(
        pool: &PgPool,
        state: &str,
        limit: i64,
    ) -> Result<Vec<TaskRow>, DbError> {
        let rows: Vec<TaskRow> = sqlx::query_as(
            r#"
            SELECT * FROM tasks
            WHERE state = $1
            ORDER BY priority DESC, created_at ASC
            LIMIT $2
            "#,
        )
        .bind(state)
        .bind(limit)
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// List the tasks of a workflow, oldest first (ties broken by id).
    ///
    /// `state`, when given, keeps only tasks in exactly that state; it is
    /// applied in SQL, before `limit`, so a capped listing is the first
    /// `limit` tasks *in that state* rather than the first `limit` tasks
    /// filtered afterwards. `limit = None` returns every matching task
    /// (SQL `LIMIT NULL`); the caller is responsible for bounding it.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_by_workflow(
        pool: &PgPool,
        workflow_id: Uuid,
        state: Option<&str>,
        limit: Option<i64>,
    ) -> Result<Vec<TaskRow>, DbError> {
        let rows: Vec<TaskRow> = sqlx::query_as(
            r#"
            SELECT * FROM tasks
            WHERE workflow_id = $1
              AND ($2::text IS NULL OR state = $2)
            ORDER BY created_at ASC, id ASC
            LIMIT $3
            "#,
        )
        .bind(workflow_id)
        .bind(state)
        .bind(limit)
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = "../../migrations")]
    async fn test_task_placeholder(_pool: sqlx::PgPool) {
        // Integration tests live in tests/task_tests.rs once the DB fixture is ready.
    }

    fn task(state: &str, priority: i32) -> TaskRow {
        let now = Utc::now();
        TaskRow {
            id: Uuid::new_v4(),
            description: format!("a {state} task"),
            task_type: "test".to_string(),
            input: serde_json::json!({}),
            output_schema: None,
            assigned_agent: None,
            priority,
            state: state.to_string(),
            parent_task_id: None,
            workflow_id: None,
            timeout_seconds: None,
            retry_max: 3,
            retry_count: 0,
            result: None,
            error_message: None,
            created_at: now,
            updated_at: now,
            started_at: None,
            completed_at: None,
        }
    }

    /// `list_by_state` returns the requested state only (the route used to
    /// answer `?state=completed` with the pending list), highest priority
    /// first, and no more than `limit` rows.
    #[sqlx::test(migrations = "../../migrations")]
    async fn list_by_state_returns_only_that_state_up_to_the_limit(pool: sqlx::PgPool) {
        for (state, priority) in [
            ("created", 9),
            ("completed", 1),
            ("completed", 5),
            ("completed", 3),
            ("failed", 7),
        ] {
            TaskRepository::create(&pool, task(state, priority))
                .await
                .expect("seed a task");
        }

        let completed = TaskRepository::list_by_state(&pool, "completed", 100)
            .await
            .expect("list completed");
        assert_eq!(completed.len(), 3, "{completed:?}");
        assert!(completed.iter().all(|t| t.state == "completed"));
        assert_eq!(
            completed.iter().map(|t| t.priority).collect::<Vec<_>>(),
            vec![5, 3, 1]
        );

        let capped = TaskRepository::list_by_state(&pool, "completed", 2)
            .await
            .expect("list completed, capped");
        assert_eq!(capped.len(), 2);

        let none = TaskRepository::list_by_state(&pool, "no-such-state", 100)
            .await
            .expect("list an unknown state");
        assert!(none.is_empty());
    }

    /// `list_by_workflow` honours `limit` (oldest first), applies `state`
    /// before the limit, stays inside the workflow, and with `limit = None`
    /// returns every task of the workflow.
    #[sqlx::test(migrations = "../../migrations")]
    async fn list_by_workflow_filters_state_before_the_optional_limit(pool: sqlx::PgPool) {
        let mut workflows = Vec::new();
        for _ in 0..2 {
            // `tasks.workflow_id` references `workflow_executions(id)`.
            let id: Uuid = sqlx::query_scalar(
                r#"
                WITH a AS (
                    INSERT INTO agents (public_key)
                    VALUES (decode(md5(random()::text) || md5(random()::text), 'hex'))
                    RETURNING id
                )
                INSERT INTO workflow_executions (name, created_by)
                SELECT 'test workflow', id FROM a
                RETURNING id
                "#,
            )
            .fetch_one(&pool)
            .await
            .expect("seed a workflow execution");
            workflows.push(id);
        }
        let (wf, other_wf) = (workflows[0], workflows[1]);
        let base = Utc::now() - chrono::Duration::hours(1);
        // Oldest two are `created`; the `completed` ones come after them, so
        // a limit applied before the state filter would return no
        // `completed` task at all.
        let seeded = ["created", "created", "completed", "completed", "completed"];
        let mut ids = Vec::new();
        for (i, state) in seeded.iter().enumerate() {
            let mut t = task(state, 0);
            t.workflow_id = Some(wf);
            t.created_at = base + chrono::Duration::seconds(i as i64);
            ids.push(t.id);
            TaskRepository::create(&pool, t).await.expect("seed a task");
        }
        let mut other = task("completed", 0);
        other.workflow_id = Some(other_wf);
        other.created_at = base - chrono::Duration::seconds(10);
        TaskRepository::create(&pool, other)
            .await
            .expect("seed another workflow's task");

        let all = TaskRepository::list_by_workflow(&pool, wf, None, None)
            .await
            .expect("list the workflow");
        assert_eq!(all.iter().map(|t| t.id).collect::<Vec<_>>(), ids);

        let first_two = TaskRepository::list_by_workflow(&pool, wf, None, Some(2))
            .await
            .expect("list the workflow, capped");
        assert_eq!(
            first_two.iter().map(|t| t.id).collect::<Vec<_>>(),
            ids[..2].to_vec()
        );

        let completed = TaskRepository::list_by_workflow(&pool, wf, Some("completed"), Some(2))
            .await
            .expect("list completed tasks of the workflow, capped");
        assert_eq!(
            completed.iter().map(|t| t.id).collect::<Vec<_>>(),
            ids[2..4].to_vec()
        );

        let none = TaskRepository::list_by_workflow(&pool, wf, Some("failed"), None)
            .await
            .expect("list a state the workflow has no task in");
        assert!(none.is_empty());
    }
}
