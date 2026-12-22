//! Task persistence for the orchestration engine.
//! Tasks are agent-assigned work items within workflows.
//! For system-level background work, see epigraph-jobs.
//!
//! Tasks represent units of work assigned to agents within a workflow or standalone.
//! Uses runtime sqlx queries (not compile-time macros) for SQLX_OFFLINE compatibility.

use crate::errors::DbError;
use crate::repos::claim::KeysetPosition;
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

/// Keyset position in the `priority DESC, created_at ASC, id ASC` order of
/// [`TaskRepository::list_pending`] and [`TaskRepository::list_by_state`].
///
/// Callers see it only as the opaque token from [`Self::encode`]. A forged
/// token only moves where the read starts, so it is not signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskPriorityPosition {
    pub priority: i32,
    /// The position among tasks of the same priority.
    pub at: KeysetPosition,
}

/// Version prefix of [`TaskPriorityPosition`]'s token, so a token of another
/// order (a bare [`KeysetPosition`]'s `k1.`) is refused, not half-parsed.
const TASK_PRIORITY_CURSOR_PREFIX: &str = "tp1.";

impl TaskPriorityPosition {
    /// The position of `row`, the last row of a page.
    #[must_use]
    pub const fn of(row: &TaskRow) -> Self {
        Self {
            priority: row.priority,
            at: row.created_position(),
        }
    }

    /// The opaque token: `tp1.<priority>.<KeysetPosition token>`. URL-safe.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{TASK_PRIORITY_CURSOR_PREFIX}{}.{}",
            self.priority,
            self.at.encode()
        )
    }

    /// Parse a token from [`Self::encode`]. `None` for anything else.
    #[must_use]
    pub fn decode(token: &str) -> Option<Self> {
        let rest = token.strip_prefix(TASK_PRIORITY_CURSOR_PREFIX)?;
        let (priority, at) = rest.split_once('.')?;
        Some(Self {
            priority: priority.parse().ok()?,
            at: KeysetPosition::decode(at)?,
        })
    }
}

impl TaskRow {
    /// This row's position in the `created_at ASC, id ASC` order of
    /// [`TaskRepository::list_by_workflow`].
    #[must_use]
    pub const fn created_position(&self) -> KeysetPosition {
        KeysetPosition {
            created_at: self.created_at,
            id: self.id,
        }
    }
}

/// [`TaskRepository::list_by_workflow`]'s statement.
///
/// The position is compared through `COALESCE` with the lowest position
/// rather than behind an `$3 IS NULL OR`, so that under a generic plan too it
/// is a condition on `idx_tasks_workflow_created_id` (migration 451) and a
/// later page does not re-read the earlier ones.
const LIST_BY_WORKFLOW_SQL: &str = r#"
            SELECT * FROM tasks
            WHERE workflow_id = $1
              AND ($2::text IS NULL OR state = $2)
              AND (created_at, id) > (
                    COALESCE($3::timestamptz, '-infinity'::timestamptz),
                    COALESCE($4::uuid, '00000000-0000-0000-0000-000000000000'::uuid))
            ORDER BY created_at ASC, id ASC
            LIMIT $5
            "#;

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
    /// descending, then creation time ascending, then id: up to `limit` rows
    /// strictly after `after` (from the start when `None`).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_pending(
        pool: &PgPool,
        after: Option<TaskPriorityPosition>,
        limit: i64,
    ) -> Result<Vec<TaskRow>, DbError> {
        Self::list_in_states(pool, &["created", "queued"], after, limit).await
    }

    /// List tasks in exactly `state`, in the order and with the paging of
    /// [`Self::list_pending`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_by_state(
        pool: &PgPool,
        state: &str,
        after: Option<TaskPriorityPosition>,
        limit: i64,
    ) -> Result<Vec<TaskRow>, DbError> {
        Self::list_in_states(pool, &[state], after, limit).await
    }

    /// One page of the tasks in any of `states`, highest priority first.
    async fn list_in_states(
        pool: &PgPool,
        states: &[&str],
        after: Option<TaskPriorityPosition>,
        limit: i64,
    ) -> Result<Vec<TaskRow>, DbError> {
        let rows: Vec<TaskRow> = sqlx::query_as(
            r#"
            SELECT * FROM tasks
            WHERE state = ANY($1::text[])
              AND ($2::int IS NULL
                   OR priority < $2
                   OR (priority = $2 AND (created_at, id) > ($3::timestamptz, $4::uuid)))
            ORDER BY priority DESC, created_at ASC, id ASC
            LIMIT $5
            "#,
        )
        .bind(states)
        .bind(after.map(|p| p.priority))
        .bind(after.map(|p| p.at.created_at))
        .bind(after.map(|p| p.at.id))
        .bind(limit)
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// List the tasks of a workflow, oldest first (ties broken by id): up to
    /// `limit` rows strictly after `after` (from the start when `None`).
    ///
    /// `state`, when given, keeps only tasks in exactly that state; it is
    /// applied in SQL, before `limit`, so a page is the next `limit` tasks
    /// *in that state* rather than the next `limit` tasks filtered afterwards.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_by_workflow(
        pool: &PgPool,
        workflow_id: Uuid,
        state: Option<&str>,
        after: Option<KeysetPosition>,
        limit: i64,
    ) -> Result<Vec<TaskRow>, DbError> {
        let rows: Vec<TaskRow> = sqlx::query_as(LIST_BY_WORKFLOW_SQL)
            .bind(workflow_id)
            .bind(state)
            .bind(after.map(|p| p.created_at))
            .bind(after.map(|p| p.id))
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

    /// A workflow execution; `tasks.workflow_id` references
    /// `workflow_executions(id)`.
    async fn seed_workflow(pool: &PgPool) -> Uuid {
        sqlx::query_scalar(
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
        .fetch_one(pool)
        .await
        .expect("seed a workflow execution")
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

        let completed = TaskRepository::list_by_state(&pool, "completed", None, 100)
            .await
            .expect("list completed");
        assert_eq!(completed.len(), 3, "{completed:?}");
        assert!(completed.iter().all(|t| t.state == "completed"));
        assert_eq!(
            completed.iter().map(|t| t.priority).collect::<Vec<_>>(),
            vec![5, 3, 1]
        );

        let capped = TaskRepository::list_by_state(&pool, "completed", None, 2)
            .await
            .expect("list completed, capped");
        assert_eq!(capped.len(), 2);

        let none = TaskRepository::list_by_state(&pool, "no-such-state", None, 100)
            .await
            .expect("list an unknown state");
        assert!(none.is_empty());
    }

    /// `list_by_workflow` honours `limit` (oldest first), applies `state`
    /// before the limit, and stays inside the workflow.
    #[sqlx::test(migrations = "../../migrations")]
    async fn list_by_workflow_filters_state_before_the_limit(pool: sqlx::PgPool) {
        let mut workflows = Vec::new();
        for _ in 0..2 {
            workflows.push(seed_workflow(&pool).await);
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

        let all = TaskRepository::list_by_workflow(&pool, wf, None, None, 100)
            .await
            .expect("list the workflow");
        assert_eq!(all.iter().map(|t| t.id).collect::<Vec<_>>(), ids);

        let first_two = TaskRepository::list_by_workflow(&pool, wf, None, None, 2)
            .await
            .expect("list the workflow, capped");
        assert_eq!(
            first_two.iter().map(|t| t.id).collect::<Vec<_>>(),
            ids[..2].to_vec()
        );

        let completed = TaskRepository::list_by_workflow(&pool, wf, Some("completed"), None, 2)
            .await
            .expect("list completed tasks of the workflow, capped");
        assert_eq!(
            completed.iter().map(|t| t.id).collect::<Vec<_>>(),
            ids[2..4].to_vec()
        );

        let none = TaskRepository::list_by_workflow(&pool, wf, Some("failed"), None, 100)
            .await
            .expect("list a state the workflow has no task in");
        assert!(none.is_empty());
    }

    #[test]
    fn a_priority_position_round_trips_and_refuses_other_tokens() {
        let at = KeysetPosition {
            created_at: DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap(),
            id: Uuid::from_u128(7),
        };
        for priority in [i32::MIN, -1, 0, i32::MAX] {
            let p = TaskPriorityPosition { priority, at };
            assert_eq!(TaskPriorityPosition::decode(&p.encode()), Some(p));
        }
        let k1 = at.encode();
        for bad in [
            String::new(),
            k1.clone(),
            format!("tp1.{k1}"),
            format!("tp1.2147483648.{k1}"),
            "tp1.5.".to_string(),
            "tp1.5".to_string(),
        ] {
            assert_eq!(TaskPriorityPosition::decode(&bad), None, "{bad:?}");
        }
        assert_eq!(
            KeysetPosition::decode(&TaskPriorityPosition { priority: 5, at }.encode()),
            None
        );
    }

    /// The plan of [`LIST_BY_WORKFLOW_SQL`] for a later page, prepared and
    /// planned generically, as a long-lived pool connection comes to run it.
    async fn later_page_plan(pool: &PgPool, workflow: Uuid) -> String {
        let mut conn = pool.acquire().await.expect("acquire");
        for stmt in [
            "SET plan_cache_mode = force_generic_plan".to_string(),
            format!(
                "PREPARE task_page(uuid, text, timestamptz, uuid, bigint) AS {LIST_BY_WORKFLOW_SQL}"
            ),
        ] {
            sqlx::raw_sql(&stmt)
                .execute(&mut *conn)
                .await
                .unwrap_or_else(|e| panic!("{stmt}: {e}"));
        }
        let plan = sqlx::query_scalar::<_, String>(&format!(
            "EXPLAIN (COSTS OFF) EXECUTE task_page('{workflow}', NULL, now(), '{}', 51)",
            Uuid::nil()
        ))
        .fetch_all(&mut *conn)
        .await
        .expect("explain")
        .join("\n");
        conn.close().await.expect("drop the altered session");
        plan
    }

    /// Migration 451's index serves a page: the workflow and the position are
    /// its conditions and nothing is sorted. Its undo (run twice) takes that
    /// away, which also shows the assertions can fail.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_workflow_page_is_read_off_its_index_until_the_451_undo(pool: PgPool) {
        let mut workflows = Vec::new();
        for _ in 0..3 {
            let wf = seed_workflow(&pool).await;
            sqlx::query(
                "INSERT INTO tasks (description, task_type, workflow_id, created_at) \
                 SELECT 'seeded', 'test', $1, now() - make_interval(secs => g) \
                 FROM generate_series(1, 2000) g",
            )
            .bind(wf)
            .execute(&pool)
            .await
            .expect("seed tasks");
            workflows.push(wf);
        }
        sqlx::query("ANALYZE tasks")
            .execute(&pool)
            .await
            .expect("analyze");

        let plan = later_page_plan(&pool, workflows[1]).await;
        assert!(plan.contains("idx_tasks_workflow_created_id"), "{plan}");
        assert!(!plan.contains("Sort"), "{plan}");
        let cond = plan
            .lines()
            .find(|l| l.contains("Index Cond"))
            .unwrap_or_else(|| panic!("no index condition: {plan}"));
        assert!(
            cond.contains("workflow_id") && cond.contains("ROW(created_at, id) >"),
            "{plan}"
        );

        let undo = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/runbooks/451-undo.sql"
        ))
        .expect("read the undo");
        for _ in 0..2 {
            sqlx::raw_sql(&undo)
                .execute(&pool)
                .await
                .expect("the undo applies, twice");
        }
        let plan = later_page_plan(&pool, workflows[1]).await;
        assert!(!plan.contains("idx_tasks_workflow_created_id"), "{plan}");
        assert!(plan.contains("Sort"), "{plan}");
    }
}
