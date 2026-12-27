//! Repository for the `groups` table

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use tracing::instrument;
use uuid::Uuid;

/// A row from the `groups` table
#[derive(Debug, Clone, FromRow)]
pub struct GroupRow {
    pub id: Uuid,
    pub display_name: Option<String>,
    pub did_key: String,
    pub public_key: Vec<u8>,
    pub pre_public_key: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When a member removal last left this group owing a re-key and a re-seal
    /// (FINAL-PLAN §6.7). `None` means no obligation is outstanding.
    ///
    /// Added by PR-20 and projected by all three SELECTs below, rather than
    /// served by a narrow scalar accessor: `routes/groups.rs::get_group`
    /// already loads this row, so widening it surfaces the field on
    /// `GET /groups/:id` without a second statement on the raw pool.
    ///
    /// It is NOT cleared by rotation — see
    /// `GroupKeyEpochRepository::rotate_conn`.
    pub reseal_required_at: Option<DateTime<Utc>>,
}

/// Repository for Group operations
pub struct GroupRepository;

impl GroupRepository {
    /// Create a `kind='team'` group, its epoch-0 row, and the creator's own
    /// `role='admin'` membership — all in ONE transaction.
    ///
    /// This replaces the former `create` + `GroupKeyEpochRepository::create_epoch`
    /// pair, which wrote a group nobody was a member of. That is what made the
    /// documented happy path impossible: `require_group_admin` consults
    /// `group_memberships`, so the creator's first `add_member` on their own
    /// brand-new group always 403'd.
    ///
    /// **The creator's `wrapped_key_share` is empty by construction.** There is
    /// nothing to wrap: the creator generated the group base key client-side in
    /// the `--init-group` ceremony and already holds it. Every LATER member
    /// added through `POST /api/v1/groups/:id/members` carries a real 60-byte
    /// wrapped share (12-byte nonce + 32-byte key + 16-byte GCM tag), which
    /// that route now enforces. The two rows are deliberately different shapes;
    /// do not "fix" one to match the other.
    ///
    /// No `wrapped_key` is stored on the epoch row either — the server never
    /// holds group key material.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any statement fails; the transaction
    /// is rolled back, so a duplicate `did_key` leaves no partial group behind.
    #[instrument(skip(pool, public_key, pre_public_key))]
    #[allow(clippy::too_many_arguments)]
    pub async fn create_with_admin(
        pool: &PgPool,
        id: Uuid,
        display_name: Option<&str>,
        did_key: &str,
        public_key: &[u8],
        pre_public_key: Option<&[u8]>,
        creator_agent_id: Uuid,
    ) -> Result<Uuid, DbError> {
        let mut tx = pool.begin().await?;
        let id = Self::create_with_admin_conn(
            &mut tx,
            id,
            display_name,
            did_key,
            public_key,
            pre_public_key,
            creator_agent_id,
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// [`Self::create_with_admin`] over a borrowed connection: the three
    /// INSERTs, and no `BEGIN` / `COMMIT` of its own.
    ///
    /// `POST /api/v1/groups` calls this on the caller's
    /// `ScopedPool::begin_as` transaction (backlog 323773fe). On the
    /// application role the three tables carry FORCEd row security, and only a
    /// connection stamped with the creator as `epigraph_principal_id()` passes
    /// it: `groups_tenancy`'s `WITH CHECK` admits `created_by_agent_id =
    /// epigraph_principal_id()`, and the epoch-0 and admin-membership rows are
    /// admitted by `epigraph_is_group_creator`'s empty-roster arm (migrations
    /// 077 and 092). On the unstamped pool the first INSERT is refused.
    ///
    /// The caller owns the transaction, so the three rows still commit or roll
    /// back together.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any statement fails.
    #[instrument(skip(conn, public_key, pre_public_key))]
    #[allow(clippy::too_many_arguments)]
    pub async fn create_with_admin_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        display_name: Option<&str>,
        did_key: &str,
        public_key: &[u8],
        pre_public_key: Option<&[u8]>,
        creator_agent_id: Uuid,
    ) -> Result<Uuid, DbError> {
        let row: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO groups
                (id, display_name, did_key, public_key, pre_public_key, kind, created_by_agent_id)
            VALUES ($1, $2, $3, $4, $5, 'team', $6)
            RETURNING id
            "#,
        )
        .bind(id)
        .bind(display_name)
        .bind(did_key)
        .bind(public_key)
        .bind(pre_public_key)
        .bind(creator_agent_id)
        .fetch_one(&mut *conn)
        .await?;

        // Via the repo helper, not an inlined INSERT: the inlined copy left
        // `GroupKeyEpochRepository::create_epoch` with zero callers and the two
        // statements free to drift (migration 060's ROTATION CONTRACT names
        // that pair).
        crate::repos::group_key_epoch::GroupKeyEpochRepository::create_epoch_conn(
            &mut *conn, row.0, 0, None, "active",
        )
        .await?;

        sqlx::query(
            r#"
            INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
            VALUES ($1, $2, ''::bytea, 0, 'admin')
            "#,
        )
        .bind(row.0)
        .bind(creator_agent_id)
        .execute(&mut *conn)
        .await?;

        Ok(row.0)
    }

    /// Get a group by its UUID
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_by_id(pool: &PgPool, id: Uuid) -> Result<Option<GroupRow>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::get_by_id_conn(&mut conn, id).await
    }

    /// [`Self::get_by_id`] over a borrowed connection.
    ///
    /// For the group routes that run on the caller's stamped connection
    /// (backlog 323773fe). On the application role `groups_tenancy` shows a
    /// stamped session the groups it is a live member of (and, while the
    /// roster is empty, the ones it created); an unstamped one sees none.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn get_by_id_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> Result<Option<GroupRow>, DbError> {
        let row: Option<GroupRow> = sqlx::query_as(
            r#"
            SELECT id, display_name, did_key, public_key, pre_public_key, created_at, updated_at,
                   reseal_required_at
            FROM groups
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;

        Ok(row)
    }

    /// Get a group by its DID key
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn get_by_did_key(pool: &PgPool, did_key: &str) -> Result<Option<GroupRow>, DbError> {
        let row: Option<GroupRow> = sqlx::query_as(
            r#"
            SELECT id, display_name, did_key, public_key, pre_public_key, created_at, updated_at,
                   reseal_required_at
            FROM groups
            WHERE did_key = $1
            "#,
        )
        .bind(did_key)
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// List all groups
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn list_all(pool: &PgPool) -> Result<Vec<GroupRow>, DbError> {
        let rows: Vec<GroupRow> = sqlx::query_as(
            r#"
            SELECT id, display_name, did_key, public_key, pre_public_key, created_at, updated_at,
                   reseal_required_at
            FROM groups
            ORDER BY created_at DESC
            "#,
        )
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// How many groups of the whole instance have owed a re-key for more than
    /// seven days, or `None` when the definer's owner is not a member of
    /// `epigraph_maintenance` and so cannot count all of them.
    ///
    /// Feeds the `epigraph_groups_reseal_required` gauge (FINAL-PLAN §6.7
    /// point 2). The age clause is the whole point of the instrument: a fresh
    /// obligation is a normal operational state, an obligation a week old is
    /// one nobody is servicing, and a gauge without it alerts on the former.
    ///
    /// The count, and the seven days, are migration 504's SECURITY DEFINER
    /// `public.epigraph_groups_reseal_overdue()`. `groups` is under FORCE ROW
    /// LEVEL SECURITY and the sampler has no viewer to stamp, so the definer
    /// counts every group and returns that one number. The window is fixed in
    /// its body and does not depend on session settings.
    ///
    /// Do not fall back to a direct `SELECT` on `groups` when the function is
    /// missing: that count would be of what the session reads, not of the
    /// instance.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the call fails, as on a database
    /// below migration 504.
    #[instrument(skip(pool))]
    pub async fn count_reseal_overdue(pool: &PgPool) -> Result<Option<i64>, DbError> {
        let n: Option<i64> = sqlx::query_scalar("SELECT public.epigraph_groups_reseal_overdue()")
            .fetch_one(pool)
            .await?;

        Ok(n)
    }
}
