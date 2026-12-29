//! OAuth2 client CRUD repository.

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use tracing::instrument;
use uuid::Uuid;

use crate::errors::DbError;

#[derive(Debug, Clone, FromRow)]
pub struct OAuthClientRow {
    pub id: Uuid,
    pub client_id: String,
    pub client_secret_hash: Option<Vec<u8>>,
    pub client_name: String,
    pub client_type: String,
    pub redirect_uris: Option<Vec<String>>,
    pub allowed_scopes: Vec<String>,
    pub granted_scopes: Vec<String>,
    pub status: String,
    pub agent_id: Option<Uuid>,
    pub owner_id: Option<Uuid>,
    pub legal_entity_name: Option<String>,
    pub legal_entity_id: Option<String>,
    pub legal_contact_email: Option<String>,
    pub legal_accepted_tos_at: Option<DateTime<Utc>>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct OAuthClientRepository;

impl OAuthClientRepository {
    #[instrument(skip(pool))]
    pub async fn get_by_client_id(
        pool: &PgPool,
        client_id: &str,
    ) -> Result<Option<OAuthClientRow>, DbError> {
        let row = sqlx::query_as::<_, OAuthClientRow>(
            "SELECT * FROM oauth_clients WHERE client_id = $1 AND status = 'active'",
        )
        .bind(client_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(row)
    }

    #[instrument(skip(pool))]
    pub async fn get_by_id(pool: &PgPool, id: Uuid) -> Result<Option<OAuthClientRow>, DbError> {
        let row = sqlx::query_as::<_, OAuthClientRow>("SELECT * FROM oauth_clients WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(row)
    }

    // The address in `legal_contact_email` is personal, and a sign-in without a
    // name passes the address as `client_name`: neither goes into a span.
    #[instrument(skip(pool, client_secret_hash, client_name, legal_contact_email))]
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        pool: &PgPool,
        client_id: &str,
        client_secret_hash: Option<&[u8]>,
        client_name: &str,
        client_type: &str,
        allowed_scopes: &[String],
        granted_scopes: &[String],
        status: &str,
        agent_id: Option<Uuid>,
        owner_id: Option<Uuid>,
        legal_entity_name: Option<&str>,
        legal_contact_email: Option<&str>,
        redirect_uris: Option<&[String]>,
    ) -> Result<Uuid, DbError> {
        let mut conn = pool
            .acquire()
            .await
            .map_err(|e| DbError::QueryFailed { source: e })?;
        Self::create_conn(
            &mut conn,
            client_id,
            client_secret_hash,
            client_name,
            client_type,
            allowed_scopes,
            granted_scopes,
            status,
            agent_id,
            owner_id,
            legal_entity_name,
            legal_contact_email,
            redirect_uris,
        )
        .await
    }

    /// [`Self::create`] on a connection the caller owns, so the row can be
    /// written in the caller's transaction.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the insert fails.
    // As for `create`.
    #[instrument(skip(conn, client_secret_hash, client_name, legal_contact_email))]
    #[allow(clippy::too_many_arguments)]
    pub async fn create_conn(
        conn: &mut sqlx::PgConnection,
        client_id: &str,
        client_secret_hash: Option<&[u8]>,
        client_name: &str,
        client_type: &str,
        allowed_scopes: &[String],
        granted_scopes: &[String],
        status: &str,
        agent_id: Option<Uuid>,
        owner_id: Option<Uuid>,
        legal_entity_name: Option<&str>,
        legal_contact_email: Option<&str>,
        redirect_uris: Option<&[String]>,
    ) -> Result<Uuid, DbError> {
        let row: (Uuid,) = sqlx::query_as(
            r#"INSERT INTO oauth_clients
                (client_id, client_secret_hash, client_name, client_type,
                 allowed_scopes, granted_scopes, status, agent_id, owner_id,
                 legal_entity_name, legal_contact_email, redirect_uris)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id"#,
        )
        .bind(client_id)
        .bind(client_secret_hash)
        .bind(client_name)
        .bind(client_type)
        .bind(allowed_scopes)
        .bind(granted_scopes)
        .bind(status)
        .bind(agent_id)
        .bind(owner_id)
        .bind(legal_entity_name)
        .bind(legal_contact_email)
        .bind(redirect_uris)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(row.0)
    }

    /// Link an OAuth client to its `agents` principal. **Write-once.**
    ///
    /// The `AND agent_id IS NULL` guard is the whole point: a re-mint, a raced
    /// concurrent first-mint, or a future re-registration can never rebind an
    /// existing client to a different agent, which would silently transfer
    /// every ownership and membership decision made under the old identity.
    ///
    /// Takes a `&mut PgConnection` so `AgentRepository::ensure_for_client` can
    /// run it inside the same transaction as the `agents` insert.
    ///
    /// Returns `true` when this call performed the link, `false` when the row
    /// was already linked (or does not exist) — both are success.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the update fails.
    #[instrument(skip(conn))]
    pub async fn set_agent_id(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        agent_id: Uuid,
    ) -> Result<bool, DbError> {
        // Migration 118: `epigraph_oauth_client_link_agent` runs the same
        // write-once UPDATE as a SECURITY DEFINER (and refuses an agent that
        // does not exist); the application role holds no UPDATE here.
        sqlx::query_scalar("SELECT public.epigraph_oauth_client_link_agent($1, $2)")
            .bind(id)
            .bind(agent_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| DbError::QueryFailed { source: e })
    }

    /// How many OAuth clients whose status is not `revoked` name `agent_id`
    /// as their principal.
    ///
    /// A `suspended` or `pending` client counts: a maintenance session can
    /// still take it to `active` (migration 122's reactivation guard), so only
    /// `revoked` is an end state. Used by the `--allow-unauthenticated-http`
    /// reader, which must be nobody's OAuth principal (backlog 14a38166).
    /// `oauth_clients` carries no row security.
    ///
    /// A runtime query, so the `.sqlx` offline cache is untouched.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(pool))]
    pub async fn count_unrevoked_for_agent(pool: &PgPool, agent_id: Uuid) -> Result<i64, DbError> {
        sqlx::query_scalar(
            "SELECT count(*) FROM public.oauth_clients \
             WHERE agent_id = $1 AND status <> 'revoked'",
        )
        .bind(agent_id)
        .fetch_one(pool)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })
    }

    /// Every client stored under exactly `client_name`, whatever its type or
    /// status, oldest first, each row locked (`FOR UPDATE`) for the caller's
    /// transaction.
    ///
    /// `client_name` is not unique, so the caller gets all of them and decides:
    /// `bootstrap_canonical_clients` knows its three service clients by name
    /// (their `client_id`s are generated at first bootstrap) and refuses a name
    /// that does not lead to exactly one.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn lock_by_client_name_conn(
        conn: &mut sqlx::PgConnection,
        client_name: &str,
    ) -> Result<Vec<OAuthClientRow>, DbError> {
        sqlx::query_as::<_, OAuthClientRow>(
            "SELECT * FROM oauth_clients WHERE client_name = $1 ORDER BY created_at, id FOR UPDATE",
        )
        .bind(client_name)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })
    }

    /// Look up a client by `client_id` REGARDLESS of status.
    ///
    /// [`Self::get_by_client_id`] filters `status = 'active'` because it backs
    /// authentication. Registration needs the status-agnostic view: since PR-02
    /// an agent client registers `pending`, so an active-only lookup cannot see
    /// it, and `POST /oauth/register` would fall through to `create` and raise a
    /// duplicate-`client_id` 500 instead of the documented idempotent 200.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(pool))]
    pub async fn get_by_client_id_any_status(
        pool: &PgPool,
        client_id: &str,
    ) -> Result<Option<OAuthClientRow>, DbError> {
        let row =
            sqlx::query_as::<_, OAuthClientRow>("SELECT * FROM oauth_clients WHERE client_id = $1")
                .bind(client_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(row)
    }

    /// Converge ONE canonical client's scope arrays, by its row id, onto the
    /// definition its name implies, returning `true` when the row actually
    /// changed.
    ///
    /// `bootstrap_canonical_clients` was create-or-skip: it looked a canonical
    /// client up by name and `continue`d on a hit, never reconciling scopes. So
    /// when a release adds a scope to a canonical role — PR-02 adds `groups:write`
    /// and `groups:admin`, which `POST /api/v1/groups` and both member routes now
    /// REQUIRE — every already-bootstrapped instance keeps its old arrays and
    /// 403s, including on the admin client, with no migration or backfill to fix
    /// it. Re-running bootstrap is the operator-facing repair, so bootstrap has
    /// to be convergent rather than merely idempotent.
    ///
    /// Assignment, not union: the canonical names ARE their scope definition
    /// (`epigraph_core::canonical_scopes::scopes_for`), so a drifted row is
    /// drift, not local policy. A deployment that wants a differently-scoped
    /// client should create one under its own name.
    ///
    /// By id, never by name: a name does not identify a row, and the caller has
    /// already established which one is the canonical client.
    ///
    /// `WHERE ... IS DISTINCT FROM` keeps the no-op case a no-op, so `updated_at`
    /// is not churned on every bootstrap run.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the update fails.
    #[instrument(skip(conn))]
    pub async fn reconcile_scopes_by_id_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        scopes: &[String],
    ) -> Result<bool, DbError> {
        let result = sqlx::query(
            "UPDATE oauth_clients SET allowed_scopes = $2, granted_scopes = $2, \
             updated_at = now() \
             WHERE id = $1 \
               AND (allowed_scopes IS DISTINCT FROM $2 OR granted_scopes IS DISTINCT FROM $2)",
        )
        .bind(id)
        .bind(scopes)
        .execute(&mut *conn)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(result.rows_affected() > 0)
    }

    /// `get_by_id` over a borrowed connection, for callers already inside a
    /// transaction (`ensure_for_client`'s callers read the client row back
    /// after linking it).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn get_by_id_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> Result<Option<OAuthClientRow>, DbError> {
        let row = sqlx::query_as::<_, OAuthClientRow>("SELECT * FROM oauth_clients WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(row)
    }

    /// Read one client row and hold its row lock (`FOR UPDATE`) for the rest
    /// of the caller's transaction, so a scope change computed from it cannot
    /// race another writer of the same row.
    ///
    /// Used by `epigraph-operator`'s client verbs (`grant-client-scope`,
    /// `grant-authority-scope`, ...), on the maintenance connection. `oauth_clients` carries no
    /// row-security policy (migration 077 leaves it out on purpose).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn lock_by_id_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> Result<Option<OAuthClientRow>, DbError> {
        let row = sqlx::query_as::<_, OAuthClientRow>(
            "SELECT * FROM oauth_clients WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(row)
    }

    /// Write both scope arrays of one client, as computed by the caller.
    ///
    /// Assignment of exactly what the caller passes: the operator command that
    /// calls this adds or removes ONE scope and hands back every other element
    /// in its original order, so nothing else about the client changes.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the update fails, and
    /// `DbError::NotFound` if no row has `id`.
    #[instrument(skip(conn))]
    pub async fn set_scopes_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        allowed_scopes: &[String],
        granted_scopes: &[String],
    ) -> Result<(), DbError> {
        let result = sqlx::query(
            "UPDATE oauth_clients SET allowed_scopes = $2, granted_scopes = $3, \
             updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(allowed_scopes)
        .bind(granted_scopes)
        .execute(&mut *conn)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        if result.rows_affected() == 0 {
            return Err(DbError::NotFound {
                entity: "OAuthClient".to_string(),
                id,
            });
        }
        Ok(())
    }

    #[instrument(skip(pool))]
    pub async fn update_status(pool: &PgPool, id: Uuid, status: &str) -> Result<(), DbError> {
        sqlx::query("UPDATE oauth_clients SET status = $2, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(status)
            .execute(pool)
            .await
            .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(())
    }

    /// Approve a pending client: `active`, exactly `granted_scopes`, and
    /// `owner_id` = `owner` when one is given.
    ///
    /// An `agent` client must be given its `owner` (the `oauth_clients.id`
    /// that answers for it): `/oauth/register` writes none, and migration
    /// 348's definer refuses an agent approval without one (22004) rather
    /// than keep whatever owner the row holds. Any other client keeps its
    /// owner when `owner` is `None`.
    #[instrument(skip(pool))]
    pub async fn approve(
        pool: &PgPool,
        id: Uuid,
        granted_scopes: &[String],
        approved_by: Uuid,
        owner: Option<Uuid>,
    ) -> Result<(), DbError> {
        // Migration 118: the same UPDATE, in `epigraph_oauth_client_approve`
        // (a SECURITY DEFINER that also writes an `oauth.client_approved`
        // security event); the application role holds no UPDATE here.
        // Migration 188: nor EXECUTE on the definer, so `pool` must be a
        // maintenance (or privileged) pool; on the application role this
        // fails with 42501 and approves nothing. Migration 348: the
        // four-argument overload, which also writes the owner.
        sqlx::query("SELECT public.epigraph_oauth_client_approve($1, $2, $3, $4)")
            .bind(id)
            .bind(granted_scopes)
            .bind(approved_by)
            .bind(owner)
            .execute(pool)
            .await
            .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(())
    }

    #[instrument(skip(pool))]
    pub async fn get_by_owner(
        pool: &PgPool,
        owner_id: Uuid,
    ) -> Result<Vec<OAuthClientRow>, DbError> {
        let rows =
            sqlx::query_as::<_, OAuthClientRow>("SELECT * FROM oauth_clients WHERE owner_id = $1")
                .bind(owner_id)
                .fetch_all(pool)
                .await
                .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(rows)
    }

    #[instrument(skip(pool))]
    pub async fn suspend_by_owner(pool: &PgPool, owner_id: Uuid) -> Result<u64, DbError> {
        let result = sqlx::query(
            "UPDATE oauth_clients SET status = 'suspended', updated_at = now() WHERE owner_id = $1 AND status = 'active'",
        )
        .bind(owner_id)
        .execute(pool)
        .await
        .map_err(|e| DbError::QueryFailed { source: e })?;
        Ok(result.rows_affected())
    }
}
