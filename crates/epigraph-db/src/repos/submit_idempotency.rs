//! Durable idempotency records for `POST /api/v1/submit/packet` (migration
//! 380, backlog 7849aac6).
//!
//! One row per keyed submit that committed, keyed `(principal_id,
//! idempotency_key)`: the response a repeat of the key is answered with. Row
//! security admits a session only to the rows of its own stamped principal, so
//! every function here runs on the caller's stamped connection (a
//! `&mut PgConnection`, never a pool) and an unstamped application session
//! reads and writes nothing.
//!
//! # The protocol (one transaction)
//!
//! 1. [`SubmitIdempotencyRepository::lock`]: a transaction-scoped advisory lock
//!    on `(principal, key)`, so a concurrent submit of the same key waits for
//!    this transaction to end.
//! 2. [`SubmitIdempotencyRepository::find`], after the lock is granted: under
//!    READ COMMITTED it reads a snapshot taken after the lock, so it sees a row
//!    a concurrent submit committed while this one waited. A hit is answered
//!    with the stored response and nothing is written.
//! 3. The submit's own writes.
//! 4. [`SubmitIdempotencyRepository::record`] before COMMIT. The primary key is
//!    the guarantee behind the lock: the INSERT is `ON CONFLICT DO NOTHING` and
//!    reports whether it wrote.
//!
//! An unlocked [`SubmitIdempotencyRepository::find`] before the transaction
//! may answer a hit on its own (a committed row is a committed row); it must
//! not decide a miss.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// Reads and writes `public.submit_idempotency_records`.
pub struct SubmitIdempotencyRepository;

impl SubmitIdempotencyRepository {
    /// Serialize submits of `(principal, key)` until the caller's transaction
    /// ends.
    ///
    /// Must run inside a transaction: on an autocommit connection a
    /// `pg_advisory_xact_lock` is released at the end of its own statement and
    /// serializes nothing. A hash collision between two keys only makes two
    /// unrelated submits wait for each other.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the lock statement fails.
    pub async fn lock(conn: &mut PgConnection, principal: Uuid, key: &str) -> Result<(), DbError> {
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtext('epigraph.submit_idempotency'), \
                    hashtext($1::text || ':' || $2))",
        )
        .bind(principal)
        .bind(key)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The stored response of `(principal, key)`, if a submit with that key
    /// committed. Row security admits only the session principal's own rows,
    /// so asking for another principal's key reads nothing.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database error.
    pub async fn find(
        conn: &mut PgConnection,
        principal: Uuid,
        key: &str,
    ) -> Result<Option<serde_json::Value>, DbError> {
        let row: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT response FROM public.submit_idempotency_records \
              WHERE principal_id = $1 AND idempotency_key = $2",
        )
        .bind(principal)
        .bind(key)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row)
    }

    /// Store `response` for `(principal, key)` on the caller's transaction.
    /// Returns `false`, writing nothing, when the key already has a record.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database error, including the row-security
    /// refusal (42501) of a `principal` that is not the session principal.
    pub async fn record(
        conn: &mut PgConnection,
        principal: Uuid,
        key: &str,
        response: &serde_json::Value,
    ) -> Result<bool, DbError> {
        let wrote: Option<bool> = sqlx::query_scalar(
            "INSERT INTO public.submit_idempotency_records \
                    (principal_id, idempotency_key, response) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (principal_id, idempotency_key) DO NOTHING \
             RETURNING true",
        )
        .bind(principal)
        .bind(key)
        .bind(response)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(wrote.unwrap_or(false))
    }
}
