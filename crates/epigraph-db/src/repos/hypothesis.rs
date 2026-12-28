//! The hypothesis lifecycle's own statements: a hypothesis's frame bind, its
//! cached VOI score, its promotion mark, and the scope check its promotion
//! gate reads.
//!
//! These were inline SQL in `epigraph-api/src/routes/hypothesis.rs` and again
//! in `epigraph-cli/src/bin/hypothesis.rs` (backlog 2e64b8a2). Their caller is
//! `epigraph_engine::hypothesis_loop`, which both surfaces run; each statement
//! takes the caller's executor or connection, so the surface keeps deciding the
//! transaction, and row security decides each write there.

use sqlx::PgConnection;
use tracing::instrument;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::{not_sealed_sql, refuse_sealed_edit_conn};
use crate::visibility::Viewer;

/// Statements of the hypothesis lifecycle.
pub struct HypothesisRepository;

impl HypothesisRepository {
    /// Bind a hypothesis to `frame_id` at hypothesis index 0. A bind that is
    /// already there is left as it is (`FrameRepository::assign_claim`
    /// overwrites its index instead).
    ///
    /// # Errors
    /// Returns `DbError` if the insert fails.
    #[instrument(skip(conn))]
    pub async fn bind_frame_conn(
        conn: &mut PgConnection,
        claim_id: Uuid,
        frame_id: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
             VALUES ($1, $2, 0) ON CONFLICT DO NOTHING",
        )
        .bind(claim_id)
        .bind(frame_id)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Cache the VOI score on the hypothesis's claim (`properties.voi_score`),
    /// when `viewer` writes the claim's group (`{WRITABLE:claims}`).
    ///
    /// # Errors
    /// The `claim_sealed` refusal of a sealed claim
    /// ([`refuse_sealed_edit_conn`]); `DbError::WriteRefused` when no row was
    /// changed for another reason; `DbError` if the update fails.
    #[instrument(skip(conn, viewer))]
    pub async fn set_voi_score_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
        score: f64,
    ) -> Result<(), DbError> {
        let sql = viewer.splice_write(
            &format!(
                "UPDATE claims SET properties = properties || $2 \
                  WHERE id = $1 AND {} /* {{WRITABLE:claims}} */",
                not_sealed_sql("claims")
            ),
            3,
        );
        let mut q = sqlx::query(&sql)
            .bind(claim_id)
            .bind(serde_json::json!({ "voi_score": score }));
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        if q.execute(&mut *conn).await?.rows_affected() == 0 {
            refuse_sealed_edit_conn(&mut *conn, claim_id).await?;
            return Err(DbError::WriteRefused {
                entity: "claim".to_string(),
                id: claim_id,
                action: "update".to_string(),
            });
        }
        Ok(())
    }

    /// Remove the cached VOI score from each of `claim_ids` that carries one,
    /// and return how many did. The score is computed for the readers a
    /// hypothesis is created for ([`Self::set_voi_score_conn`]), so an act that
    /// gives a claim another audience drops it in the same transaction.
    ///
    /// Only rows whose group `viewer` writes (`{WRITABLE:claims}`): the caller
    /// has already refused a claim it cannot write.
    ///
    /// # Errors
    /// Returns `DbError` if the update fails.
    #[instrument(skip(conn, viewer))]
    pub async fn clear_voi_scores_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_ids: &[Uuid],
    ) -> Result<u64, DbError> {
        let sql = viewer.splice_write(
            "UPDATE claims SET properties = properties - 'voi_score' \
              WHERE id = ANY($1) AND properties ? 'voi_score' /* {WRITABLE:claims} */",
            2,
        );
        let mut q = sqlx::query(&sql).bind(claim_ids);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.execute(&mut *conn).await?.rows_affected())
    }

    /// Mark the hypothesis promoted unless it already is, and return how many
    /// rows changed.
    ///
    /// Conditional so the promotion gate is atomic (backlog 03b1508f): the
    /// UPDATE takes the claim row's lock, so a promotion that waited on
    /// another one that has since committed changes nothing. `0` means that,
    /// or a claim whose group `viewer` does not write (`{WRITABLE:claims}`); the
    /// caller tells the two apart by reading the standing again.
    ///
    /// # Errors
    /// Returns `DbError` if the update fails; a row-security refusal (`42501`)
    /// is `DbError::QueryFailed` carrying it. The `claim_sealed` refusal of a
    /// sealed claim ([`refuse_sealed_edit_conn`]).
    #[instrument(skip(conn, viewer))]
    pub async fn mark_promoted_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<u64, DbError> {
        let sql = viewer.splice_write(
            &format!(
                "UPDATE claims \
                    SET properties = properties || '{{\"hypothesis_status\": \"promoted\"}}' \
                  WHERE id = $1 \
                    AND properties->>'hypothesis_status' IS DISTINCT FROM 'promoted' \
                    AND {} /* {{WRITABLE:claims}} */",
                not_sealed_sql("claims")
            ),
            2,
        );
        let mut q = sqlx::query(&sql).bind(claim_id);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        let changed = q.execute(&mut *conn).await?.rows_affected();
        if changed == 0 {
            refuse_sealed_edit_conn(&mut *conn, claim_id).await?;
        }
        Ok(changed)
    }

    /// Whether some analysis that concludes on this hypothesis states its
    /// `scope_limitations`.
    ///
    /// The experiment loop writes `concludes` since backlog 6e68279f; analyses
    /// it filed before that carry `provides_evidence`, so both are read.
    ///
    /// An analysis counts only when it also `analyzes` a result of one of this
    /// hypothesis's experiments. `/api/v1/edges` admits `concludes` from any
    /// analysis, and `POST /api/v1/analyses` lets any writer file one with
    /// `scope_limitations`, so without this an outsider could clear
    /// `NoExplicitScope` on a hypothesis it may not write. `analyzes` is not
    /// in the edge route's allow-list: only the gated experiment loop (and the
    /// operator CLI) writes it.
    ///
    /// Both edges count only while in force: a retired link no longer supports
    /// a promotion.
    ///
    /// Takes no viewer. `analyses` (migration 472) and `edges` are under forced
    /// row security, so the caller's stamped connection decides which it sees:
    /// a reader of the hypothesis reads every analysis that concludes on it
    /// alone. It returns one bool about a hypothesis the caller must have read
    /// through the viewer.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    #[instrument(skip(executor))]
    pub async fn has_explicit_scope<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        claim_id: Uuid,
    ) -> Result<bool, DbError> {
        let (stated,): (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM analyses a
                JOIN edges e ON e.source_id = a.id
                            AND e.source_type = 'analysis'
                            AND e.target_id = $1
                            AND e.target_type = 'claim'
                            AND e.relationship IN ('concludes', 'provides_evidence')
                            AND (e.valid_to IS NULL OR e.valid_to > now())
                WHERE a.properties->>'scope_limitations' IS NOT NULL
                  AND a.properties->'scope_limitations' != '[]'::jsonb
                  AND EXISTS (
                      SELECT 1 FROM edges az
                      JOIN experiment_results er ON er.id = az.target_id
                      JOIN experiments x ON x.id = er.experiment_id
                      WHERE az.source_id = a.id
                        AND az.source_type = 'analysis'
                        AND az.target_type = 'experiment_result'
                        AND az.relationship = 'analyzes'
                        AND (az.valid_to IS NULL OR az.valid_to > now())
                        AND x.hypothesis_id = $1
                  )
            )
            "#,
        )
        .bind(claim_id)
        .fetch_one(executor)
        .await?;
        Ok(stated)
    }
}
