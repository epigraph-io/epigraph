//! The hypothesis lifecycle's own statements: the claim a new hypothesis is
//! written as, its frame bind, its cached VOI score, its promotion mark, and
//! the scope check its promotion gate reads.
//!
//! These were inline SQL in `epigraph-api/src/routes/hypothesis.rs` (backlog
//! 04ab6607). Each takes the caller's executor or connection, so the route
//! keeps deciding the transaction: `create_hypothesis` runs its writes on the
//! viewer-stamped `begin_claim_write` transaction and `promote_hypothesis`
//! its own on `write_as`, and row security decides each write there.

use epigraph_crypto::SignedEntity;
use sqlx::PgConnection;
use tracing::instrument;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::v1_claim_signature_to_store;
use crate::repos::EdgeSigningKey;
use crate::visibility::Viewer;
use epigraph_core::TenancyDecl;

/// The claim a new hypothesis is stored as.
#[derive(Debug, Clone, Copy)]
pub struct NewHypothesis<'a> {
    pub statement: &'a str,
    /// The claim's author (`claims.agent_id`).
    pub agent_id: Uuid,
    pub research_question: Option<&'a str>,
    pub search_radius: f64,
    /// The statement's vector as a pgvector literal
    /// ([`crate::pgvector_literal`]), or `None` to store the claim without
    /// one. The CALLER decides whether its provider may fill
    /// `claims.embedding` (backlog 211bd623).
    pub embedding: Option<&'a str>,
}

/// Statements of the hypothesis lifecycle.
pub struct HypothesisRepository;

impl HypothesisRepository {
    /// Insert the claim of a new, active hypothesis (truth value 0.5, label
    /// `hypothesis`) with the tenancy `decl` names, and return its id.
    ///
    /// With `key` the row is attested (backlog 953d5707): a v1 claim signature
    /// over `blake3(statement)` and the key's agent as `signer_id`, which is
    /// not the author. `None` stores it unsigned.
    ///
    /// Always a new row: unlike `ClaimRepository::create_or_get`, an equal
    /// statement is not deduplicated, because two hypotheses with one wording
    /// each carry their own prior, experiments and promotion.
    ///
    /// # Errors
    /// Returns `DbError` if the insert fails, a write-authority refusal
    /// included.
    #[instrument(skip(conn, new, decl, key))]
    pub async fn insert_claim_conn(
        conn: &mut PgConnection,
        new: &NewHypothesis<'_>,
        decl: TenancyDecl,
        key: Option<EdgeSigningKey<'_>>,
    ) -> Result<Uuid, DbError> {
        let digest = epigraph_crypto::ContentHasher::hash(new.statement.as_bytes());
        // Through the store gate every claim INSERT applies (ruling R-34).
        let (signature, signer_id) = match key {
            Some(k) => v1_claim_signature_to_store(
                &k.signer.public_key(),
                &digest,
                Some(k.signer.sign_entity(SignedEntity::Claim, &digest)),
                Some(k.signer_id),
            ),
            None => (None, None),
        };
        let (id,): (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO claims (content, content_hash, agent_id, truth_value, labels, properties, embedding, visibility, owner_group_id, signature, signer_id)
            VALUES ($1, $2, $3, 0.5, ARRAY['hypothesis'], $4, $5::vector, $6, $7, $8, $9)
            RETURNING id
            "#,
        )
        .bind(new.statement)
        .bind(digest.as_slice())
        .bind(new.agent_id)
        .bind(serde_json::json!({
            "hypothesis_status": "active",
            "research_question": new.research_question,
            "search_radius": new.search_radius,
        }))
        .bind(new.embedding)
        .bind(decl.visibility_bind())
        .bind(decl.owner_group_bind())
        .bind(signature)
        .bind(signer_id)
        .fetch_one(&mut *conn)
        .await?;
        Ok(id)
    }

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
    /// `DbError::WriteRefused` when no row was changed; `DbError` if the
    /// update fails.
    #[instrument(skip(conn, viewer))]
    pub async fn set_voi_score_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
        score: f64,
    ) -> Result<(), DbError> {
        let sql = viewer.splice_write(
            "UPDATE claims SET properties = properties || $2 \
              WHERE id = $1 /* {WRITABLE:claims} */",
            3,
        );
        let mut q = sqlx::query(&sql)
            .bind(claim_id)
            .bind(serde_json::json!({ "voi_score": score }));
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        if q.execute(&mut *conn).await?.rows_affected() == 0 {
            return Err(DbError::WriteRefused {
                entity: "claim".to_string(),
                id: claim_id,
                action: "update".to_string(),
            });
        }
        Ok(())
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
    /// is `DbError::QueryFailed` carrying it.
    #[instrument(skip(conn, viewer))]
    pub async fn mark_promoted_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<u64, DbError> {
        let sql = viewer.splice_write(
            "UPDATE claims SET properties = properties || '{\"hypothesis_status\": \"promoted\"}' \
              WHERE id = $1 \
                AND properties->>'hypothesis_status' IS DISTINCT FROM 'promoted' \
                    /* {WRITABLE:claims} */",
            2,
        );
        let mut q = sqlx::query(&sql).bind(claim_id);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.execute(&mut *conn).await?.rows_affected())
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
    /// Takes no viewer. `analyses` has no tenancy columns and no row security,
    /// so there is nothing on it to filter by; `edges` is under forced row
    /// security, so the caller's stamped connection decides which it sees
    /// (`F-SHARD6-A1` in `docs/tenancy/progress.json`). It returns one bool
    /// about a hypothesis the caller must have read through the viewer.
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
