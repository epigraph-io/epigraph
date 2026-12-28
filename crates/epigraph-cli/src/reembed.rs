//! Idempotent, resumable batch re-embedding from `text-embedding-3-small`
//! (1536d) to `text-embedding-3-large` (3072d).
//!
//! Operates on `claims` and `evidence` tables. Pulls rows whose 3072d column
//! is NULL, generates embeddings via the supplied `EmbeddingService`, and
//! UPDATEs the `embedding_3072` column. Optional checkpoint file (last `id`
//! written, as a UUID string) lets a crashed run resume cheaply.
//!
//! Idempotent: re-running over already-populated rows fetches zero rows
//! (filter is `WHERE embedding_3072 IS NULL`). Resumable: filter
//! `id > $last_id ORDER BY id` continues from the checkpoint UUID.
//!
//! SEALED ROWS ARE NEVER SELECTED. This tool is the documented recovery path
//! for the vector column an unseal does not restore, so it is run deliberately
//! over corpora that contain sealed rows; the exclusion is what makes that
//! safe. See [`ReembedTarget::sealed_predicate`].
//!
//! RETIRED CLAIMS ARE NEVER SELECTED. A retirement (`is_current = false`)
//! nulls both vector columns, which is exactly the `embedding_3072 IS NULL`
//! shape this tool selects on; re-populating it would put a vector back on a
//! retired row (recall at `centroid_dim = 3072` has filtered `is_current`
//! itself only since backlog 7720cb7a; before that, this was the guard),
//! and `chk_deprecated_no_embedding` (migration 144) refuses the write, so one
//! retired row would abort the whole run. The UPDATE re-checks the same
//! predicate, so a claim retired between the fetch and the write is skipped
//! rather than fatal. See [`ReembedTarget::eligible_predicate`].
//!
//! A VECTOR IS STORED ONLY OVER THE TEXT IT WAS COMPUTED FROM. A row edited
//! between the fetch and the write keeps its NULL, so a later run embeds what
//! it says now.
//!
//! A ROW WHOSE CLAIM IS DUE TO BE SEALED IS HELD: not selected, and reported at
//! the end of the run ([`ReembedSummary::held`]), unless the claim is named in
//! [`ReembedConfig::send_held`]. Each batch is selected just before it is sent.
//!
//! THE PLAN OF A WORKFLOW THAT OPTED OUT OF EMBEDDING IS NEVER SELECTED either
//! (`workflows.embed_opt_out`, migration 382): see the same predicate.

use std::path::PathBuf;
use std::sync::Arc;

use sqlx::PgPool;
use uuid::Uuid;

use epigraph_db::repos::privatization::{due_to_be_sealed_sql, due_to_be_sealed_until_sql};
use epigraph_db::HeldClaim;
use epigraph_embeddings::{EmbeddingError, EmbeddingService};

/// Config for a single reembed run.
pub struct ReembedConfig {
    pub target: ReembedTarget,
    pub batch_size: usize,
    pub embedding_provider: Arc<dyn EmbeddingService>,
    pub checkpoint_path: Option<PathBuf>,
    /// Claims whose text is sent although they are due to be sealed. For
    /// evidence, the claims it belongs to.
    pub send_held: Vec<Uuid>,
}

/// Which table to reembed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReembedTarget {
    Claims,
    Evidence,
}

impl ReembedTarget {
    /// Table name in SQL.
    fn table(self) -> &'static str {
        match self {
            Self::Claims => "claims",
            Self::Evidence => "evidence",
        }
    }

    /// Column holding the source text for embedding.
    fn content_column(self) -> &'static str {
        match self {
            // claims.content is the canonical text column.
            Self::Claims => "content",
            // evidence.raw_content is the text column (see migration 001).
            Self::Evidence => "raw_content",
        }
    }

    /// The predicate a row of this table must satisfy to be re-embedded at all.
    ///
    /// For `claims` this is `is_current`: a retired claim must hold no vector
    /// in either ANN column (`chk_deprecated_no_embedding`, widened to
    /// `embedding_3072` by migration 144), so selecting one would both
    /// resurrect it in recall at 3072 and raise 23514 mid-run. `is_current` is
    /// `NOT NULL` (migration 001), so the bare column is the CHECK's admitted
    /// set exactly; no `COALESCE` is needed.
    ///
    /// For `claims` it also excludes the plan of a workflow that opted out of
    /// embedding ([`epigraph_db::NOT_EMBED_OPTED_OUT_PLAN_CLAIM`], backlog
    /// ef753ae9): those claims are unembedded by request, and selecting them
    /// would send their text to the provider. The maintenance login this tool
    /// runs on reads every `workflows` and `edges` row, which that predicate
    /// needs.
    ///
    /// `evidence` has no `is_current` column and no retirement state of its
    /// own, so every evidence row stays eligible.
    fn eligible_predicate(self) -> String {
        match self {
            Self::Claims => format!(
                "is_current AND {}",
                epigraph_db::NOT_EMBED_OPTED_OUT_PLAN_CLAIM
            ),
            Self::Evidence => "true".to_string(),
        }
    }

    /// The id of the claim a row of this table is, or belongs to.
    fn claim_id(self) -> &'static str {
        match self {
            Self::Claims => "claims.id",
            Self::Evidence => "evidence.claim_id",
        }
    }

    /// The predicate of a row that is owed a vector, held or not.
    fn owed_predicate(self) -> String {
        format!(
            "embedding_3072 IS NULL AND {} AND length({}) > 0 AND NOT {}",
            self.eligible_predicate(),
            self.content_column(),
            self.sealed_predicate()
        )
    }

    /// The `EXISTS` sub-query identifying a SEALED row of this table.
    ///
    /// # Why this predicate is not optional
    ///
    /// A privatization seal nulls `embedding_3072` and replaces the text column
    /// with a constant-shaped sentinel — `[sealed:<uuid>]` for a claim, a fixed
    /// literal for an evidence row. Both survive `embedding_3072 IS NULL AND
    /// length(<text>) > 0`, so without this clause the selection set is exactly
    /// the sealed population plus the genuinely-unembedded one, and a run would
    /// write a sentinel-derived vector into a live ANN column on every sealed
    /// row. That is `sealed_with_embedding > 0` in CLAUDE.md's audit — the
    /// condition that document calls a page-the-on-call one — and it is durable:
    /// the column is no longer NULL, so no later run revisits the row, and an
    /// unseal leaves it carrying a vector derived from a stub.
    ///
    /// KEYED PER TABLE, which is the part that is easy to get wrong. A claim is
    /// sealed iff `claim_encryption` holds its id; an evidence row is sealed iff
    /// `evidence_encryption` holds ITS OWN id (`evidence_encryption.evidence_id`
    /// is the primary key, migration 060). Keying the evidence case on the
    /// parent claim instead would skip evidence rows that are NOT sealed and
    /// whose plaintext is real — a different set, and the wrong one to exclude.
    fn sealed_predicate(self) -> &'static str {
        match self {
            Self::Claims => {
                "EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = claims.id)"
            }
            Self::Evidence => {
                "EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = evidence.id)"
            }
        }
    }
}

/// Summary of a completed reembed run.
#[derive(Debug, Clone)]
pub struct ReembedSummary {
    pub rows_written: usize,
    /// Rows embedded but not written: edited, retired, opted out or sealed
    /// while they were.
    pub rows_skipped: usize,
    pub batches: usize,
    /// The claims that still have a row owed a vector and are due to be
    /// sealed, each with the time that hold ends by itself (`None`: it has no
    /// end date).
    pub held: Vec<HeldClaim>,
}

#[derive(thiserror::Error, Debug)]
pub enum ReembedError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("embedding provider error: {0}")]
    Provider(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid checkpoint contents: {0}")]
    InvalidCheckpoint(String),
}

impl From<EmbeddingError> for ReembedError {
    fn from(e: EmbeddingError) -> Self {
        Self::Provider(e.to_string())
    }
}

/// Run the reembed loop until no rows remain.
///
/// # Errors
/// Returns an error if the database, embedding provider, or checkpoint I/O fails.
pub async fn run(pool: &PgPool, config: ReembedConfig) -> Result<ReembedSummary, ReembedError> {
    let mut last_id = read_checkpoint(config.checkpoint_path.as_ref())?;
    let mut rows_written = 0_usize;
    let mut rows_skipped = 0_usize;
    let mut batches = 0_usize;

    loop {
        let rows = fetch_batch(pool, &config, last_id).await?;
        if rows.is_empty() {
            break;
        }

        let texts: Vec<&str> = rows.iter().map(|(_, c)| c.as_str()).collect();
        let embeddings = config.embedding_provider.batch_generate(&texts).await?;
        if embeddings.len() != rows.len() {
            return Err(ReembedError::Provider(format!(
                "provider returned {} embeddings for {} inputs",
                embeddings.len(),
                rows.len()
            )));
        }

        for ((row_id, text), embedding) in rows.iter().zip(embeddings.iter()) {
            let pgvec = epigraph_db::pgvector_literal(embedding);
            if update_embedding_3072(pool, config.target, *row_id, text, &pgvec).await? {
                rows_written += 1;
            } else {
                rows_skipped += 1;
            }
        }

        // Advance checkpoint to last id of this batch.
        if let Some(last) = rows.last() {
            last_id = Some(last.0);
            write_checkpoint(config.checkpoint_path.as_ref(), last.0)?;
        }
        batches += 1;

        if rows.len() < config.batch_size {
            // Last partial batch; next loop would return zero anyway.
            break;
        }
    }

    Ok(ReembedSummary {
        rows_written,
        rows_skipped,
        batches,
        held: held_claims(pool, config.target).await?,
    })
}

/// The claims with a row of `target` that is owed a vector and held.
async fn held_claims(pool: &PgPool, target: ReembedTarget) -> Result<Vec<HeldClaim>, ReembedError> {
    let claim = target.claim_id();
    let sql = format!(
        "SELECT DISTINCT {claim}, {until} AS until FROM {table} \
          WHERE {owed} AND {held} \
          ORDER BY until NULLS FIRST, {claim}",
        until = due_to_be_sealed_until_sql(claim),
        table = target.table(),
        owed = target.owed_predicate(),
        held = due_to_be_sealed_sql(claim),
    );
    Ok(sqlx::query_as(&sql).fetch_all(pool).await?)
}

/// Fetch a batch of rows owed a vector, ordered by id, without those whose claim
/// is due to be sealed unless it is named.
async fn fetch_batch(
    pool: &PgPool,
    config: &ReembedConfig,
    last_id: Option<Uuid>,
) -> Result<Vec<(Uuid, String)>, ReembedError> {
    let target = config.target;
    let sql = format!(
        "SELECT id, {content_col} AS content \
         FROM {table} \
         WHERE {owed} \
           AND ($1::uuid IS NULL OR id > $1) \
           AND ({claim} = ANY($3) OR NOT {held}) \
         ORDER BY id \
         LIMIT $2",
        content_col = target.content_column(),
        table = target.table(),
        owed = target.owed_predicate(),
        claim = target.claim_id(),
        held = due_to_be_sealed_sql(target.claim_id()),
    );

    let rows: Vec<(Uuid, String)> = sqlx::query_as(&sql)
        .bind(last_id)
        .bind(i64::try_from(config.batch_size).unwrap_or(i64::MAX))
        .bind(&config.send_held)
        .fetch_all(pool)
        .await?;

    Ok(rows)
}

/// UPDATE one row's `embedding_3072` column, if the row is still eligible and
/// still says `text`, what `pgvec` was computed from.
///
/// Re-checks [`ReembedTarget::eligible_predicate`] at write time because the
/// provider round trip between [`fetch_batch`] and this UPDATE is a window in
/// which a claim can be retired (supersede, deprecate, mark_duplicate, ...).
/// Writing anyway would raise 23514 on `chk_deprecated_no_embedding` and abort
/// the run; the predicate turns it into a zero-row no-op instead.
///
/// Re-checks [`ReembedTarget::sealed_predicate`] for the same window: a row
/// sealed after it was fetched would otherwise reach migration 212's row
/// trigger, whose 42501 aborts the run (and before 212 the vector was written
/// onto ciphertext).
///
/// The predicate is enough only for a seal that committed BEFORE the UPDATE
/// started. A seal that commits while the UPDATE waits on the row lock (the
/// seal's own blanking `UPDATE … embedding = NULL` holds it) is invisible to
/// it: READ COMMITTED re-checks the qual on the new row version against the
/// statement's original snapshot for the encryption table, the 212 trigger
/// then sees the seal with a fresh snapshot, and its 42501 ended the whole run
/// (backlog f9807254). So the row is locked first, in a SEPARATE statement of
/// the same transaction, and the guarded UPDATE takes a fresh snapshot that
/// includes any seal committed during that wait: a zero-row no-op, as
/// `ClaimRepository::store_embedding_if_unsealed` does. Pinned by
/// `epigraph-cli/tests/reembed_concurrent_seal.rs`.
///
/// Returns whether a row was written.
async fn update_embedding_3072(
    pool: &PgPool,
    target: ReembedTarget,
    id: Uuid,
    text: &str,
    pgvec: &str,
) -> Result<bool, ReembedError> {
    let table = target.table();
    let content_col = target.content_column();
    let eligible = target.eligible_predicate();
    let sealed = target.sealed_predicate();
    let mut tx = pool.begin().await?;

    // The lock, as its own statement (see above).
    sqlx::query(&format!("SELECT 1 FROM {table} WHERE id = $1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

    let sql = format!(
        "UPDATE {table} SET embedding_3072 = $1::vector \
          WHERE id = $2 AND {content_col} = $3 AND {eligible} AND NOT {sealed}"
    );
    let done = sqlx::query(&sql)
        .bind(pgvec)
        .bind(id)
        .bind(text)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(done.rows_affected() > 0)
}

fn read_checkpoint(path: Option<&PathBuf>) -> Result<Option<Uuid>, ReembedError> {
    let Some(path) = path else { return Ok(None) };
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let id = Uuid::parse_str(trimmed).map_err(|e| {
        ReembedError::InvalidCheckpoint(format!("expected UUID, got {trimmed}: {e}"))
    })?;
    Ok(Some(id))
}

fn write_checkpoint(path: Option<&PathBuf>, id: Uuid) -> Result<(), ReembedError> {
    let Some(path) = path else { return Ok(()) };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, id.to_string())?;
    Ok(())
}
