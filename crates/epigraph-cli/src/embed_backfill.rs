//! The `workflows.goal_embedding` leg of the `embed_backfill` CLI, and its
//! local-space mode ([`connect_local_space`], [`backfill_space`]).
//!
//! Every hierarchical-workflow write path (`ingest_workflow`,
//! `improve_workflow_hierarchy`, `store_workflow`, and the HTTP ingest routes)
//! embeds the goal best-effort: an embedder failure logs a warning and leaves
//! the row's `goal_embedding` NULL, on the stated assumption that "embedding is
//! recoverable via backfill". This module is that backfill. Without it a NULL
//! row is permanently invisible to the three embedding searches over
//! `workflows`, which all filter `goal_embedding IS NOT NULL`.
//!
//! It embeds exactly `workflows.goal`, the text the write paths embed, so a
//! backfilled row lands where a write-path row would.

use sqlx::PgPool;
use uuid::Uuid;

use anyhow::{bail, Context};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    BackfillText, ClaimRepository, ClaimVectorRepository, EmbeddingSpaceRepository, HeldClaim,
    RegisteredSpace, WorkflowRepository,
};
use epigraph_embeddings::{
    EmbeddingError, EmbeddingService, LocalSpace, LoopbackProvider, LoopbackSettings,
};

/// The claims leg: embed and store each claim of `rows`, as selected by
/// [`ClaimRepository::find_claims_needing_embeddings`]. Returns
/// `(written, failed)`.
///
/// Each text is read again just before it is sent, not taken from `rows`, which
/// can be hours old by then. A claim no longer owed a vector is not sent, and
/// counts as neither: another writer may have embedded it. So does one that
/// was edited, retired or embedded while the provider answered: its vector is
/// not stored ([`ClaimRepository::store_backfilled_embedding`]), and one still
/// owed is selected by the next run.
///
/// Neither is a claim that a seal came to hold since the selection sent, unless
/// it is named in `send_held`.
pub async fn backfill_claims(
    pool: &PgPool,
    viewer: &Viewer,
    provider: &dyn EmbeddingService,
    rows: Vec<(Uuid, String)>,
    send_held: &[Uuid],
) -> (usize, usize) {
    let mut written = 0usize;
    let mut failed = 0usize;

    for (claim_id, _) in rows {
        let text = ClaimRepository::claim_text_to_backfill(pool, viewer, claim_id, send_held).await;
        let content = match text {
            Ok(BackfillText::Send(content)) => content,
            Ok(BackfillText::Held) => {
                eprintln!("{claim_id}: not sent: due to be sealed");
                continue;
            }
            Ok(BackfillText::NotOwed) => {
                eprintln!("{claim_id}: not sent: no longer owed an embedding");
                continue;
            }
            Err(e) => {
                failed += 1;
                eprintln!("{claim_id}: read failed: {e}");
                continue;
            }
        };
        match provider.generate(&content).await {
            Ok(embedding) => {
                let pgvec = epigraph_db::pgvector_literal(&embedding);
                match ClaimRepository::store_backfilled_embedding(
                    pool, viewer, claim_id, &content, &pgvec,
                )
                .await
                {
                    Ok(true) => written += 1,
                    Ok(false) => {
                        eprintln!("{claim_id}: not stored: changed while it was being embedded");
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("{claim_id}: store failed: {e}");
                    }
                }
            }
            Err(e) => {
                failed += 1;
                eprintln!("{claim_id}: embedding failed: {e}");
            }
        }
    }
    (written, failed)
}

/// Report the claims `tool` did not send because a seal is planned for them:
/// their number on stdout, each claim on stderr with the time its hold ends.
/// Nothing is printed when there is none.
pub fn report_held(tool: &str, held: &[HeldClaim]) {
    if held.is_empty() {
        return;
    }
    println!(
        "{tool}: {} claims held: due to be sealed, text not sent (listed on stderr; \
         --send-held <CLAIM_ID> sends one all the same)",
        held.len()
    );
    for (claim, until) in held {
        match until {
            Some(t) => eprintln!("{claim}: held until {}", t.to_rfc3339()),
            None => eprintln!("{claim}: held with no end date: opened for a re-seal"),
        }
    }
}

/// Outcome of one run of the workflows leg.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkflowBackfillSummary {
    /// Rows selected (NULL `goal_embedding`, non-blank goal), at most `limit`.
    pub candidates: usize,
    /// Rows whose `goal_embedding` this run wrote.
    pub written: usize,
    /// Rows that could not be embedded or written; they stay NULL.
    pub failed: usize,
}

/// Embed and store the goal of each `(id, goal)` row, as selected by
/// [`WorkflowRepository::find_needing_goal_embedding`].
///
/// The caller selects first so that it can report a dry run, or skip building
/// a provider when there is nothing to do, without this function. Per-row
/// failures (embedding error, write error, or a row deleted since the select)
/// are counted in `failed` and logged to stderr; they never abort the run, and
/// the row stays NULL for the next one. Each goal is read again just before it
/// is sent. One that another writer filled, or that was opted out, since the
/// select is not sent and counts as neither written nor failed, as in
/// [`backfill_claims`].
pub async fn backfill_workflow_goal_embeddings(
    pool: &PgPool,
    provider: &dyn EmbeddingService,
    rows: Vec<(Uuid, String)>,
) -> WorkflowBackfillSummary {
    let mut summary = WorkflowBackfillSummary {
        candidates: rows.len(),
        ..WorkflowBackfillSummary::default()
    };
    for (workflow_id, _) in rows {
        let goal = match WorkflowRepository::goal_to_backfill(pool, workflow_id).await {
            Ok(Some(goal)) => goal,
            Ok(None) => {
                match WorkflowRepository::exists(pool, workflow_id).await {
                    Ok(true) => {
                        eprintln!("workflow {workflow_id}: not sent: no longer owed an embedding");
                    }
                    Ok(false) => {
                        summary.failed += 1;
                        eprintln!("workflow {workflow_id}: not sent: the row is gone");
                    }
                    Err(e) => {
                        summary.failed += 1;
                        eprintln!("workflow {workflow_id}: read failed: {e}");
                    }
                }
                continue;
            }
            Err(e) => {
                summary.failed += 1;
                eprintln!("workflow {workflow_id}: read failed: {e}");
                continue;
            }
        };
        match provider.generate(&goal).await {
            Ok(embedding) => {
                match WorkflowRepository::set_goal_embedding(pool, workflow_id, &embedding).await {
                    Ok(n) if n > 0 => summary.written += 1,
                    Ok(_) => {
                        summary.failed += 1;
                        eprintln!("workflow {workflow_id}: store affected 0 rows");
                    }
                    Err(e) => {
                        summary.failed += 1;
                        eprintln!("workflow {workflow_id}: store failed: {e}");
                    }
                }
            }
            Err(e) => {
                summary.failed += 1;
                eprintln!("workflow {workflow_id}: embedding failed: {e}");
            }
        }
    }
    summary
}

/// Whether `--allow-mock` may run against the database named `database`:
/// only a test database, i.e. one whose name ends in `_test`, or any
/// database when `EPIGRAPH_ENV` is exactly `test` (backlog bb710d7b).
///
/// The backfills (`embed_backfill`, `reembed`) select rows whose embedding is
/// NULL, so a mock vector written to a real vector column is
/// never replaced, and every recall search ranks it as if it were real. The
/// flag used to log a WARN and write them wherever it pointed.
#[must_use]
pub fn mock_allowed(database: &str, epigraph_env: Option<&str>) -> bool {
    database.ends_with("_test") || epigraph_env == Some("test")
}

/// Refuse `--allow-mock` unless [`mock_allowed`] admits the database `pool`
/// is connected to: the maintenance connection, which is the one that
/// writes (`MAINTENANCE_DATABASE_URL` overrides `--database-url`). Runs
/// before anything is read, and refuses whether or not a key is set: the
/// flag is the hazard (an empty `OPENAI_API_KEY` falls back to mock).
///
/// # Errors
/// The refusal, or a failure to read the database's name.
pub async fn refuse_mock_outside_tests(pool: &PgPool) -> anyhow::Result<()> {
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .context("read the database name for the --allow-mock check")?;
    let env = std::env::var("EPIGRAPH_ENV").ok();
    if mock_allowed(&database, env.as_deref()) {
        return Ok(());
    }
    anyhow::bail!(
        "--allow-mock refused: database {database:?} is not a test database (its name \
         does not end in _test and EPIGRAPH_ENV is not test). Mock vectors written there \
         would be served by recall as real embeddings and never refilled; set \
         OPENAI_API_KEY instead. Nothing was read or written."
    )
}

/// Refuses a space whose vectors are not computed from claims (`holds`,
/// migration 449): this backfill embeds claim text, and every claim would be
/// counted as missing from such a space.
///
/// # Errors
/// As above.
pub fn refuse_unless_it_holds_claims(space: &RegisteredSpace) -> anyhow::Result<()> {
    if !space.holds_claims() {
        bail!(
            "embedding space {} holds {}, not claims",
            space.name,
            space.holds
        );
    }
    Ok(())
}

/// The provider of the local embedding space `space`, checked against it.
///
/// Refuses a space that does not hold claims, is not `local` or is retired, and whatever
/// [`LoopbackProvider::connect`] refuses. It never selects another provider.
///
/// # Errors
/// As above.
pub async fn connect_local_space(
    space: &RegisteredSpace,
    settings: &LoopbackSettings,
) -> anyhow::Result<LoopbackProvider> {
    refuse_unless_it_holds_claims(space)?;
    if space.retired_at.is_some() {
        bail!("embedding space {} is retired", space.name);
    }
    let Some(weights_hash) = space
        .weights_hash
        .clone()
        .filter(|_| space.provider == "local")
    else {
        bail!(
            "embedding space {} belongs to provider {}, not to a local model",
            space.name,
            space.provider
        );
    };
    let provider = LoopbackProvider::connect(
        LocalSpace {
            name: space.name.clone(),
            model: space.model.clone(),
            dimension: usize::try_from(space.dimension).context("space dimension")?,
            weights_hash,
        },
        settings,
    )
    .await
    .with_context(|| format!("local embedding provider for space {}", space.name))?;
    tracing::info!(
        provider = "local",
        model = %space.model,
        space = %space.name,
        dim = space.dimension,
        "Embedding service: local model over loopback"
    );
    Ok(provider)
}

/// Outcome of [`backfill_space`] over the claims it tried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpaceBackfillSummary {
    pub written: usize,
    /// Claims no longer owed a vector when their turn came, or when it was
    /// stored.
    pub skipped: usize,
    /// Each one is named on stderr.
    pub failed: usize,
    /// The run ended early, for a reason given on stderr.
    pub stopped: bool,
}

/// Requests in a row that got no answer before the run asks whether the
/// provider is still there. Each can take the provider's whole timeout.
const UNANSWERED_BEFORE_PROBE: usize = 3;

/// Embed the claims owed a vector in `space` with `provider`, oldest first,
/// until `limit` are stored or none is left.
///
/// A claim that fails or is skipped does not count towards `limit`: the run goes
/// on to the claims after it, so a claim that fails every time cannot hold up
/// the ones behind it. When a whole page fails, or
/// [`UNANSWERED_BEFORE_PROBE`] requests in a row get no answer, the run asks
/// whether the provider still answers and stops if it does not. It also stops
/// when the space is retired.
///
/// # Errors
/// When the space or a page of claims cannot be read.
pub async fn backfill_space(
    pool: &PgPool,
    viewer: &Viewer,
    provider: &dyn EmbeddingService,
    space: Uuid,
    limit: i64,
) -> anyhow::Result<SpaceBackfillSummary> {
    let mut summary = SpaceBackfillSummary::default();
    let wanted = usize::try_from(limit).context("--limit must not be negative")?;
    let mut after = None;
    let mut unanswered = 0;
    'run: while summary.written < wanted {
        let page = ClaimVectorRepository::find_claims_missing(pool, viewer, space, after, limit)
            .await
            .context("find claims missing from the space")?;
        if page.is_empty() {
            break;
        }
        let before = summary;
        for claim in &page {
            if summary.written == wanted {
                break;
            }
            if !EmbeddingSpaceRepository::is_live(pool, space)
                .await
                .context("read the embedding space")?
            {
                eprintln!("stopped: the embedding space is retired");
                summary.stopped = true;
                break 'run;
            }
            if embed_and_store(pool, viewer, provider, space, claim.id, &mut summary).await {
                unanswered = 0;
                continue;
            }
            unanswered += 1;
            if unanswered == UNANSWERED_BEFORE_PROBE {
                unanswered = 0;
                if !still_answers(provider).await {
                    summary.stopped = true;
                    break 'run;
                }
            }
        }
        if summary.written == before.written
            && summary.failed > before.failed
            && !still_answers(provider).await
        {
            summary.stopped = true;
            break;
        }
        after = page.last().copied();
    }
    Ok(summary)
}

/// Whether `provider` embeds a probe text; if not, says so on stderr.
async fn still_answers(provider: &dyn EmbeddingService) -> bool {
    match provider.health_check().await {
        Ok(()) => true,
        Err(e) => {
            eprintln!("stopped: the embedding provider no longer answers: {e}");
            false
        }
    }
}

/// Embed `claim`, store its vector in `space` and count the outcome in
/// `summary`. A failure is logged to stderr with the claim's id.
///
/// The text is read here, not with the page, so a claim that was retired,
/// sealed, opted out or marked as telemetry before its turn is not sent. One
/// that leaves the population or is edited during its own request has been sent;
/// its vector is not stored, and an edited one is still owed one.
///
/// `false` when the provider gave no answer (a timeout or a lost connection).
async fn embed_and_store(
    pool: &PgPool,
    viewer: &Viewer,
    provider: &dyn EmbeddingService,
    space: Uuid,
    claim: Uuid,
    summary: &mut SpaceBackfillSummary,
) -> bool {
    let text = match ClaimVectorRepository::text_if_missing(pool, viewer, claim, space).await {
        Ok(Some(text)) => text,
        Ok(None) => {
            summary.skipped += 1;
            return true;
        }
        Err(e) => {
            summary.failed += 1;
            eprintln!("{claim}: read failed: {e}");
            return true;
        }
    };
    let vector = match provider.generate(&text).await {
        Ok(v) => epigraph_db::pgvector_literal(&v),
        Err(e) => {
            summary.failed += 1;
            eprintln!("{claim}: embedding failed: {e}");
            return !matches!(e, EmbeddingError::NetworkError(_));
        }
    };
    match ClaimVectorRepository::store_if_missing(pool, claim, space, &text, &vector).await {
        Ok(true) => summary.written += 1,
        Ok(false) => summary.skipped += 1,
        Err(e) => {
            summary.failed += 1;
            eprintln!("{claim}: store failed: {e}");
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::mock_allowed;

    /// Backlog bb710d7b: `--allow-mock` runs on a test database only.
    #[test]
    fn allow_mock_is_admitted_on_a_test_database_only() {
        assert!(mock_allowed("epigraph_test", None));
        assert!(mock_allowed("x_test", Some("production")));
        assert!(mock_allowed("_sqlx_test_1", Some("test")));
        assert!(mock_allowed("epigraph", Some("test")));
        for (db, env) in [
            ("epigraph", None),
            ("epigraph", Some("production")),
            ("epigraph", Some("development")),
            ("epigraph", Some("Test")),
            ("epigraph", Some("")),
            ("_sqlx_test_1", None),
            ("x_test_y", None),
            ("test", None),
            ("epigraph_TEST", None),
        ] {
            assert!(!mock_allowed(db, env), "{db:?} with EPIGRAPH_ENV={env:?}");
        }
    }
}
