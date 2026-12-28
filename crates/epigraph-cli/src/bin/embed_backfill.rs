//! Backfill missing primary claim embeddings (`claims.embedding`, 1536d) and
//! hierarchical workflow goal embeddings (`workflows.goal_embedding`, 1536d).
//!
//! The claims leg targets the active recall column. It is distinct from
//! `reembed`, which fills `embedding_3072` for side-by-side large-model
//! experiments.
//!
//! The workflows leg is the recovery path for the workflow write paths, which
//! embed the goal best-effort and leave `goal_embedding` NULL on an embedder
//! failure; see `epigraph_cli::embed_backfill`. Both legs run on every
//! invocation, each limited to `--limit` rows, and the run exits 2 if either
//! leg had a failure.
//!
//! `--space <name>` fills a LOCAL embedding space instead
//! (`claim_embeddings`, migration 420): claims only, embedded by a model served
//! on this host's loopback address, with no external provider involved.
//!
//! A claim that is due to be sealed is held: its text is not sent, and the run
//! reports it. `--send-held` names claims to send all the same. `--space` holds
//! nothing back, since no text leaves the host.

use std::sync::Arc;

use anyhow::{anyhow, Context};
use clap::Parser;
use epigraph_cli::embed_backfill::{
    backfill_claims, backfill_space, backfill_workflow_goal_embeddings, connect_local_space,
    refuse_mock_outside_tests, refuse_unless_it_holds_claims, report_held, WorkflowBackfillSummary,
};
use epigraph_db::{
    ClaimRepository, ClaimVectorRepository, EmbeddingSpaceRepository, WorkflowRepository,
};
use epigraph_embeddings::{
    config::OPENAI_SMALL_SPACE, EmbeddingConfig, EmbeddingService, LoopbackSettings, MockProvider,
    OpenAiProvider,
};

#[derive(Parser)]
#[command(
    name = "embed_backfill",
    about = "Backfill missing primary claim embeddings and hierarchical workflow goal embeddings"
)]
struct Cli {
    /// PostgreSQL connection URL.
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Maximum rows to process this run, applied to each leg (claims,
    /// workflows) independently. Keep this modest on small VMs. With --space
    /// it is the number of vectors stored: a claim that fails or is skipped
    /// does not count, and the run goes on to the claims after it.
    #[arg(long, default_value_t = 500)]
    limit: i64,

    /// Do not write embeddings; only report how many rows each leg would
    /// process. Needs no OpenAI key.
    #[arg(long)]
    dry_run: bool,

    /// Permit deterministic mock embeddings when OPENAI_API_KEY is unset.
    /// For local/CI smoke tests only: refused (exit 1, nothing read or
    /// written) unless the database's name ends in `_test` or
    /// `EPIGRAPH_ENV=test` is set, since a mock vector in a real
    /// `claims.embedding` is served by recall as a real one and is never
    /// refilled.
    #[arg(long)]
    allow_mock: bool,

    /// OpenAI API key for 1536d text-embedding-3-small generation.
    #[arg(long, env = "OPENAI_API_KEY", hide_env_values = true)]
    openai_api_key: Option<String>,

    /// Send the text of these claims to the provider although they are due to
    /// be sealed (in an applied seal plan that has not expired, or opened for a
    /// re-seal). They are taken first. Without it such a claim is held: it is
    /// reported, not sent, and does not count towards --limit. A sealed claim
    /// is never sent.
    #[arg(long, value_name = "CLAIM_ID", num_args = 1.., conflicts_with = "space")]
    send_held: Vec<uuid::Uuid>,

    /// Fill this registered local embedding space (`embedding_spaces.name`)
    /// instead of the OpenAI columns. Only the local model is used: if it
    /// cannot start or does not match the space, the run fails.
    #[arg(long, conflicts_with = "allow_mock")]
    space: Option<String>,

    /// The local model's Text-Embeddings-Inference server, a loopback IP
    /// address, e.g. http://127.0.0.1:8080. Used with --space only.
    #[arg(long, env = "EPIGRAPH_LOCAL_EMBEDDING_URL", hide_env_values = true)]
    local_embedding_url: Option<String>,

    /// The weights file that server loaded; its SHA-256 must be the space's
    /// `weights_hash`. Used with --space only.
    #[arg(long, env = "EPIGRAPH_LOCAL_EMBEDDING_WEIGHTS", hide_env_values = true)]
    local_embedding_weights: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();

    // CLI maintenance bin: the operator is the authority and the work is
    // corpus-wide. See `epigraph_cli::MaintenancePool`.
    //
    // Before PR-15 this bin held a bypass `Viewer` minted from a `ScopedPool`
    // it then discarded, and ran `find_claims_needing_embeddings` and
    // `store_embedding` on a second, ordinary pool from `--database-url`. The
    // viewer suppressed the repo-layer predicate; the connection supplied the
    // RLS-filtered one. Under FORCE that combination silently stops embedding
    // private claims and reports success.
    //
    // `MAINTENANCE_DATABASE_URL` overrides `--database-url` when set; the
    // database-name guard in `maintenance_database_url` refuses the two if they
    // disagree.
    let maint = epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "embed_backfill")
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let session = maint
        .viewer(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
        .await
        .context("mint maintenance viewer")?;
    let viewer = session.viewer();

    run(cli, maint.pool(), viewer).await
}

async fn run(
    cli: Cli,
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
) -> anyhow::Result<()> {
    if let Some(space) = &cli.space {
        return run_space(&cli, space, pool, viewer).await;
    }
    if cli.allow_mock {
        refuse_mock_outside_tests(pool).await?;
    }

    // Select both legs before deciding anything: a dry run, or a run with
    // nothing to do, must report both legs and must not need a provider.
    let claims =
        ClaimRepository::find_claims_needing_embeddings(pool, viewer, &cli.send_held, cli.limit)
            .await
            .context("find claims needing embeddings")?;
    // The maintenance connection reads every `workflows` row (its row
    // security, migration 183, admits the maintenance role), so this leg
    // needs no viewer.
    let workflows = WorkflowRepository::find_needing_goal_embedding(pool, cli.limit)
        .await
        .context("find workflows needing goal embeddings")?;

    if cli.dry_run {
        println!("embed_backfill: {} claims need embeddings", claims.len());
        println!(
            "embed_backfill: {} workflows need goal embeddings",
            workflows.len()
        );
        let mut held = held_claims(pool, viewer).await?;
        held.retain(|(claim, _)| !cli.send_held.contains(claim));
        report_held("embed_backfill", &held);
        return Ok(());
    }

    let provider = if claims.is_empty() && workflows.is_empty() {
        None
    } else {
        Some(build_1536d_provider(cli.openai_api_key, cli.allow_mock)?)
    };

    let claims_failed = match (&provider, claims.is_empty()) {
        // An empty claims leg prints exactly the claims-only bin's line, so a
        // log scraper keyed on it is unaffected by the workflows leg.
        (_, true) | (None, _) => {
            println!("embed_backfill: 0 claims embedded");
            0
        }
        (Some(provider), false) => {
            let (written, failed) =
                backfill_claims(pool, viewer, provider.as_ref(), claims, &cli.send_held).await;
            println!("embed_backfill: {written} claims embedded, {failed} failed");
            failed
        }
    };
    // After the claims leg: a claim held since the selection is among them.
    report_held("embed_backfill", &held_claims(pool, viewer).await?);

    let wf = match &provider {
        Some(provider) if !workflows.is_empty() => {
            backfill_workflow_goal_embeddings(pool, provider.as_ref(), workflows).await
        }
        _ => WorkflowBackfillSummary::default(),
    };
    println!(
        "embed_backfill: {} workflows embedded, {} failed",
        wf.written, wf.failed
    );

    if claims_failed > 0 || wf.failed > 0 {
        std::process::exit(2);
    }
    Ok(())
}

/// The claims owed an embedding that are due to be sealed.
async fn held_claims(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
) -> anyhow::Result<Vec<epigraph_db::HeldClaim>> {
    ClaimRepository::claims_held_for_sealing(pool, viewer)
        .await
        .context("list the claims held for a seal")
}

/// `--space`: fill one local space, claims only.
async fn run_space(
    cli: &Cli,
    name: &str,
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
) -> anyhow::Result<()> {
    let space = EmbeddingSpaceRepository::by_name(pool, name)
        .await
        .context("read the embedding space")?
        .ok_or_else(|| anyhow!("no embedding space named {name:?} is registered"))?;
    // Before the dry run, whose count would be every embeddable claim.
    refuse_unless_it_holds_claims(&space)?;
    if cli.dry_run {
        let claims =
            ClaimVectorRepository::find_claims_missing(pool, viewer, space.id, None, cli.limit)
                .await
                .context("find claims missing from the space")?;
        println!(
            "embed_backfill: {} claims need embeddings in space {name}",
            claims.len()
        );
        return Ok(());
    }
    // Connected even with nothing to embed, so a wrong server or wrong weights
    // fail the run that configures them, not the first later run with work.
    let settings = LoopbackSettings {
        base_url: cli
            .local_embedding_url
            .clone()
            .context("--space needs --local-embedding-url")?,
        weights_path: cli
            .local_embedding_weights
            .clone()
            .context("--space needs --local-embedding-weights")?,
    };
    let provider = connect_local_space(&space, &settings).await?;
    let done = backfill_space(pool, viewer, &provider, space.id, cli.limit).await?;
    println!(
        "embed_backfill: {} claims embedded in space {name}, {} skipped, {} failed",
        done.written, done.skipped, done.failed
    );
    if done.failed > 0 || done.stopped {
        std::process::exit(2);
    }
    Ok(())
}

fn build_1536d_provider(
    openai_api_key: Option<String>,
    allow_mock: bool,
) -> anyhow::Result<Arc<dyn EmbeddingService>> {
    let config = EmbeddingConfig::openai(1536);
    if let Some(key) = openai_api_key.filter(|k| !k.is_empty()) {
        let provider = OpenAiProvider::new(config, key)?;
        tracing::info!(
            provider = "openai",
            space = OPENAI_SMALL_SPACE,
            "Embedding service: OpenAI"
        );
        return Ok(Arc::new(provider));
    }
    if allow_mock {
        tracing::warn!("OPENAI_API_KEY unset; using deterministic mock embeddings");
        return Ok(Arc::new(MockProvider::new(config)));
    }
    anyhow::bail!("OPENAI_API_KEY is required unless --allow-mock is set");
}
