//! `epigraph-cli reembed` — Idempotent batch re-embedding of claims/evidence
//! at 3072d (text-embedding-3-large).
//!
//! Usage:
//!   reembed --target claims [--batch 256] [--checkpoint-file PATH]
//!   reembed --target evidence [--batch 256] [--checkpoint-file PATH]
//!
//! Needs `OPENAI_API_KEY`: without it, or when the provider cannot be built,
//! nothing is written and the exit status is 1. `--allow-mock` writes
//! deterministic vectors that mean nothing instead, on a test database only
//! (`epigraph_cli::embed_backfill::mock_allowed`): this tool fills NULL
//! columns, so it would never replace one.
//!
//! A claim that is due to be sealed is held, for `evidence` with all of its
//! rows: not sent, and reported at the end. `--send-held` names claims to send all
//! the same. An evidence row left open under a sealed claim is held too, and
//! nothing sends it; the report counts such rows.
//!
//! `DATABASE_URL` is required.

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

use epigraph_cli::embed_backfill::{refuse_mock_outside_tests, report_held};
use epigraph_cli::reembed::{run, ReembedConfig, ReembedTarget};
use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider, OpenAiProvider};

#[derive(Parser)]
#[command(
    name = "reembed",
    about = "Re-embed claims or evidence at 3072d (text-embedding-3-large)"
)]
struct Cli {
    /// Target table: claims or evidence
    #[arg(long)]
    target: String,
    /// Rows per batch
    #[arg(long, default_value = "256")]
    batch: std::num::NonZeroUsize,
    /// Optional checkpoint file for resume
    #[arg(long)]
    checkpoint_file: Option<PathBuf>,
    /// Permit deterministic mock vectors when OPENAI_API_KEY is unset. For
    /// tests only: refused unless the database's name ends in `_test` or
    /// `EPIGRAPH_ENV=test` is set.
    #[arg(long)]
    allow_mock: bool,
    /// Send the text of these claims (with --target evidence, of their
    /// evidence) although they are due to be sealed. Without it such a claim is
    /// held: reported and not sent. A sealed row, and the evidence of a sealed
    /// claim, is never sent.
    #[arg(long, value_name = "CLAIM_ID", num_args = 1..)]
    send_held: Vec<uuid::Uuid>,
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();

    let target = match cli.target.as_str() {
        "claims" => ReembedTarget::Claims,
        "evidence" => ReembedTarget::Evidence,
        other => {
            eprintln!("--target must be 'claims' or 'evidence' (got '{other}')");
            std::process::exit(2);
        }
    };

    let provider = build_3072d_provider(cli.allow_mock).unwrap_or_else(|e| {
        eprintln!("reembed: {e}; nothing was written");
        std::process::exit(1);
    });

    // Corpus-wide backfill of `embedding_3072`, and it writes.
    // See `epigraph_cli::MaintenancePool`.
    let maint = epigraph_cli::MaintenancePool::connect("reembed")
        .await
        .unwrap_or_else(|e| {
            eprintln!("connect failed: {e}");
            std::process::exit(1);
        });
    let pool = maint.pool().clone();

    if cli.allow_mock {
        if let Err(e) = refuse_mock_outside_tests(&pool).await {
            eprintln!("reembed: {e}");
            std::process::exit(1);
        }
    }

    let summary = run(
        &pool,
        ReembedConfig {
            target,
            batch_size: cli.batch.get(),
            embedding_provider: provider,
            checkpoint_path: cli.checkpoint_file.clone(),
            send_held: cli.send_held,
        },
    )
    .await
    .unwrap_or_else(|e| {
        eprintln!("reembed failed: {e}");
        std::process::exit(1);
    });

    println!(
        "reembed: {} rows in {} batches (target={:?})",
        summary.rows_written, summary.batches, target,
    );
    if summary.rows_skipped > 0 {
        println!(
            "reembed: {} rows not written: changed, retired or sealed while they were being \
             embedded. Run again without --checkpoint-file for those still owed a vector.",
            summary.rows_skipped
        );
    }
    if summary.held_rows > 0 {
        println!(
            "reembed: {} rows held: text not sent ({} of them under a sealed claim)",
            summary.held_rows, summary.held_under_sealed_claim
        );
    }
    report_held("reembed", &summary.held);
    if summary.held_rows > 0 && cli.checkpoint_file.is_some() {
        println!("reembed: a later run reaches the held rows without --checkpoint-file only.");
    }
}

/// Build the 3072d embedding provider. Prefers OpenAI text-embedding-3-large
/// when `OPENAI_API_KEY` is set; MockProvider only when it is not and
/// `allow_mock` is.
fn build_3072d_provider(allow_mock: bool) -> Result<Arc<dyn EmbeddingService>, String> {
    let mut config = EmbeddingConfig::openai(3072);
    // Override the default model (text-embedding-3-small) to text-embedding-3-large.
    if let epigraph_embeddings::config::ProviderConfig::OpenAi {
        ref mut model,
        api_base_url: _,
    } = config.provider
    {
        *model = "text-embedding-3-large".to_string();
    }

    if let Ok(key) = std::env::var("OPENAI_API_KEY") {
        if !key.is_empty() {
            let provider = OpenAiProvider::new(config, key)
                .map_err(|e| format!("the OpenAI provider cannot be built: {e}"))?;
            tracing::info!("reembed provider: OpenAI text-embedding-3-large (3072d)");
            return Ok(Arc::new(provider));
        }
    }
    if !allow_mock {
        return Err("OPENAI_API_KEY is required unless --allow-mock is set".to_string());
    }
    tracing::warn!(
        "OPENAI_API_KEY not set; using MockProvider — embeddings will be deterministic but not semantically meaningful"
    );
    Ok(Arc::new(MockProvider::new(config)))
}
