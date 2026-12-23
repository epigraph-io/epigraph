//! The embedding audits, per space (backlog e54da21d): `live_missing`,
//! `stale_present` and `sealed_with_embedding` for every registered embedding
//! space. Read-only; see CLAUDE.md, "Auditing the gap".
//!
//! Prints one line per space, or a JSON array with `--json`. Exits 3 when any
//! space holds a vector of a sealed claim or sealed evidence row, which is a
//! confidentiality violation rather than a gap (2 is a usage error); 0 otherwise.

use anyhow::{anyhow, Context};
use clap::Parser;
use epigraph_db::{EmbeddingSpaceAudit, EmbeddingSpaceRepository};

#[derive(Parser, Debug)]
#[command(
    name = "embedding_audit",
    about = "Report missing, stale and sealed vectors per embedding space"
)]
struct Cli {
    /// PostgreSQL connection URL. `MAINTENANCE_DATABASE_URL` overrides it, as
    /// for the other maintenance bins: the counts are corpus-wide.
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Print a JSON array instead of one line per space.
    #[arg(long)]
    json: bool,
}

fn or_na(n: Option<i64>) -> String {
    n.map_or_else(|| "n/a".to_string(), |n| n.to_string())
}

fn sealed(a: &EmbeddingSpaceAudit) -> bool {
    a.sealed_with_embedding > 0 || a.sealed_evidence_with_embedding.unwrap_or(0) > 0
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    let maint = epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "embedding_audit")
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let session = maint
        .viewer(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
        .await
        .context("mint maintenance viewer")?;
    let mut conn = maint.pool().acquire().await.context("acquire")?;
    let audits = EmbeddingSpaceRepository::audit(&mut conn, session.viewer())
        .await
        .context("audit the embedding spaces")?;

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&audits)?);
    } else {
        for a in &audits {
            println!(
                "space={} store={} live_missing={} stale_present={} sealed_with_embedding={} \
                 sealed_evidence_with_embedding={}",
                a.space,
                a.store,
                or_na(a.live_missing),
                a.stale_present,
                a.sealed_with_embedding,
                or_na(a.sealed_evidence_with_embedding),
            );
        }
    }
    if audits.iter().any(sealed) {
        eprintln!("embedding_audit: a sealed row still carries a plaintext-derived vector");
        std::process::exit(3);
    }
    Ok(())
}
