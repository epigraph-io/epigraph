//! Recompute theme centroids and member counts over EVERY member claim, on the
//! maintenance connection (backlog ea506ff9).
//!
//! ```text
//! recompute_theme_centroids [--apply] [--theme-id UUID]...
//! ```
//!
//! A theme has one centroid, shared by all its readers, so it averages every
//! embedded member: public claims and every team's private ones. No
//! request-serving process sees them all, so
//! `POST /api/v1/themes/recompute-centroids` answers 501 naming this binary
//! (operator decision D9). Run it after `scripts/maintain_themes.py`, which
//! moves claims between themes over the API.
//!
//! DRY RUN BY DEFAULT: without `--apply` nothing is written, and the summary
//! lists the themes an `--apply` would write with the count each would get.
//! `--theme-id` (repeatable) limits the run to those themes.
//!
//! `--apply` is one statement in one transaction
//! (`ClaimThemeRepository::recompute_centroids`), bounded at 15 minutes. It
//! holds the global privatization batch lock, so it fails (exit 1, nothing
//! written) while a privatization batch runs; run it again.
//!
//! stdout is one JSON object:
//! `{"applied", "count", "themes": [{"id", "label", "claim_count"}],
//!   "skipped_theme_ids"}`
//! (`skipped_theme_ids`: ids given with `--theme-id` that name no theme with an
//! embedded member; such a theme is left as it is).
//!
//! # Authority
//!
//! `MAINTENANCE_DATABASE_URL` must be SET and its login must bypass row
//! security. Exit 0: done (a dry run included). Exit 1: a refusal or a
//! database error. Exit 2: an argument error.

use anyhow::{anyhow, bail, Context};
use clap::Parser;
use epigraph_db::ClaimThemeRepository;
use serde_json::json;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(
    name = "recompute_theme_centroids",
    about = "Recompute theme centroids and counts over every member claim (dry run unless \
             --apply), on the maintenance connection"
)]
struct Cli {
    /// PostgreSQL connection URL of the application database (names the
    /// database; the work runs on MAINTENANCE_DATABASE_URL, which must be set).
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Write. Without it nothing is written and the summary says what would be.
    #[arg(long)]
    apply: bool,

    /// Only this theme (repeatable). Every theme by default.
    #[arg(long = "theme-id")]
    theme_ids: Vec<Uuid>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    let maint =
        epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "recompute_theme_centroids")
            .await
            .map_err(|e| anyhow!("{e}"))?;
    if maint.dsn_source() != epigraph_db::MaintenanceDsnSource::Configured {
        bail!(
            "recompute_theme_centroids averages every team's claims, so it runs only on an \
             explicitly configured MAINTENANCE_DATABASE_URL; it is unset, and the application DSN \
             is never used for this"
        );
    }
    let mut session = maint
        .viewer(epigraph_db::visibility::SystemReason::ThemeClustering)
        .await
        .context("acquire the maintenance session")?;
    session
        .assert_privileged()
        .await
        .context("the maintenance connection cannot bypass row security")?;
    let (conn, _viewer) = session.split();

    let only = (!cli.theme_ids.is_empty()).then_some(cli.theme_ids.as_slice());
    let themes = if cli.apply {
        ClaimThemeRepository::recompute_centroids(conn, only).await?
    } else {
        ClaimThemeRepository::preview_recompute_centroids(conn, only).await?
    };
    let skipped: Vec<Uuid> = cli
        .theme_ids
        .iter()
        .copied()
        .filter(|id| !themes.iter().any(|t| t.id == *id))
        .collect();

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "applied": cli.apply,
            "count": themes.len(),
            "themes": themes
                .iter()
                .map(|t| json!({"id": t.id, "label": t.label, "claim_count": t.claim_count}))
                .collect::<Vec<_>>(),
            "skipped_theme_ids": skipped,
        }))
        .context("serialize the summary")?
    );
    Ok(())
}
