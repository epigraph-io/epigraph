//! Operator binary: un-mark one duplicate on the maintenance connection
//! (backlog e8113079).
//!
//! # Why a CLI
//!
//! An un-mark is the dedup's act and its reversal together: it makes the
//! duplicate current again AND moves back the edges, mass functions and frame
//! bindings the dedup's repair moved across every writer's rows. Both run in
//! ONE transaction on a privileged maintenance connection
//! (`epigraph_engine::admin_cascade::apply_unmark`), because a committed act
//! whose reversal failed would leave a current claim with its edges still on
//! the canonical, so an un-mark has no deferred form for the replay timer to
//! complete. Operator decision D9 keeps that connection out of every
//! request-serving process, so MCP `unmark_duplicate` and HTTP
//! `POST /api/v1/claims/:id/undedup` both refuse there with nothing written.
//! This binary is where an operator runs the un-mark instead, as
//! `sweep_semantic_duplicates` is where the sweep runs.
//!
//! # What it does
//!
//! `--claim-id <dup>` names one marked duplicate; `--canonical` and
//! `--identity-edge` optionally pin WHICH mark is meant (a claim marked since
//! onto another claim, or marked again, is refused). One run un-marks one
//! duplicate; a chain of marks takes one run each, from the canonical end.
//!
//! The target is checked first, read-only, before anything is written: the
//! claim is a marked duplicate, of the expected canonical, still carrying the
//! expected identity edge (and, named or not, an in-force identity edge to
//! its canonical), has a current canonical to be restored against
//! (`ClaimRepository::unmark_chain_conn`; a canonical superseded or
//! consolidated since is followed to its current replacement, operator ruling
//! R-11, and one that is itself still a marked duplicate is refused), and has
//! something the act can reverse the mark from: a revert record, an open
//! cascade, or a backfilled legacy identity edge
//! (`admin_cascade::predict_no_record`, the act's `NoRecord` refusal). If it
//! is refused, the report says why and nothing is written. The act reads the
//! chain again when it commits, so the `--apply` report's
//! `current_canonical_id` is the canonical it was restored against, which a
//! write between the check and the act can have moved.
//!
//! DRY RUN BY DEFAULT: without `--apply` it prints that check and writes
//! nothing. With `--apply`, the un-mark is
//! `admin_cascade::apply_unmark` (act, reversal and an applied `undedup` audit
//! row naming `--acting-agent`, atomically, then the belief re-derivation),
//! followed by a best-effort re-embedding of the restored claim (CLAUDE.md's
//! write-path rule; with no `OPENAI_API_KEY` it reports `embedded: false` and
//! `embed_backfill` fills it later). The run holds the cascade replay's lock
//! throughout, so a replay cannot apply a mark's pending cascade while it is
//! being un-marked; while a replay holds it, nothing is written.
//!
//! # Authority
//!
//! `MAINTENANCE_DATABASE_URL` must be SET (the fallback to `DATABASE_URL` is
//! refused) and its login must bypass row security. `--acting-agent` is
//! REQUIRED and must name an existing agent: it is the operator the audit row
//! attributes the un-mark to (D1).
//!
//! Exit 0: checked (dry run) or un-marked. Exit 1: a refusal, a read failure,
//! or an un-mark that failed (its error is in `steps`).

use anyhow::{anyhow, bail, Context};
use clap::Parser;
use epigraph_core::ClaimId;
use epigraph_db::visibility::Viewer;
use epigraph_db::ClaimRepository;
use epigraph_engine::admin_cascade::{self, CascadeCause, CascadeTrigger};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(
    name = "unmark_duplicate",
    about = "Un-mark a duplicate, audited, on the maintenance connection"
)]
struct Cli {
    /// PostgreSQL connection URL of the application database (names the
    /// database; the work runs on MAINTENANCE_DATABASE_URL, which must be set).
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// The operator agent the un-mark is attributed to in its audit row.
    /// Required.
    #[arg(long, value_name = "AGENT_ID")]
    acting_agent: Uuid,

    /// The marked duplicate to un-mark.
    #[arg(long, value_name = "CLAIM_ID")]
    claim_id: Uuid,

    /// Refuse unless the claim is marked a duplicate of this canonical.
    #[arg(long, value_name = "CLAIM_ID")]
    canonical: Option<Uuid>,

    /// Refuse unless the claim still carries this dedup identity edge (the
    /// mark meant, not a later one).
    #[arg(long, value_name = "EDGE_ID")]
    identity_edge: Option<Uuid>,

    /// Un-mark. Without it, nothing is written.
    #[arg(long)]
    apply: bool,
}

/// What the read-only check found for one target.
struct Checked {
    canonical: Option<Uuid>,
    content: String,
    report: serde_json::Value,
    admissible: bool,
}

/// The read-only check of the un-mark `cli` asks for: the claim, the expected
/// canonical, the expected identity edge, the in-force identity edge the act
/// retracts, then a current canonical to restore it against, then a record to
/// reverse the mark from (the act's `NoRecord` refusal,
/// `admin_cascade::predict_no_record`).
async fn check(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    cli: &Cli,
) -> anyhow::Result<Checked> {
    let dup = cli.claim_id;
    let mut report = serde_json::json!({ "claim_id": dup });
    let refuse = |mut report: serde_json::Value,
                  canonical: Option<Uuid>,
                  content: String,
                  why: String|
     -> anyhow::Result<Checked> {
        report["admissible"] = serde_json::json!(false);
        report["reason"] = serde_json::json!(why);
        Ok(Checked {
            canonical,
            content,
            report,
            admissible: false,
        })
    };
    let claim = ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(dup))
        .await
        .with_context(|| format!("read claim {dup}"))?;
    let Some(claim) = claim else {
        return refuse(
            report,
            None,
            String::new(),
            format!("claim {dup} not found"),
        );
    };
    let content = claim.content.clone();
    let Some(canonical) = claim.supersedes.map(Uuid::from) else {
        return refuse(
            report,
            None,
            content,
            format!("claim {dup} is not a marked duplicate"),
        );
    };
    report["canonical_id"] = serde_json::json!(canonical);
    if let Some(expected) = cli.canonical.filter(|e| *e != canonical) {
        return refuse(
            report,
            Some(canonical),
            content,
            format!("claim {dup} is a duplicate of {canonical}, not of {expected}"),
        );
    }
    if let Some(edge) = cli.identity_edge {
        let live = ClaimRepository::dedup_identity_edge_of(&mut *conn, viewer, dup)
            .await
            .with_context(|| format!("read claim {dup}'s identity edge"))?;
        if live.map(|(id, _)| id) != Some(edge) {
            return refuse(
                report,
                Some(canonical),
                content,
                format!(
                    "claim {dup} no longer carries the mark with identity edge {edge} (it was \
                     un-marked or marked again since)"
                ),
            );
        }
    }
    // The identity edge the act retracts.
    let (identity_edge, legacy_backfill) =
        match ClaimRepository::unmark_identity_edge_conn(&mut *conn, viewer, dup, canonical)
            .await
            .with_context(|| format!("read claim {dup}'s identity edge"))?
        {
            Ok(found) => found,
            Err(why) => {
                return refuse(
                    report,
                    Some(canonical),
                    content,
                    format!("claim {dup} {why}"),
                )
            }
        };
    report["identity_edge"] = serde_json::json!(identity_edge);
    if legacy_backfill {
        report["legacy_mark"] = serde_json::json!(true);
    }
    match ClaimRepository::unmark_chain_conn(&mut *conn, viewer, dup, canonical)
        .await
        .with_context(|| format!("read claim {dup}'s canonical chain"))?
    {
        Ok(chain) => report["chain"] = serde_json::json!(chain),
        Err(why) => {
            return refuse(
                report,
                Some(canonical),
                content,
                format!("claim {dup} {why}"),
            )
        }
    }
    // What the act reverses the mark from: refused at apply when there is
    // nothing (no revert record, no open cascade, not a backfilled legacy
    // mark), so refused here, before anything is written.
    if let Some(refusal) =
        admin_cascade::predict_no_record(&mut *conn, dup, identity_edge, legacy_backfill)
            .await
            .with_context(|| format!("read claim {dup}'s dedup records"))?
    {
        return refuse(
            report,
            Some(canonical),
            content,
            format!("claim {dup}: {refusal}"),
        );
    }
    report["admissible"] = serde_json::json!(true);
    Ok(Checked {
        canonical: Some(canonical),
        content,
        report,
        admissible: true,
    })
}

/// Re-embed a claim made current again, best-effort: `Ok(true)` stored,
/// `Ok(false)` nothing to embed with or the claim is no longer current and
/// unsealed. A failure is logged, never fatal: the un-mark has committed.
async fn embed_restored(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    embedder: Option<&dyn epigraph_embeddings::EmbeddingService>,
    dup: Uuid,
    content: &str,
) -> bool {
    let Some(embedder) = embedder else {
        return false;
    };
    match embedder.generate(content).await {
        Ok(v) => {
            let pgvec = epigraph_db::pgvector_literal(&v);
            match ClaimRepository::store_embedding_if_unsealed(conn, viewer, dup, &pgvec).await {
                Ok(stored) => stored,
                Err(e) => {
                    tracing::warn!(claim = %dup, error = %e, "unmark: embedding not stored");
                    false
                }
            }
        }
        Err(e) => {
            tracing::warn!(claim = %dup, error = %e, "unmark: embedding failed");
            false
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    let maint = epigraph_cli::MaintenancePool::connect_to(&cli.database_url, "unmark_duplicate")
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if maint.dsn_source() != epigraph_db::MaintenanceDsnSource::Configured {
        bail!(
            "unmark_duplicate moves rows back across every writer, so it runs only on an \
             explicitly configured MAINTENANCE_DATABASE_URL; it is unset, and the application \
             DSN is never used for this"
        );
    }
    let mut session = maint
        .viewer(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .context("acquire the maintenance session")?;
    session
        .assert_privileged()
        .await
        .context("the maintenance connection cannot bypass row security")?;
    let (conn, viewer) = session.split();

    let agent = epigraph_db::AgentRepository::get_by_id(
        &mut *conn,
        epigraph_core::AgentId::from_uuid(cli.acting_agent),
    )
    .await
    .context("look up --acting-agent")?;
    if agent.is_none() {
        bail!(
            "--acting-agent {} is not an agent; the un-mark is attributed to it in its audit \
             row, so it must exist",
            cli.acting_agent
        );
    }

    // Checked in a READ ONLY transaction, before anything is written.
    let checked = {
        let mut tx = sqlx::Acquire::begin(&mut *conn)
            .await
            .context("begin the check transaction")?;
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .context("make the check transaction read-only")?;
        let checked = check(&mut tx, viewer, &cli).await?;
        tx.rollback().await.context("end the check transaction")?;
        checked
    };
    if !checked.admissible || !cli.apply {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": !cli.apply,
                "admissible": checked.admissible,
                "unmarks": [checked.report],
            }))
            .context("serialize the check")?
        );
        if !checked.admissible {
            bail!("the un-mark would be refused (see `unmarks`); nothing was written");
        }
        return Ok(());
    }

    // Held for the whole run: a replay cannot apply the mark's pending cascade
    // while it is being un-marked (the un-mark retires it instead).
    use epigraph_db::repos::maintenance_lock;
    if !maintenance_lock::try_take(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY)
        .await
        .context("take the cascade replay's lock")?
    {
        bail!(
            "a cascade replay (replay_deferred_cascades) holds its lock; nothing was written. \
             Run again once it has finished"
        );
    }
    let embedder = epigraph_cli::embedding_service();
    let dup = cli.claim_id;
    let canonical = checked
        .canonical
        .ok_or_else(|| anyhow!("claim {dup} was admitted without a canonical"))?;
    let trigger = CascadeTrigger::new(
        CascadeCause::Undedup,
        Some(cli.acting_agent),
        None,
        dup,
        Some(canonical),
    );
    // The admin viewer is also the "caller" whose view the report is filtered
    // to: the operator's run reads every row.
    let done =
        admin_cascade::apply_unmark(&mut *conn, viewer, viewer, &trigger, dup, canonical).await;
    let failed = done.is_err();
    let mut step = serde_json::json!({
        "step": "unmark",
        "claim_id": dup,
        "canonical": canonical,
        "ok": !failed,
    });
    match done {
        Ok((outcome, belief_cascade)) => {
            let embedded = embed_restored(
                &mut *conn,
                viewer,
                embedder.as_deref(),
                dup,
                &checked.content,
            )
            .await;
            step["result"] = serde_json::json!({
                "canonical_id": outcome.canonical_id,
                "current_canonical_id": outcome.current_canonical_id,
                "embedded": embedded,
                "cascade": outcome.cascade,
                "belief_cascade": belief_cascade,
            });
        }
        Err(e) => step["error"] = serde_json::json!(e.to_string()),
    }
    if let Err(e) = maintenance_lock::release(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY).await {
        // Session-level: released when the connection closes, at the latest.
        tracing::warn!(error = %e, "unmark: the replay lock was not released");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "dry_run": false,
            "status": if failed { "failed" } else { "reverted" },
            "steps": [step],
        }))
        .context("serialize the report")?
    );
    if failed {
        bail!("the un-mark failed; see `steps`");
    }
    Ok(())
}
