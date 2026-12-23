//! Operator binary: retire a list of match_candidates and fully retract the
//! evidential edges they promoted.
//!
//! Motivation: a same-source provenance bug in `derive_source_key`
//! (`crates/epigraph-engine/src/matching/source_key.rs`, fixed in
//! `fix/cross-source-same-source-provenance`) let same-paper pairs be promoted
//! as cross-source. A 2026-07-21 audit found 71 promoted `match_candidates`
//! that are same-paper (or otherwise same-source) leaks. This binary retires
//! them.
//!
//! Each candidate goes through the online retirement's own function,
//! `MatchCandidateRepo::retire_conn`: it flips the candidate to `stale`,
//! retracts the matcher edges between its two claims (`valid_to`; the rows
//! stay) and deletes what was derived from them, the `factors` (which no
//! trigger removes), their `bp_messages` and the edges' BBAs.
//!
//! ALL OR NOTHING. The run is one transaction. It locks the listed candidates
//! and their matcher edges, reads the undo record under those locks, writes it
//! to `--dump` and only then retires. If what the retirement changed is not
//! what the record holds, or any candidate fails, nothing is committed.
//!
//! Bulk-only as of the `retire` verdict on
//! `POST /api/v1/match_candidates/:id/decide` and its
//! `decide_match_candidate` MCP twin: single-candidate retirement now has an
//! online path (`MatchCandidateRepo::retire`). What still lives only here is
//! the batch shape — an ids file, a dry run, and the JSON undo dump.
//!
//! BELIEF IS RE-DERIVED IN THE SAME RUN. After the transaction commits, both
//! endpoints of every pair the run actually withdrew something from (a matcher
//! edge retracted, or a derived factor or bp_message deleted) are re-derived
//! from the `mass_functions` that survive
//! (`epigraph_engine::retraction_cascade::cascade_after_edge_withdrawal`:
//! recomputed on `binary_truth`, or the cache vacated to the explicit vacuous
//! value when no BBA on any frame backs the claim), the same re-derivation the online retirement
//! (`epigraph_engine::admin_cascade::apply_match_retire`) runs. A pair that
//! withdrew nothing (a pending or already-retired candidate in a mixed batch)
//! fed no cache and is left alone, as the online path's per-candidate guard
//! leaves it.
//!
//! One gap to the online retirement remains: the re-derivation writes no
//! `security_events` row of its own (the online path's
//! `cascade.belief_rederived`). The retirement does
//! (`match_candidates.bulk_retired`, with `--reason`), in its transaction.
//!
//! Earlier revisions sent the operator to `POST /api/v1/bp/propagate` instead, on the
//! grounds that a matcher promotion writes no `mass_functions` (measured on
//! prod 2026-08-19: 716 `cross_source_matcher` edges, 715 derived `factors`,
//! **0** `mass_functions` keyed on a matcher edge), so a DS
//! recompute reproduces the DS scalars exactly. That is true of the DS output,
//! not of the stored column: a past propagate with `apply_updates: true`
//! overwrote `claims.pignistic_prob` with a value the deleted factor biased,
//! and a later propagate cannot undo it. It builds its variables from the
//! surviving `factors` only, so an endpoint whose only factor was the matcher
//! edge is no longer a variable at all, and scalar BP seeds its priors from
//! the stored (biased) value. Only a DS re-derivation removes it.
//!
//! Scoping (see the design review): edges are matched by CLAIM PAIR + the
//! `properties->>'source' = 'cross_source_matcher'` marker, NOT by
//! `relationship = 'CORROBORATES'` (7 of the 71 are `contradicts` edges) and
//! NOT by `candidate_id` (reversed-duplicate candidates share one edge stamped
//! with only one candidate's id). Every matcher-created edge between a
//! confirmed same-source pair is a leak, so deleting by (pair, source) is both
//! correct and robust.
//!
//! Dry-run by default. `--apply` performs the writes. Both write `--dump`: the
//! full rows, as stored before the run, of every listed candidate, matcher
//! edge, factor, `bp_messages` row and edge BBA. The file is created new, so an
//! undo record is never overwritten: give the dry run and the apply their own.
//!
//! Exit 3 when a listed id is not a candidate (the others are still done, and
//! it is named), 1 on a failure, 0 otherwise.
//!
//! Usage:
//!     retire_match_candidates --ids-file leaked.txt --dump /tmp/planned.json
//!     retire_match_candidates --ids-file leaked.txt --dump /tmp/retired.json \
//!         --affected-out /tmp/affected_claims.txt --apply

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use epigraph_db::MatchCandidateRepo;
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

/// `security_events.event_type` of an applied run.
const EVENT_RETIRED: &str = "match_candidates.bulk_retired";

#[derive(Parser, Debug)]
#[command(
    name = "retire_match_candidates",
    about = "Retire promoted match_candidates and fully retract their evidential edges (edge + factors + bp_messages), flip to stale"
)]
struct Args {
    /// File with one match_candidate UUID per line. Lines starting with `#`
    /// and blank lines are ignored.
    #[arg(long)]
    ids_file: PathBuf,

    /// Where to write the undo record, the JSON of every row the run will
    /// change or changed. Written in BOTH dry-run and apply; must not exist.
    #[arg(long)]
    dump: PathBuf,

    /// Where to write the newline-separated affected claim ids (both endpoints
    /// of every requested candidate), written before anything is applied.
    /// `--apply` re-derives the belief of the subset whose pair it withdrew
    /// something from, and prints that subset should a re-derivation fail.
    #[arg(long)]
    affected_out: Option<PathBuf>,

    /// Perform the writes. Without this flag the tool is a dry-run: it reports
    /// and dumps but does not modify the database.
    #[arg(long)]
    apply: bool,

    /// Why, recorded in the undo record and in the audit row.
    #[arg(
        long,
        default_value = "retired: same-source leak (derive_source_key relational-DOI provenance fix)"
    )]
    reason: String,
}

/// The undo record: every row the run changes, whole, as stored before it.
#[derive(serde::Serialize)]
struct Dump<'a> {
    tool: &'static str,
    mode: &'static str,
    reason: &'a str,
    missing: &'a [Uuid],
    candidates: &'a [Value],
    edges: &'a [Value],
    factors: &'a [Value],
    bp_messages: &'a [Value],
    mass_functions: &'a [Value],
}

/// Rows of `sql` (one `jsonb` column) for the ids `$1`.
async fn images(conn: &mut PgConnection, sql: &str, ids: &[Uuid]) -> anyhow::Result<Vec<Value>> {
    sqlx::query_scalar(sql)
        .bind(ids)
        .fetch_all(conn)
        .await
        .with_context(|| format!("reading the undo record: {sql}"))
}

/// The UUID in `row[key]`.
fn id_in(row: &Value, key: &str) -> anyhow::Result<Uuid> {
    row[key]
        .as_str()
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("no {key} in {row}"))
}

/// The ids of `path`, each once, in id order (the order they are locked in).
fn read_ids(path: &PathBuf) -> anyhow::Result<Vec<Uuid>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.insert(Uuid::parse_str(line)?);
    }
    Ok(out.into_iter().collect())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let ids = read_ids(&args.ids_file)?;
    if ids.is_empty() {
        anyhow::bail!("no candidate ids in {}", args.ids_file.display());
    }
    // Before the database: a path already taken holds an earlier undo record.
    let mut dump = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args.dump)
        .with_context(|| format!("create --dump {} (it must not exist)", args.dump.display()))?;

    // Until the COMMIT is attempted a failure has changed nothing, and an
    // undo record of nothing would only be in the next run's way.
    let mut committing = false;
    let done = run(&args, &ids, &mut dump, &mut committing).await;
    if done.is_err() && !committing {
        let _ = std::fs::remove_file(&args.dump);
    }
    let missing = done?;
    if missing > 0 {
        eprintln!("{missing} requested id(s) were not found (named above)");
        std::process::exit(3);
    }
    Ok(())
}

/// Returns how many of `ids` are not candidates. `committing` is set once the
/// changes may have been committed.
async fn run(
    args: &Args,
    ids: &[Uuid],
    dump: &mut std::fs::File,
    committing: &mut bool,
) -> anyhow::Result<usize> {
    // Corpus-wide, and it writes: the retirement UPDATEs must match the rows
    // the operator named, not the subset an application connection can see.
    // See `epigraph_cli::MaintenancePool`.
    let maint = epigraph_cli::MaintenancePool::connect("retire_match_candidates")
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("Requested retirement of {} candidate id(s).", ids.len());
    let mut tx = maint.pool().begin().await?;

    // Locked from here to the end, so nothing is decided between what the
    // undo record says and what the retirement does.
    let candidates = images(
        &mut tx,
        "SELECT to_jsonb(m) FROM match_candidates m WHERE id = ANY($1) ORDER BY id FOR UPDATE",
        ids,
    )
    .await?;
    let mut found: Vec<(Uuid, String)> = Vec::new();
    let mut pairs: BTreeSet<(Uuid, Uuid)> = BTreeSet::new();
    let mut affected_claims: BTreeSet<Uuid> = BTreeSet::new();
    for c in &candidates {
        let (a, b) = (id_in(c, "claim_a")?, id_in(c, "claim_b")?);
        found.push((
            id_in(c, "id")?,
            c["status"].as_str().unwrap_or("?").to_string(),
        ));
        // Unordered, so reversed candidates collapse to one pair.
        pairs.insert((a.min(b), a.max(b)));
        affected_claims.extend([a, b]);
    }
    let missing: Vec<Uuid> = ids
        .iter()
        .copied()
        .filter(|i| !found.iter().any(|(f, _)| f == i))
        .collect();
    if !missing.is_empty() {
        println!(
            "WARNING: {} requested id(s) not found in match_candidates:",
            missing.len()
        );
        for m in &missing {
            println!("  missing: {m}");
        }
    }
    let non_promoted: Vec<&(Uuid, String)> =
        found.iter().filter(|(_, s)| s != "promoted").collect();
    if !non_promoted.is_empty() {
        println!(
            "NOTE: {} candidate(s) are not currently 'promoted' (status will still be set to stale):",
            non_promoted.len()
        );
        for (id, status) in &non_promoted {
            println!("  {id} status={status}");
        }
    }
    println!(
        "{} candidate(s) -> {} unique claim pair(s), {} affected claim endpoint(s).",
        candidates.len(),
        pairs.len(),
        affected_claims.len()
    );

    // The rows `MatchCandidateRepo::retire_conn` selects, by the same rule:
    // every matcher edge between a listed pair, either way round.
    let found_ids: Vec<Uuid> = found.iter().map(|(id, _)| *id).collect();
    let edges = images(
        &mut tx,
        "SELECT to_jsonb(e) FROM edges e \
          WHERE e.properties->>'source' = 'cross_source_matcher' \
            AND EXISTS (SELECT 1 FROM match_candidates m WHERE m.id = ANY($1) \
                           AND ((e.source_id = m.claim_a AND e.target_id = m.claim_b) \
                             OR (e.source_id = m.claim_b AND e.target_id = m.claim_a))) \
          ORDER BY e.id FOR UPDATE OF e",
        &found_ids,
    )
    .await?;
    let mut rel_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut edge_ids: Vec<Uuid> = Vec::new();
    for e in &edges {
        *rel_counts
            .entry(e["relationship"].as_str().unwrap_or("?"))
            .or_default() += 1;
        edge_ids.push(id_in(e, "id")?);
    }
    println!(
        "Found {} matcher edge(s) to delete. Relationship distribution:",
        edges.len()
    );
    for (rel, n) in &rel_counts {
        println!("  {rel}: {n}");
    }
    let factors = images(
        &mut tx,
        "SELECT to_jsonb(f) FROM factors f WHERE f.properties->>'source_edge_id' = ANY($1::uuid[]::text[]) \
          ORDER BY f.id FOR UPDATE",
        &edge_ids,
    )
    .await?;
    let bp_messages = images(
        &mut tx,
        "SELECT to_jsonb(b) FROM bp_messages b WHERE b.factor_id IN \
           (SELECT id FROM factors WHERE properties->>'source_edge_id' = ANY($1::uuid[]::text[])) FOR UPDATE",
        &edge_ids,
    )
    .await?;
    let mass_functions = images(
        &mut tx,
        "SELECT to_jsonb(m) FROM mass_functions m \
          WHERE m.slot_kind = 'edge' AND m.slot_id = ANY($1) AND m.retracted_at IS NULL \
          ORDER BY m.id FOR UPDATE",
        &edge_ids,
    )
    .await?;

    serde_json::to_writer_pretty(
        &mut *dump,
        &Dump {
            tool: "retire_match_candidates",
            mode: if args.apply { "apply" } else { "dry-run" },
            reason: &args.reason,
            missing: &missing,
            candidates: &candidates,
            edges: &edges,
            factors: &factors,
            bp_messages: &bp_messages,
            mass_functions: &mass_functions,
        },
    )?;
    dump.write_all(b"\n")?;
    dump.sync_all().context("syncing --dump")?;
    println!(
        "Dumped {} candidate(s), {} edge(s), {} factor(s), {} bp_message(s) and {} BBA(s) to {}",
        candidates.len(),
        edges.len(),
        factors.len(),
        bp_messages.len(),
        mass_functions.len(),
        args.dump.display()
    );

    if let Some(ref out) = args.affected_out {
        let body: String = affected_claims
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(out, format!("{body}\n"))?;
        println!(
            "Wrote {} affected claim id(s) to {}",
            affected_claims.len(),
            out.display()
        );
    }

    if !args.apply {
        tx.rollback().await?;
        println!(
            "\nDRY RUN — no writes performed. Re-run with --apply and another --dump to execute."
        );
        return Ok(missing.len());
    }

    let mut retired_edges: BTreeSet<Uuid> = BTreeSet::new();
    let (mut edges_deleted, mut factors_deleted) = (0u64, 0u64);
    let (mut bp_deleted, mut bbas_deleted) = (0u64, 0u64);
    // The endpoints of the pairs this run withdrew something from: the only
    // claims whose cache a removed belief input can have fed. Per candidate,
    // not per batch, so a mixed batch leaves a pending pair's endpoints alone.
    let mut withdrawn_endpoints: BTreeSet<Uuid> = BTreeSet::new();
    for (id, status) in &found {
        let done = MatchCandidateRepo::retire_conn(&mut tx, *id, None, Some(status))
            .await
            .with_context(|| format!("retiring candidate {id}; nothing was committed"))?;
        retired_edges.extend(done.retracted_edges.iter().map(|e| e.edge_id));
        edges_deleted += done.edges_retracted;
        factors_deleted += done.factors_deleted;
        bp_deleted += done.bp_messages_deleted;
        bbas_deleted += done.bbas_invalidated;
        if done.edges_retracted
            + done.factors_deleted
            + done.bp_messages_deleted
            + done.bbas_invalidated
            > 0
        {
            withdrawn_endpoints.extend(done.affected_claims);
        }
    }
    let recorded = (
        edge_ids.iter().copied().collect::<BTreeSet<_>>(),
        factors.len() as u64,
        bp_messages.len() as u64,
        mass_functions.len() as u64,
    );
    let changed = (retired_edges, factors_deleted, bp_deleted, bbas_deleted);
    anyhow::ensure!(
        changed == recorded,
        "the retirement changed rows the undo record does not hold (a concurrent write): \
         changed {changed:?}, recorded {recorded:?}; nothing was committed, run it again"
    );
    epigraph_db::SecurityEventRepository::log_conn(
        &mut tx,
        &epigraph_db::SecurityEventRow {
            id: Uuid::new_v4(),
            event_type: EVENT_RETIRED.to_string(),
            agent_id: None,
            success: Some(true),
            details: serde_json::json!({
                "tool": "retire_match_candidates",
                "reason": args.reason,
                "candidates": found_ids,
                "edges": edge_ids,
                "edges_retracted_now": edges_deleted,
                "factors_deleted": factors_deleted,
                "bp_messages_deleted": bp_deleted,
                "bbas_invalidated": bbas_deleted,
            }),
            ip_address: None,
            user_agent: None,
            correlation_id: None,
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .context("writing the audit row; nothing was committed")?;
    *committing = true;
    tx.commit().await?;

    println!("\nAPPLIED:");
    println!("  bp_messages deleted: {bp_deleted}");
    println!("  factors deleted:     {factors_deleted}");
    println!("  edges deleted:       {edges_deleted}");
    println!("  edge BBAs deleted:   {bbas_deleted}");
    println!("  candidates -> stale: {}", found.len());

    // Re-derive the belief of the endpoints this run withdrew something from,
    // from the `mass_functions` that survive, as the online retirement does
    // (see the module docs for why a BP propagate cannot do this). A pair that
    // withdrew nothing (never promoted, or retired already) fed no cache.
    if withdrawn_endpoints.is_empty() {
        println!("\nNothing was withdrawn, so no belief was re-derived.");
        return Ok(missing.len());
    }
    let endpoints: Vec<Uuid> = withdrawn_endpoints.into_iter().collect();
    let mut session = maint
        .viewer(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .map_err(|e| anyhow::anyhow!("maintenance viewer: {e}"))?;
    let (conn, viewer) = session.split();
    let report = epigraph_engine::retraction_cascade::cascade_after_edge_withdrawal(
        conn,
        viewer,
        &endpoints,
        bbas_deleted,
    )
    .await;
    println!(
        "\nBelief re-derived on the {} affected endpoint(s) from their surviving \
         mass_functions:",
        endpoints.len()
    );
    println!(
        "  recomputed:                   {}",
        report.recomputed.len()
    );
    println!("  cache vacated (no BBA backs): {}", report.unbacked.len());
    println!("  cache left as it was:         {}", report.unchanged.len());
    if !report.errors.is_empty() {
        for e in &report.errors {
            println!("  error: {e}");
        }
        println!("  re-derived endpoint set (the failures are among these):");
        for id in &endpoints {
            println!("    {id}");
        }
        anyhow::bail!(
            "the retirement committed, but {} re-derivation(s) failed. \
             `recompute_claim_belief --input <a file of the ids above>` recomputes \
             the endpoints a BBA backs; it does NOT clear the cache of an endpoint \
             no BBA backs, which still holds the value the retired edge fed",
            report.errors.len()
        );
    }
    Ok(missing.len())
}
