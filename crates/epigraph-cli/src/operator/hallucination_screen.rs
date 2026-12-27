//! `hallucination-screen`: report-only screens of stored claims for likely
//! hallucinations (backlog a784836c). Three checks ship so far:
//!
//! * `orphans` (check 5, cross-source corroboration orphans): every CURRENT
//!   claim whose BetP (`claims.pignistic_prob`, the cached pignistic
//!   probability) is above [`ORPHAN_MIN_BETP`] and that has no in-force
//!   `corroborates` edge (either direction, either spelling of the
//!   relationship) the viewer can read. A confident claim nothing
//!   corroborates is the highest-suspicion candidate. A COMPOUND claim is
//!   never listed: its BetP is derived from its atoms (SPEC §7.2), not
//!   evidence of its own, so the atoms are what the screen judges.
//! * `snowballs` (check 4, ignorance-increasing derivation chains): chains of
//!   at least [`SNOWBALL_MIN_CLAIMS`] claims, each supported by the one
//!   before, whose ignorance (`claims.plausibility - claims.belief`, the
//!   cached interval's width) rises by more than [`SNOWBALL_MIN_STEP_RISE`]
//!   at EVERY step. Each claim there is less well known than the premise
//!   it rests on: the shape of an early error carried forward. See "Snowball
//!   chains" below.
//!
//! * `contradictions` (check 2, contradictions within one paper): pairs of
//!   claims of one paper that an in-force edge records as contradicting and
//!   that are BOTH believed. See "Contradictions within one paper" below.
//!
//! # Contradictions within one paper
//!
//! * A pair is two CURRENT, non-compound claims (as in `orphans`) joined by an
//!   in-force, committed `contradicts` or `refutes` edge, in either direction and either
//!   case. Several such edges between two claims are one pair;
//!   `relationships` names each kind once, lower-cased.
//! * Both claims are asserted by one paper: an in-force, committed `asserts` edge
//!   from a `papers` row to each. A document can have one row per scope, so the rows
//!   are matched on the document key (`papers.doi`), not on the row's id.
//! * Two claims that exclude each other cannot both be true, so their
//!   probabilities may not add up to more than 1. The pair is listed when
//!   `betp_a + betp_b - 1`, its `excess`, is above
//!   [`CONTRADICTION_MIN_EXCESS`] and each BetP is at least
//!   [`CONTRADICTION_MIN_BETP`]. A paper that states a view and refutes it
//!   leaves one of the two disbelieved, and is not listed, however strongly the
//!   other is believed.
//! * The screen reads RECORDED contradictions. It does not compare texts, so
//!   two claims that contradict each other with no edge between them are not
//!   found, and an empty report does not say the paper is consistent.
//!
//! # Snowball chains
//!
//! * A derivation step is an in-force claim -> claim [`SNOWBALL_RELATIONSHIP`]
//!   edge, in either case: its source is a premise of its target. No other
//!   relationship is a step. `elaborates` and the `derived_from` family
//!   (`derived_from`, `derives_from`, `DERIVED_FROM`) are left out because the
//!   direction their stored edges run in is not settled: read the wrong way
//!   round, a chain whose ignorance FALLS would be reported as rising.
//! * Both ends must be CURRENT, not compound (as in `orphans`) and carry a
//!   cached belief AND plausibility. A claim with no cached interval has no
//!   measured ignorance, so no chain passes through it.
//! * Ignorance rises strictly along a chain, so a chain never repeats a claim
//!   and a cycle in the graph cannot trap the screen.
//! * One chain is reported per END (a claim from which no further step
//!   rises): the longest one reaching it, ties broken by the lowest starting
//!   ignorance, then by claim id. Branches that share an end are therefore
//!   represented by one chain, not listed one by one.
//! * A vacuous claim (`belief` 0, `plausibility` 1: nothing is known) can end
//!   a chain; `end_is_vacuous` marks it, since an unassessed conclusion is a
//!   weaker finding than one with evidence of its own.
//! * The interval is each claim's cached one, on whichever frame owns that
//!   cache, so a chain may compare widths measured on different frames.
//!
//! # A read, never a write
//!
//! Report-only: there is no `--apply`. The screen runs in one `READ ONLY`
//! transaction, so it cannot write (the database refuses any write in it),
//! and it prints JSON to stdout and nothing else.
//!
//! # Viewer-scoped
//!
//! The operator connection is a maintenance session, which row security does
//! not filter, so the screen applies the VIEWER's read predicates itself:
//! `--viewer <agent>` is resolved with `Viewer::resolve` (its live groups),
//! and only claims, and corroborating edges, that viewer may read count. A
//! claim the viewer cannot read is never listed; an edge it cannot read does
//! not corroborate for it.
//!
//! # Deterministic
//!
//! The output is keyed by the run date (`--run-date`, default the current
//! UTC date) and carries no timestamp of its own. `orphans` rows are ordered
//! by BetP descending, then claim id; `snowballs` chains by total rise
//! descending, then the end claim's id; `contradictions` pairs by excess
//! descending, then the two claims' ids, lower id first. So two runs on one unchanged corpus
//! on one date give byte-identical output, whatever order the rows are stored
//! in.
//!
//! `--run-date` LABELS the report; it does not date the read. The read is of
//! the graph as it is when the screen runs: an edge is in force by
//! `valid_to > now()`, and BetP, belief and plausibility are the claim's
//! current cached values. So a run labelled with a past date reports today's
//! graph under that label, and an edge whose window closes between two runs
//! changes the output although no row was written.

use anyhow::{bail, Context};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use epigraph_db::repos::claim_role::is_compound_sql;
use epigraph_db::visibility::Viewer;
use serde::Serialize;
use sqlx::{Connection, PgPool};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use uuid::Uuid;

/// Check 5's threshold: a claim is listed when its BetP is strictly above it.
pub const ORPHAN_MIN_BETP: f64 = 0.8;
/// Check 4's only derivation step, compared lower-cased: `supports`, written
/// premise -> conclusion.
///
/// `elaborates` and the `derived_from` family are deliberately absent: the
/// direction of their stored edges is not settled, and a step read backwards
/// turns falling ignorance into a rise. Add one only once its direction is.
pub const SNOWBALL_RELATIONSHIP: &str = "supports";
/// Check 4's shortest reported chain, in claims: two successive rises. A
/// default, not calibrated.
pub const SNOWBALL_MIN_CLAIMS: usize = 3;
/// Check 4's step threshold: a step counts when the derived claim's ignorance
/// exceeds its parent's by strictly more than this, so rounding noise between
/// two folds is not a rise. A default, not calibrated.
pub const SNOWBALL_MIN_STEP_RISE: f64 = 0.01;
/// Check 2's edges, compared lower-cased: each says its two claims are not
/// both true.
pub const CONTRADICTION_RELATIONSHIPS: [&str; 2] = ["contradicts", "refutes"];
/// Check 2's threshold: a pair is listed when its two BetPs add up to more
/// than 1 by strictly more than this, so rounding is not a contradiction. A
/// default, not calibrated.
pub const CONTRADICTION_MIN_EXCESS: f64 = 0.01;
/// Check 2 lists a pair only when each side's BetP is at least this: more
/// likely true than not, or even.
pub const CONTRADICTION_MIN_BETP: f64 = 0.5;
/// At most this many characters of a claim's content are reported.
pub const CONTENT_CHARS: usize = 200;

/// One listed claim.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Orphan {
    pub claim_id: Uuid,
    pub betp: f64,
    pub agent_id: Uuid,
    pub created_at: String,
    pub content: String,
}

/// The report `orphans` prints, field order fixed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OrphanReport {
    pub screen: &'static str,
    pub check: &'static str,
    pub check_number: u8,
    pub run_date: String,
    pub viewer: Uuid,
    pub min_betp_exclusive: f64,
    pub count: usize,
    pub claims: Vec<Orphan>,
}

/// One claim of a reported chain.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChainClaim {
    pub claim_id: Uuid,
    /// The relationship of the edge from the previous claim of the chain;
    /// `None` on the first.
    pub via: Option<String>,
    pub ignorance: f64,
    pub belief: f64,
    pub plausibility: f64,
    pub betp: Option<f64>,
    pub agent_id: Uuid,
    pub created_at: String,
    pub content: String,
}

/// One ignorance-increasing derivation chain, ancestor first.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Snowball {
    pub end_claim_id: Uuid,
    /// The end's ignorance minus the start's.
    pub total_rise: f64,
    /// The end's interval is `[0, 1]`: nothing is known about it.
    pub end_is_vacuous: bool,
    pub claims: Vec<ChainClaim>,
}

/// The report `snowballs` prints, field order fixed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SnowballReport {
    pub screen: &'static str,
    pub check: &'static str,
    pub check_number: u8,
    pub run_date: String,
    pub viewer: Uuid,
    pub min_claims: usize,
    pub min_step_rise_exclusive: f64,
    pub count: usize,
    pub chains: Vec<Snowball>,
}

/// Two believed claims of one paper that a stored edge says exclude each
/// other.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Contradiction {
    /// `betp_a + betp_b - 1`: the belief the two hold beyond what two claims
    /// that exclude each other can share.
    pub excess: f64,
    /// `contradicts`, `refutes` or both, lower-cased and sorted.
    pub relationships: Vec<String>,
    /// The document keys (`papers.doi`) asserting both claims, sorted.
    pub papers: Vec<String>,
    /// The two claims, lower id first.
    pub claims: [Orphan; 2],
}

/// The report `contradictions` prints, field order fixed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContradictionReport {
    pub screen: &'static str,
    pub check: &'static str,
    pub check_number: u8,
    pub run_date: String,
    pub viewer: Uuid,
    pub min_excess_exclusive: f64,
    pub min_betp: f64,
    pub count: usize,
    pub pairs: Vec<Contradiction>,
}

/// A derivation step along which ignorance rises.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
struct RisingEdge {
    source_id: Uuid,
    target_id: Uuid,
    relationship: String,
    source_ignorance: f64,
    target_ignorance: f64,
}

/// A listed claim's stored columns.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ClaimRow {
    id: Uuid,
    belief: f64,
    plausibility: f64,
    pignistic_prob: Option<f64>,
    agent_id: Uuid,
    created_at: DateTime<Utc>,
    content: String,
}

/// A chain as `(claim, relationship from the previous claim)`, ancestor first.
type Path = Vec<(Uuid, Option<String>)>;

/// The longest rising chain into each end (a claim no edge of `edges` leaves),
/// ancestor first, keeping those of at least `min_claims` claims. Every edge
/// must rise. Ties: the lowest starting ignorance, then the smallest
/// predecessor id, then the smallest relationship; the result does not depend
/// on the order of `edges`.
fn longest_rising_chains(edges: &[RisingEdge], min_claims: usize) -> Vec<Path> {
    /// The best chain ending at a claim.
    struct Best {
        len: usize,
        start: f64,
        prev: Option<(Uuid, String)>,
    }
    let mut ignorance: BTreeMap<Uuid, f64> = BTreeMap::new();
    let mut incoming: BTreeMap<Uuid, Vec<&RisingEdge>> = BTreeMap::new();
    let mut has_next: BTreeSet<Uuid> = BTreeSet::new();
    for e in edges {
        ignorance.insert(e.source_id, e.source_ignorance);
        ignorance.insert(e.target_id, e.target_ignorance);
        incoming.entry(e.target_id).or_default().push(e);
        has_next.insert(e.source_id);
    }
    // Every edge rises, so ascending ignorance is a topological order.
    let mut order: Vec<(Uuid, f64)> = ignorance.into_iter().collect();
    order.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
    let mut best: BTreeMap<Uuid, Best> = BTreeMap::new();
    for (id, own) in &order {
        let mut mine = Best {
            len: 1,
            start: *own,
            prev: None,
        };
        let mut into: Vec<&RisingEdge> = incoming.get(id).cloned().unwrap_or_default();
        into.sort_by(|a, b| {
            (a.source_id, a.relationship.as_str()).cmp(&(b.source_id, b.relationship.as_str()))
        });
        for e in into {
            let Some(p) = best.get(&e.source_id) else {
                continue;
            };
            let len = p.len + 1;
            if len > mine.len || (len == mine.len && p.start < mine.start) {
                mine = Best {
                    len,
                    start: p.start,
                    prev: Some((e.source_id, e.relationship.clone())),
                };
            }
        }
        best.insert(*id, mine);
    }
    let mut chains = Vec::new();
    for (end, b) in &best {
        if b.len < min_claims || has_next.contains(end) {
            continue;
        }
        let mut path: Path = Vec::with_capacity(b.len);
        let mut at = *end;
        while let Some((prev, relationship)) = &best[&at].prev {
            path.push((at, Some(relationship.clone())));
            at = *prev;
        }
        path.push((at, None));
        path.reverse();
        chains.push(path);
    }
    chains
}

/// The viewer of `viewer_agent` and its read bind (its live groups).
async fn scoped_viewer(pool: &PgPool, viewer_agent: Uuid) -> anyhow::Result<(Viewer, Vec<Uuid>)> {
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)")
        .bind(viewer_agent)
        .fetch_one(pool)
        .await?;
    if !known {
        bail!("--viewer {viewer_agent} is not an agent; the screen reads as an agent's viewer");
    }
    let viewer = Viewer::resolve(pool, viewer_agent).await?;
    let Some(groups) = viewer.group_bind() else {
        bail!("the viewer of {viewer_agent} did not resolve to a scoped viewer; refusing");
    };
    let groups = groups.to_vec();
    Ok((viewer, groups))
}

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Run check 5 for `viewer` and return its report.
///
/// # Errors
/// `viewer` is not an agent; a query fails.
pub async fn orphans(
    pool: &PgPool,
    viewer_agent: Uuid,
    run_date: NaiveDate,
) -> anyhow::Result<OrphanReport> {
    let (viewer, groups) = scoped_viewer(pool, viewer_agent).await?;
    let sql = format!(
        "SELECT c.id, c.pignistic_prob, c.agent_id, c.created_at, c.content \
           FROM claims c \
          WHERE c.is_current \
            AND c.pignistic_prob > $1 \
            AND c.pignistic_prob <> 'NaN'::float8 \
            AND NOT {is_compound} \
            {claim_pred} \
            AND NOT EXISTS ( \
                SELECT 1 FROM edges e \
                 WHERE lower(e.relationship) = 'corroborates' \
                   AND (e.valid_to IS NULL OR e.valid_to > now()) \
                   AND ((e.source_type = 'claim' AND e.source_id = c.id) \
                        OR (e.target_type = 'claim' AND e.target_id = c.id)) \
                   {edge_pred}) \
          ORDER BY c.pignistic_prob DESC, c.id",
        is_compound = is_compound_sql("c"),
        claim_pred = viewer.render_predicate("c", 2),
        edge_pred = viewer.render_edge_predicate("e", 2),
    );
    let mut conn = pool.acquire().await?;
    let mut tx = Connection::begin(&mut *conn).await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let rows: Vec<(Uuid, f64, Uuid, DateTime<Utc>, String)> = sqlx::query_as(&sql)
        .bind(ORPHAN_MIN_BETP)
        .bind(&groups)
        .fetch_all(&mut *tx)
        .await?;
    tx.rollback().await?;
    let claims: Vec<Orphan> = rows
        .into_iter()
        .map(|(claim_id, betp, agent_id, created_at, content)| Orphan {
            claim_id,
            betp,
            agent_id,
            created_at: created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
            content: truncate_chars(&content, CONTENT_CHARS),
        })
        .collect();
    Ok(OrphanReport {
        screen: "hallucination-screen",
        check: "orphans",
        check_number: 5,
        run_date: run_date.format("%Y-%m-%d").to_string(),
        viewer: viewer_agent,
        min_betp_exclusive: ORPHAN_MIN_BETP,
        count: claims.len(),
        claims,
    })
}

/// [`orphans`], printed as one line of JSON on `out`.
///
/// # Errors
/// Every error of [`orphans`]; the write to `out` fails.
pub async fn print_orphans(
    pool: &PgPool,
    viewer_agent: Uuid,
    run_date: NaiveDate,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let report = orphans(pool, viewer_agent, run_date).await?;
    serde_json::to_writer(&mut *out, &report)?;
    writeln!(out)?;
    Ok(())
}

/// Run check 4 for `viewer` and return its report.
///
/// # Errors
/// `viewer` is not an agent; a query fails.
pub async fn snowballs(
    pool: &PgPool,
    viewer_agent: Uuid,
    run_date: NaiveDate,
) -> anyhow::Result<SnowballReport> {
    let (viewer, groups) = scoped_viewer(pool, viewer_agent).await?;
    let edge_sql = format!(
        "SELECT e.source_id, e.target_id, e.relationship, \
                s.plausibility - s.belief AS source_ignorance, \
                t.plausibility - t.belief AS target_ignorance \
           FROM edges e \
           JOIN claims s ON s.id = e.source_id \
           JOIN claims t ON t.id = e.target_id \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
            AND lower(e.relationship) = $1 \
            AND (e.valid_to IS NULL OR e.valid_to > now()) \
            AND s.is_current AND t.is_current \
            AND (t.plausibility - t.belief) - (s.plausibility - s.belief) > $2 \
            {edge_pred} {source_pred} {target_pred}",
        edge_pred = viewer.render_edge_predicate("e", 3),
        source_pred = viewer.render_predicate("s", 3),
        target_pred = viewer.render_predicate("t", 3),
    );
    // Separate from the edge read: the compound test walks the decomposition,
    // so it runs once per claim here, not once per edge end.
    let compound_sql = format!(
        "SELECT c.id FROM claims c WHERE c.id = ANY($1::uuid[]) AND {}",
        is_compound_sql("c")
    );
    let mut conn = pool.acquire().await?;
    let mut tx = Connection::begin(&mut *conn).await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '60s'")
        .execute(&mut *tx)
        .await?;
    let mut edges: Vec<RisingEdge> = sqlx::query_as(&edge_sql)
        .bind(SNOWBALL_RELATIONSHIP)
        .bind(SNOWBALL_MIN_STEP_RISE)
        .bind(&groups)
        .fetch_all(&mut *tx)
        .await?;
    let ends: BTreeSet<Uuid> = edges
        .iter()
        .flat_map(|e| [e.source_id, e.target_id])
        .collect();
    let compound: Vec<Uuid> = sqlx::query_scalar(&compound_sql)
        .bind(ends.into_iter().collect::<Vec<_>>())
        .fetch_all(&mut *tx)
        .await?;
    let compound: BTreeSet<Uuid> = compound.into_iter().collect();
    edges.retain(|e| !compound.contains(&e.source_id) && !compound.contains(&e.target_id));
    let paths = longest_rising_chains(&edges, SNOWBALL_MIN_CLAIMS);
    let listed: BTreeSet<Uuid> = paths.iter().flatten().map(|(id, _)| *id).collect();
    // Only ids the edge read above already found readable for the viewer.
    let rows: Vec<ClaimRow> = sqlx::query_as(
        "SELECT id, belief, plausibility, pignistic_prob, agent_id, created_at, content \
           FROM claims WHERE id = ANY($1::uuid[])",
    )
    .bind(listed.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await?;
    tx.rollback().await?;
    let rows: BTreeMap<Uuid, ClaimRow> = rows.into_iter().map(|r| (r.id, r)).collect();
    let mut chains = Vec::with_capacity(paths.len());
    for path in paths {
        let mut claims = Vec::with_capacity(path.len());
        for (id, via) in path {
            let r = rows
                .get(&id)
                .with_context(|| format!("claim {id} left the screen's own snapshot"))?;
            claims.push(ChainClaim {
                claim_id: id,
                via,
                ignorance: r.plausibility - r.belief,
                belief: r.belief,
                plausibility: r.plausibility,
                betp: r.pignistic_prob,
                agent_id: r.agent_id,
                created_at: r.created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
                content: truncate_chars(&r.content, CONTENT_CHARS),
            });
        }
        let (Some(start), Some(end)) = (claims.first(), claims.last()) else {
            continue;
        };
        chains.push(Snowball {
            end_claim_id: end.claim_id,
            total_rise: end.ignorance - start.ignorance,
            end_is_vacuous: end.belief <= 0.0 && end.plausibility >= 1.0,
            claims,
        });
    }
    chains.sort_by(|a, b| {
        b.total_rise
            .total_cmp(&a.total_rise)
            .then(a.end_claim_id.cmp(&b.end_claim_id))
    });
    Ok(SnowballReport {
        screen: "hallucination-screen",
        check: "snowballs",
        check_number: 4,
        run_date: run_date.format("%Y-%m-%d").to_string(),
        viewer: viewer_agent,
        min_claims: SNOWBALL_MIN_CLAIMS,
        min_step_rise_exclusive: SNOWBALL_MIN_STEP_RISE,
        count: chains.len(),
        chains,
    })
}

/// [`snowballs`], printed as one line of JSON on `out`.
///
/// # Errors
/// Every error of [`snowballs`]; the write to `out` fails.
pub async fn print_snowballs(
    pool: &PgPool,
    viewer_agent: Uuid,
    run_date: NaiveDate,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let report = snowballs(pool, viewer_agent, run_date).await?;
    serde_json::to_writer(&mut *out, &report)?;
    writeln!(out)?;
    Ok(())
}

/// Run check 2 for `viewer` and return its report.
///
/// # Errors
/// `viewer` is not an agent; a query fails.
pub async fn contradictions(
    pool: &PgPool,
    viewer_agent: Uuid,
    run_date: NaiveDate,
) -> anyhow::Result<ContradictionReport> {
    let (viewer, groups) = scoped_viewer(pool, viewer_agent).await?;
    // The compound test walks the decomposition, so it runs on the few pairs
    // left at the end, not on every edge. Postgres sorts NaN above every
    // number, so a NaN BetP is refused by name.
    let pair_sql = format!(
        "WITH pairs AS MATERIALIZED ( \
             SELECT LEAST(e.source_id, e.target_id) AS a, \
                    GREATEST(e.source_id, e.target_id) AS b, \
                    array_agg(DISTINCT lower(e.relationship)) AS relationships \
               FROM edges e \
               JOIN claims s ON s.id = e.source_id \
               JOIN claims t ON t.id = e.target_id \
              WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
                AND e.source_id <> e.target_id \
                AND lower(e.relationship) = ANY($1::text[]) \
                AND e.candidate_state = 'committed' \
                AND (e.valid_to IS NULL OR e.valid_to > now()) \
                AND s.is_current AND t.is_current \
                AND s.pignistic_prob <> 'NaN'::float8 \
                AND t.pignistic_prob <> 'NaN'::float8 \
                AND s.pignistic_prob + t.pignistic_prob - 1 > $2 \
                AND LEAST(s.pignistic_prob, t.pignistic_prob) >= $4 \
                {edge_pred} {source_pred} {target_pred} \
              GROUP BY 1, 2 \
         ), asserted AS MATERIALIZED ( \
             SELECT DISTINCT e.target_id AS claim_id, p.doi \
               FROM edges e \
               JOIN papers p ON p.id = e.source_id \
              WHERE e.source_type = 'paper' AND e.target_type = 'claim' \
                AND lower(e.relationship) = 'asserts' \
                AND e.candidate_state = 'committed' \
                AND (e.valid_to IS NULL OR e.valid_to > now()) \
                AND e.target_id IN (SELECT a FROM pairs UNION SELECT b FROM pairs) \
                {edge_pred} {paper_pred} \
         ) \
         SELECT x.a, x.b, x.relationships, array_agg(pa.doi) AS papers \
           FROM pairs x \
           JOIN asserted pa ON pa.claim_id = x.a \
           JOIN asserted pb ON pb.claim_id = x.b AND pb.doi = pa.doi \
           JOIN claims ca ON ca.id = x.a \
           JOIN claims cb ON cb.id = x.b \
          WHERE NOT {a_compound} AND NOT {b_compound} \
          GROUP BY x.a, x.b, x.relationships",
        edge_pred = viewer.render_edge_predicate("e", 3),
        source_pred = viewer.render_predicate("s", 3),
        target_pred = viewer.render_predicate("t", 3),
        paper_pred = viewer.render_predicate("p", 3),
        a_compound = is_compound_sql("ca"),
        b_compound = is_compound_sql("cb"),
    );
    let mut conn = pool.acquire().await?;
    let mut tx = Connection::begin(&mut *conn).await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '60s'")
        .execute(&mut *tx)
        .await?;
    let found: Vec<(Uuid, Uuid, Vec<String>, Vec<String>)> = sqlx::query_as(&pair_sql)
        .bind(&CONTRADICTION_RELATIONSHIPS[..])
        .bind(CONTRADICTION_MIN_EXCESS)
        .bind(&groups)
        .bind(CONTRADICTION_MIN_BETP)
        .fetch_all(&mut *tx)
        .await?;
    let listed: BTreeSet<Uuid> = found.iter().flat_map(|(a, b, ..)| [*a, *b]).collect();
    // Only ids the pair read above already found readable for the viewer.
    let rows: Vec<(Uuid, f64, Uuid, DateTime<Utc>, String)> = sqlx::query_as(
        "SELECT id, pignistic_prob, agent_id, created_at, content \
           FROM claims WHERE id = ANY($1::uuid[])",
    )
    .bind(listed.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await?;
    tx.rollback().await?;
    let rows: BTreeMap<Uuid, Orphan> = rows
        .into_iter()
        .map(|(claim_id, betp, agent_id, created_at, content)| {
            let claim = Orphan {
                claim_id,
                betp,
                agent_id,
                created_at: created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
                content: truncate_chars(&content, CONTENT_CHARS),
            };
            (claim_id, claim)
        })
        .collect();
    let claim = |id: Uuid| {
        rows.get(&id)
            .cloned()
            .with_context(|| format!("claim {id} left the screen's own snapshot"))
    };
    let mut pairs = Vec::with_capacity(found.len());
    for (a, b, mut relationships, mut papers) in found {
        // Sorted here, not in SQL: a text sort there follows the database's
        // collation.
        relationships.sort();
        papers.sort();
        let claims = [claim(a)?, claim(b)?];
        pairs.push(Contradiction {
            excess: claims[0].betp + claims[1].betp - 1.0,
            relationships,
            papers,
            claims,
        });
    }
    pairs.sort_by(|x, y| {
        let ids = |c: &Contradiction| [c.claims[0].claim_id, c.claims[1].claim_id];
        y.excess.total_cmp(&x.excess).then(ids(x).cmp(&ids(y)))
    });
    Ok(ContradictionReport {
        screen: "hallucination-screen",
        check: "contradictions",
        check_number: 2,
        run_date: run_date.format("%Y-%m-%d").to_string(),
        viewer: viewer_agent,
        min_excess_exclusive: CONTRADICTION_MIN_EXCESS,
        min_betp: CONTRADICTION_MIN_BETP,
        count: pairs.len(),
        pairs,
    })
}

/// [`contradictions`], printed as one line of JSON on `out`.
///
/// # Errors
/// Every error of [`contradictions`]; the write to `out` fails.
pub async fn print_contradictions(
    pool: &PgPool,
    viewer_agent: Uuid,
    run_date: NaiveDate,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let report = contradictions(pool, viewer_agent, run_date).await?;
    serde_json::to_writer(&mut *out, &report)?;
    writeln!(out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(s: u128, t: u128, si: f64, ti: f64) -> RisingEdge {
        RisingEdge {
            source_id: Uuid::from_u128(s),
            target_id: Uuid::from_u128(t),
            relationship: "supports".into(),
            source_ignorance: si,
            target_ignorance: ti,
        }
    }

    fn ids(paths: &[Path]) -> Vec<Vec<u128>> {
        paths
            .iter()
            .map(|p| p.iter().map(|(id, _)| id.as_u128()).collect())
            .collect()
    }

    /// 1 -> 2 -> 3 -> 4 and the shortcut 1 -> 4: the longest path wins, one
    /// chain per end, whatever the edge order.
    #[test]
    fn the_longest_chain_into_an_end_is_the_one_reported() {
        let mut edges = vec![
            edge(1, 4, 0.1, 0.7),
            edge(3, 4, 0.5, 0.7),
            edge(2, 3, 0.3, 0.5),
            edge(1, 2, 0.1, 0.3),
        ];
        let want = vec![vec![1, 2, 3, 4]];
        assert_eq!(ids(&longest_rising_chains(&edges, 3)), want);
        edges.reverse();
        assert_eq!(ids(&longest_rising_chains(&edges, 3)), want);
        assert!(longest_rising_chains(&edges, 5).is_empty());
    }

    /// Two chains of one length into 9: the lower start wins even though its
    /// predecessor's id sorts last; with equal starts the smaller id wins.
    #[test]
    fn ties_go_to_the_lowest_start_then_the_smallest_id() {
        let by_start = [
            edge(1, 5, 0.2, 0.4),
            edge(2, 6, 0.1, 0.4),
            edge(5, 9, 0.4, 0.6),
            edge(6, 9, 0.4, 0.6),
        ];
        assert_eq!(
            ids(&longest_rising_chains(&by_start, 3)),
            vec![vec![2, 6, 9]]
        );
        let by_id = [
            edge(2, 6, 0.1, 0.4),
            edge(1, 5, 0.1, 0.4),
            edge(6, 9, 0.4, 0.6),
            edge(5, 9, 0.4, 0.6),
        ];
        assert_eq!(ids(&longest_rising_chains(&by_id, 3)), vec![vec![1, 5, 9]]);
    }

    #[test]
    fn content_is_cut_on_a_character_boundary() {
        let s = "é".repeat(CONTENT_CHARS + 5);
        let t = truncate_chars(&s, CONTENT_CHARS);
        assert_eq!(t.chars().count(), CONTENT_CHARS);
        assert_eq!(truncate_chars("short", CONTENT_CHARS), "short");
    }
}
