//! `hallucination-screen`: report-only screens of stored claims for likely
//! hallucinations (backlog a784836c). One check ships so far:
//!
//! * `orphans` (check 5, cross-source corroboration orphans): every CURRENT
//!   claim whose BetP (`claims.pignistic_prob`, the cached pignistic
//!   probability) is above [`ORPHAN_MIN_BETP`] and that has no in-force
//!   `corroborates` edge (either direction, either spelling of the
//!   relationship) the viewer can read. A confident claim nothing
//!   corroborates is the highest-suspicion candidate. A COMPOUND claim is
//!   never listed: its BetP is derived from its atoms (SPEC §7.2), not
//!   evidence of its own, so the atoms are what the screen judges.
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
//! UTC date) and carries no timestamp of its own. Rows are ordered by BetP
//! descending, then claim id, so two runs on one unchanged corpus on one date
//! give byte-identical output, whatever order the rows are stored in.
//!
//! `--run-date` LABELS the report; it does not date the read. The read is of
//! the graph as it is when the screen runs: an edge is in force by
//! `valid_to > now()` and BetP is the claim's current cached value. So a run
//! labelled with a past date reports today's graph under that label, and an
//! edge whose window closes between two runs changes the output although no
//! row was written.

use anyhow::bail;
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use epigraph_db::repos::claim_role::is_compound_sql;
use epigraph_db::visibility::Viewer;
use serde::Serialize;
use sqlx::{Connection, PgPool};
use std::io::Write;
use uuid::Uuid;

/// Check 5's threshold: a claim is listed when its BetP is strictly above it.
pub const ORPHAN_MIN_BETP: f64 = 0.8;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_is_cut_on_a_character_boundary() {
        let s = "é".repeat(CONTENT_CHARS + 5);
        let t = truncate_chars(&s, CONTENT_CHARS);
        assert_eq!(t.chars().count(), CONTENT_CHARS);
        assert_eq!(truncate_chars("short", CONTENT_CHARS), "short");
    }
}
