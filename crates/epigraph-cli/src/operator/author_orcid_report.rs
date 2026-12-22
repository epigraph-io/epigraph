//! `author-orcid-report`: the papers with a DOI whose authors have no ORCID,
//! with counts. What an operator reads before collecting ORCIDs for a corpus
//! (`source.authors[].orcid`, by which the document ingest matches authors).
//!
//! Read-only: one `READ ONLY` transaction on the maintenance connection, JSON
//! on stdout. It writes nothing, calls no network service and suggests no
//! ORCID for anyone.
//!
//! # What counts
//!
//! * a paper: a `papers` row, of any scope, whose key is a bare DOI
//!   (`is_bare_doi`: `papers.doi` also holds other document keys);
//! * its authors: the agents with an in-force `authored` edge into it, each
//!   once however many ingests listed it;
//! * an author has an ORCID when the document ingest recorded one for the node
//!   (`epigraph_db::AuthorRecord`), on this paper or another. One the agent
//!   only states on its own profile (`agents.orcid`) is counted apart, as
//!   `stated_on_profile_only`: nobody verified it and the ingest does not
//!   match on it.

use anyhow::Context;
use epigraph_db::repos::edge::EDGE_IN_FORCE;
use epigraph_db::repos::ingest_written::{AUTHOR_ORCID_FIELD, INGEST_WRITTEN_PROPERTY};
use epigraph_db::repos::paper::is_bare_doi;
use serde::Serialize;
use sqlx::{Connection, PgConnection};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use uuid::Uuid;

/// One paper with an author who has no recorded ORCID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PaperLine {
    pub paper_id: Uuid,
    pub doi: String,
    pub authors: usize,
    /// The authors with no recorded ORCID, by position.
    pub without_orcid: Vec<Uuid>,
}

/// The report ([module docs](self) define the terms).
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub papers_with_doi: usize,
    /// No author at all.
    pub papers_without_authors: usize,
    pub papers_all_authors_have_orcid: usize,
    pub papers_some_authors_have_orcid: usize,
    pub papers_no_author_has_orcid: usize,
    /// Distinct agents over all those papers.
    pub authors: usize,
    pub authors_with_orcid: usize,
    pub authors_without_orcid: usize,
    /// Of `authors_without_orcid`: those whose own profile states one.
    pub stated_on_profile_only: usize,
    /// The papers with an author without one, by DOI: at most `--limit`.
    pub papers: Vec<PaperLine>,
    pub papers_not_listed: usize,
}

/// One paper, or one author of one: `agent` is `None` on the single row of a
/// paper that has none.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Row {
    pub paper_id: Uuid,
    pub doi: String,
    pub agent: Option<Uuid>,
    pub recorded: bool,
    pub stated: bool,
}

/// Count `rows` (in listing order: DOI, paper, position), listing at most
/// `limit` papers.
#[must_use]
pub fn tally(rows: &[Row], limit: usize) -> Report {
    let mut r = Report::default();
    let mut papers: BTreeMap<(&str, Uuid), Vec<&Row>> = BTreeMap::new();
    let mut agents: HashMap<Uuid, (bool, bool)> = HashMap::new();
    for row in rows.iter().filter(|r| is_bare_doi(&r.doi)) {
        let authors = papers.entry((&row.doi, row.paper_id)).or_default();
        if let Some(agent) = row.agent {
            authors.push(row);
            agents.insert(agent, (row.recorded, row.stated));
        }
    }
    r.papers_with_doi = papers.len();
    r.authors = agents.len();
    r.authors_with_orcid = agents.values().filter(|(rec, _)| *rec).count();
    r.authors_without_orcid = r.authors - r.authors_with_orcid;
    r.stated_on_profile_only = agents.values().filter(|(rec, own)| !*rec && *own).count();
    for ((doi, paper_id), authors) in papers {
        let without_orcid: Vec<Uuid> = authors
            .iter()
            .filter(|a| !a.recorded)
            .filter_map(|a| a.agent)
            .collect();
        if authors.is_empty() {
            r.papers_without_authors += 1;
            continue;
        }
        if without_orcid.is_empty() {
            r.papers_all_authors_have_orcid += 1;
            continue;
        }
        if without_orcid.len() == authors.len() {
            r.papers_no_author_has_orcid += 1;
        } else {
            r.papers_some_authors_have_orcid += 1;
        }
        if r.papers.len() < limit {
            r.papers.push(PaperLine {
                paper_id,
                doi: doi.to_string(),
                authors: authors.len(),
                without_orcid,
            });
        } else {
            r.papers_not_listed += 1;
        }
    }
    r
}

/// Read, count and print the report.
///
/// # Errors
/// A failed read, or a failed write to `out`.
pub async fn run(
    conn: &mut PgConnection,
    limit: usize,
    statement_timeout: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = Connection::begin(&mut *conn).await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('statement_timeout', $1, true)")
        .bind(statement_timeout)
        .execute(&mut *tx)
        .await
        .context("--statement-timeout")?;
    let recorded = format!("properties -> '{INGEST_WRITTEN_PROPERTY}' ? '{AUTHOR_ORCID_FIELD}'");
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "WITH known AS ( \
             SELECT DISTINCT source_id FROM public.edges \
              WHERE relationship = 'authored' AND source_type = 'agent' \
                AND target_type = 'paper' AND {recorded}), \
         listed AS ( \
             SELECT e.target_id AS paper_id, e.source_id AS agent, \
                    min(CASE WHEN e.properties ->> 'position' ~ '^[0-9]{{1,9}}$' \
                             THEN (e.properties ->> 'position')::bigint END) AS position \
               FROM public.edges e \
              WHERE e.relationship = 'authored' AND e.source_type = 'agent' \
                AND e.target_type = 'paper' AND {EDGE_IN_FORCE} \
              GROUP BY 1, 2) \
         SELECT p.id AS paper_id, p.doi, l.agent, \
                (k.source_id IS NOT NULL) AS recorded, \
                (a.orcid IS NOT NULL) AS stated \
           FROM public.papers p \
           LEFT JOIN listed l ON l.paper_id = p.id \
           LEFT JOIN known k ON k.source_id = l.agent \
           LEFT JOIN public.agents a ON a.id = l.agent \
          WHERE p.doi LIKE '10.%' \
          ORDER BY p.doi, p.id, l.position NULLS LAST, l.agent"
    ))
    .fetch_all(&mut *tx)
    .await
    .context("the author ORCID census")?;
    tx.rollback().await?;
    let report = tally(&rows, limit);
    writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(paper: u128, doi: &str, agent: Option<u128>, recorded: bool, stated: bool) -> Row {
        Row {
            paper_id: Uuid::from_u128(paper),
            doi: doi.to_string(),
            agent: agent.map(Uuid::from_u128),
            recorded,
            stated,
        }
    }

    #[test]
    fn papers_are_counted_by_how_many_authors_have_an_orcid() {
        let rows = [
            row(1, "10.1000/all", Some(11), true, false),
            row(2, "10.1000/none", Some(12), false, true),
            row(2, "10.1000/none", Some(13), false, false),
            row(3, "10.1000/some", Some(11), true, false),
            row(3, "10.1000/some", Some(13), false, false),
            row(4, "10.1000/zero", None, false, false),
            // Not a DOI: another document key in the same column.
            row(5, "10.1/x", Some(14), false, false),
            row(6, "urn:thing", Some(15), false, false),
        ];
        let r = tally(&rows, 1);
        assert_eq!(r.papers_with_doi, 4);
        assert_eq!(r.papers_without_authors, 1);
        assert_eq!(r.papers_all_authors_have_orcid, 1);
        assert_eq!(r.papers_some_authors_have_orcid, 1);
        assert_eq!(r.papers_no_author_has_orcid, 1);
        assert_eq!(
            (r.authors, r.authors_with_orcid, r.authors_without_orcid),
            (3, 1, 2),
            "an author of two papers counts once"
        );
        assert_eq!(r.stated_on_profile_only, 1);
        assert_eq!(r.papers.len(), 1, "--limit bounds the list, not the counts");
        assert_eq!(r.papers[0].doi, "10.1000/none");
        assert_eq!(
            r.papers[0].without_orcid,
            [Uuid::from_u128(12), Uuid::from_u128(13)]
        );
        assert_eq!(r.papers_not_listed, 1);
    }
}
