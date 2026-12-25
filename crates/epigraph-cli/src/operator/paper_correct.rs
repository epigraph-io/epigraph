//! `paper-correct`: correct a paper's DOI, title or journal through migration
//! 376's audited maintenance definers: `epigraph_correct_paper_doi` for the
//! document key and `epigraph_correct_paper_metadata` for the other two
//! (backlog 75b37199, split 2/2 of 4e8ee136; `--doi` backlog 0827d7c5).
//!
//! The definers are EXECUTE-able by `epigraph_maintenance` only, so this verb
//! is maintenance-only, as every `epigraph-operator` verb is: it connects on
//! [`super::DSN_ENV`] alone and refuses a session user that is not a member
//! of `epigraph_maintenance`.
//!
//! Both modes call the definers, so a dry run meets every refusal they would
//! make (PKC01..PKC08 for the key: not the bare DOI, a key another paper of
//! the same scope holds, a paper that carries a licence; PMC01..PMC06 for the
//! rest: a blank or padded value, an unknown paper, a call that changes
//! nothing); the dry run then ROLLS BACK, so it writes nothing, not even the
//! audit rows. It prints each field's old value and the value it becomes.
//! `--apply` commits the change with one `paper_correction_audit` row per
//! definer called: `doi.correct` for the key, `metadata.correct` for the
//! title and journal. Given together they are ONE transaction: a refusal of
//! either leaves the paper as it was.

use anyhow::bail;
use sqlx::{Connection, PgConnection};
use std::io::Write;
use uuid::Uuid;

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub paper: Uuid,
    /// The bare DOI (`10.xxxx/...`), as ingest stores it.
    pub doi: Option<String>,
    pub title: Option<String>,
    pub journal: Option<String>,
    pub reason: String,
    pub apply: bool,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// None of `--doi`, `--title` and `--journal`, or a blank `--reason`.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.doi.is_none() && o.title.is_none() && o.journal.is_none() {
        bail!("paper-correct needs --doi, --title and/or --journal (the value to correct)");
    }
    if o.reason.trim().is_empty() {
        bail!("paper-correct needs --reason <where the right value was read>");
    }
    Ok(())
}

/// What a run did.
#[derive(Debug, Clone)]
pub struct Report {
    /// Each `paper_correction_audit` row the definers wrote, with its act
    /// (rolled back in a dry run).
    pub audits: Vec<(&'static str, Uuid)>,
    pub applied: bool,
}

fn shown(v: Option<&str>) -> String {
    v.map_or_else(|| "NULL".to_string(), |s| format!("{s:?}"))
}

/// The dry run (the definers' calls, rolled back) or the applied correction.
///
/// # Errors
/// No such paper, a definer refusing (PKC01..PKC08, PMC01..PMC06; nothing is
/// written), or a statement failing.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    let row: Option<(String, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT doi, title, journal FROM public.papers WHERE id = $1")
            .bind(o.paper)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((doi, old_title, old_journal)) = row else {
        bail!("no paper {}; nothing was changed", o.paper);
    };
    writeln!(out, "paper {} (key {doi:?})", o.paper)?;
    writeln!(
        out,
        "doi: {doi:?} -> {:?}",
        o.doi.as_deref().unwrap_or(&doi)
    )?;
    writeln!(
        out,
        "title: {} -> {}",
        shown(old_title.as_deref()),
        shown(o.title.as_deref().or(old_title.as_deref()))
    )?;
    writeln!(
        out,
        "journal: {} -> {}",
        shown(old_journal.as_deref()),
        shown(o.journal.as_deref().or(old_journal.as_deref()))
    )?;
    let mut audits = Vec::new();
    if let Some(doi) = &o.doi {
        let id = sqlx::query_scalar("SELECT public.epigraph_correct_paper_doi($1, $2, $3)")
            .bind(o.paper)
            .bind(doi)
            .bind(&o.reason)
            .fetch_one(&mut *tx)
            .await?;
        audits.push(("doi.correct", id));
    }
    if o.title.is_some() || o.journal.is_some() {
        let id =
            sqlx::query_scalar("SELECT public.epigraph_correct_paper_metadata($1, $2, $3, $4)")
                .bind(o.paper)
                .bind(o.title.as_deref())
                .bind(o.journal.as_deref())
                .bind(&o.reason)
                .fetch_one(&mut *tx)
                .await?;
        audits.push(("metadata.correct", id));
    }
    if o.apply {
        tx.commit().await?;
        for (act, id) in &audits {
            writeln!(
                out,
                "APPLIED: paper {} corrected; audit row {id} (paper_correction_audit, act {act})",
                o.paper
            )?;
        }
    } else {
        tx.rollback().await?;
        writeln!(
            out,
            "DRY RUN: the correction was accepted and rolled back; nothing was written. \
             --apply commits it with {} audit row(s).",
            audits.len()
        )?;
    }
    Ok(Report {
        audits,
        applied: o.apply,
    })
}
