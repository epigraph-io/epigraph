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
//!
//! `--doi` is taken only in the form ingest stores: a bare DOI that is its own
//! [`canonical_document_key`] (an arXiv paper is `10.48550/arXiv.<id>`, with no
//! version). Another paper of the same scope that holds the key under any
//! spelling refuses it. The two rows are then one paper, and joining them is
//! `merge-papers`'s job, not this verb's.
//!
//! A paper of another scope may hold the same key, as migration 376 allows; the
//! verb names it in a NOTE line, and its first line says whether the corrected
//! paper is public. The `doi:<key>` labels on claims are not rewritten: they
//! keep the key they were written with.

use anyhow::bail;
use epigraph_db::repos::paper::{canonical_document_key, is_bare_doi, ARXIV_DOI_PREFIX};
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
/// None of `--doi`, `--title` and `--journal`, a `--doi` that is not a bare DOI
/// in its stored form, or a blank `--reason`.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.doi.is_none() && o.title.is_none() && o.journal.is_none() {
        bail!("paper-correct needs --doi, --title and/or --journal (the value to correct)");
    }
    if let Some(doi) = &o.doi {
        let canonical = canonical_document_key(doi);
        if !is_bare_doi(&canonical) {
            bail!(
                "--doi {doi:?} is not a DOI: give the bare form 10.<registrant>/<suffix>, such as \
                 10.5555/12345678; nothing was changed"
            );
        }
        if canonical != *doi {
            bail!("--doi {doi:?} is not the form a key is stored in: give {canonical}; nothing was changed");
        }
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

/// The other papers whose key is `doi` under any spelling: id, stored key, and
/// whether it is of the same scope as `paper` (all public papers are one scope,
/// and each group's private papers another). `doi` is a canonical key.
async fn holders(
    conn: &mut PgConnection,
    paper: Uuid,
    doi: &str,
) -> anyhow::Result<Vec<(Uuid, String, bool)>> {
    // Every spelling of a key contains this part of it.
    let part = doi.strip_prefix(ARXIV_DOI_PREFIX).unwrap_or(doi);
    let mut rows: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT k.id, k.doi, \
                (k.visibility = 'public' AND p.visibility = 'public') \
                OR (k.visibility <> 'public' AND p.visibility <> 'public' \
                    AND k.owner_group_id = p.owner_group_id) \
           FROM public.papers k JOIN public.papers p ON p.id = $1 \
          WHERE k.id <> p.id AND position(lower($2) IN lower(k.doi)) > 0 \
          ORDER BY k.id",
    )
    .bind(paper)
    .bind(part)
    .fetch_all(conn)
    .await?;
    rows.retain(|(_, stored, _)| canonical_document_key(stored).eq_ignore_ascii_case(doi));
    Ok(rows)
}

/// The dry run (the definers' calls, rolled back) or the applied correction.
///
/// # Errors
/// No such paper, a definer refusing (PKC01..PKC08, PMC01..PMC06), another paper
/// of the same scope holding the key under any spelling, or a statement failing.
/// Nothing is written then.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    let row: Option<(String, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT doi, title, journal, visibility::text FROM public.papers WHERE id = $1",
    )
    .bind(o.paper)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((doi, old_title, old_journal, visibility)) = row else {
        bail!("no paper {}; nothing was changed", o.paper);
    };
    writeln!(
        out,
        "paper {} (key {doi:?}, visibility {visibility})",
        o.paper
    )?;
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
        for (holder, stored, same_scope) in holders(&mut tx, o.paper, doi).await? {
            if same_scope {
                bail!(
                    "paper {holder} of the same scope already holds the key {doi}, stored as \
                     {stored:?}; nothing was changed"
                );
            }
            writeln!(
                out,
                "NOTE: paper {holder}, in another scope, holds the same key ({stored:?})"
            )?;
        }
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
