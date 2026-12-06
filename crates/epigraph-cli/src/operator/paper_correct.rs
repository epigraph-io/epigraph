//! `paper-correct`: correct a paper's title or journal through migration
//! 376's audited maintenance definer `epigraph_correct_paper_metadata`
//! (backlog 75b37199, split 2/2 of 4e8ee136).
//!
//! The definer is EXECUTE-able by `epigraph_maintenance` only, so this verb
//! is maintenance-only, as every `epigraph-operator` verb is: it connects on
//! [`super::DSN_ENV`] alone and refuses a session user that is not a member
//! of `epigraph_maintenance`.
//!
//! Both modes call the definer, so a dry run meets every refusal it would
//! (PMC01..PMC06: a blank or padded value, an unknown paper, a call that
//! changes nothing); the dry run then ROLLS BACK, so it writes nothing, not
//! even the audit row. It prints the field's old value and the value it
//! becomes. `--apply` commits the change and its one `metadata.correct` row
//! in `paper_correction_audit`.

use anyhow::bail;
use sqlx::{Connection, PgConnection};
use std::io::Write;
use uuid::Uuid;

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub paper: Uuid,
    pub title: Option<String>,
    pub journal: Option<String>,
    pub reason: String,
    pub apply: bool,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// Neither `--title` nor `--journal`, or a blank `--reason`.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.title.is_none() && o.journal.is_none() {
        bail!("paper-correct needs --title and/or --journal (the value to correct)");
    }
    if o.reason.trim().is_empty() {
        bail!("paper-correct needs --reason <where the right value was read>");
    }
    Ok(())
}

/// What a run did.
#[derive(Debug, Clone, Copy)]
pub struct Report {
    /// The `paper_correction_audit` row the definer wrote (rolled back in a
    /// dry run).
    pub audit_id: Uuid,
    pub applied: bool,
}

fn shown(v: Option<&str>) -> String {
    v.map_or_else(|| "NULL".to_string(), |s| format!("{s:?}"))
}

/// The dry run (the definer's call, rolled back) or the applied correction.
///
/// # Errors
/// No such paper, the definer refusing (PMC01..PMC06; nothing is written), or
/// a statement failing.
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
    let audit_id: Uuid =
        sqlx::query_scalar("SELECT public.epigraph_correct_paper_metadata($1, $2, $3, $4)")
            .bind(o.paper)
            .bind(o.title.as_deref())
            .bind(o.journal.as_deref())
            .bind(&o.reason)
            .fetch_one(&mut *tx)
            .await?;
    if o.apply {
        tx.commit().await?;
        writeln!(
            out,
            "APPLIED: paper {} corrected; audit row {audit_id} (paper_correction_audit, act \
             metadata.correct)",
            o.paper
        )?;
    } else {
        tx.rollback().await?;
        writeln!(
            out,
            "DRY RUN: the definer accepted the correction and it was rolled back; nothing was \
             written. --apply commits it with its audit row."
        )?;
    }
    Ok(Report {
        audit_id,
        applied: o.apply,
    })
}
