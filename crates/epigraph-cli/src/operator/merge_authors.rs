//! `merge-authors`: record that a group's author record and another author
//! record are one author, through migration 476's audited maintenance definer
//! `epigraph_merge_authors` (backlog 34864fb5).
//!
//! The widening acts merge two author records only when both carry the same
//! ORCID and no one has marked the pair as two people. This verb is for the
//! rest: a person says that two records are one author, including a pair kept
//! apart by an earlier revert. It ends that mark; reverting the merge
//! (`epigraph_revert_agent_merge(merge, reason)`) sets it again.
//!
//! Like every `epigraph-operator` verb it connects on [`super::DSN_ENV`]
//! alone and refuses a session user outside `epigraph_maintenance`.
//!
//! Both modes call the definer, so a dry run meets every refusal it would
//! (AGM02, AGM06..AGM10). The dry run then ROLLS BACK: it writes nothing, not
//! even the audit row.

use anyhow::bail;
use sqlx::{Connection, PgConnection};
use std::io::Write;
use uuid::Uuid;

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    /// The record that stays.
    pub canonical: Uuid,
    /// The group's record that is merged into it.
    pub duplicate: Uuid,
    pub reason: String,
    pub apply: bool,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// The same id twice, or a blank `--reason`.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.canonical == o.duplicate {
        bail!("merge-authors needs two different author records");
    }
    if o.reason.trim().is_empty() {
        bail!("merge-authors needs --reason <how it is known that the two are one author>");
    }
    Ok(())
}

async fn describe(
    conn: &mut PgConnection,
    role: &str,
    id: Uuid,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let row: Option<(Option<String>, Option<Uuid>)> =
        sqlx::query_as("SELECT display_name, scope_group_id FROM public.agents WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((name, scope)) = row else {
        bail!("no author record {id}; nothing was changed");
    };
    writeln!(
        out,
        "{role}: {id} {:?} ({})",
        name.unwrap_or_default(),
        scope.map_or_else(|| "public".to_string(), |g| format!("group {g}"))
    )?;
    Ok(())
}

/// The dry run (the definer's call, rolled back) or the applied merge.
/// Returns the `agent_merges` row's id (rolled back in a dry run).
///
/// # Errors
/// No such record, the definer refusing (nothing is written), or a statement
/// failing.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    out: &mut impl Write,
) -> anyhow::Result<Uuid> {
    let mut tx = conn.begin().await?;
    describe(&mut tx, "canonical", o.canonical, out).await?;
    describe(&mut tx, "duplicate", o.duplicate, out).await?;
    let merge: Uuid = sqlx::query_scalar("SELECT public.epigraph_merge_authors($1, $2, $3)")
        .bind(o.canonical)
        .bind(o.duplicate)
        .bind(&o.reason)
        .fetch_one(&mut *tx)
        .await?;
    let (moved, closed, retired, marks): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM jsonb_object_keys(m.moved_edges)), \
                (SELECT count(*) FROM jsonb_object_keys(m.closed_edges)), \
                (SELECT count(*) FROM jsonb_object_keys(m.retired_edges)), \
                (SELECT count(*) FROM public.agent_kept_distinct k WHERE k.ended_by_merge = m.id) \
           FROM public.agent_merges m WHERE m.id = $1",
    )
    .bind(merge)
    .fetch_one(&mut *tx)
    .await?;
    writeln!(
        out,
        "edges moved: {moved} (closed as already stated by the canonical record: {closed}); \
         edges between the two retired: {retired}; kept-distinct marks ended: {marks}"
    )?;
    if o.apply {
        tx.commit().await?;
        writeln!(
            out,
            "APPLIED: {} merged into {}; merge {merge} (agent_merges). To take it back, on this \
             DSN: SELECT epigraph_revert_agent_merge('{merge}', '<reason>');",
            o.duplicate, o.canonical
        )?;
    } else {
        tx.rollback().await?;
        writeln!(
            out,
            "DRY RUN: the definer accepted the merge and it was rolled back; nothing was \
             written. --apply commits it."
        )?;
    }
    Ok(merge)
}
