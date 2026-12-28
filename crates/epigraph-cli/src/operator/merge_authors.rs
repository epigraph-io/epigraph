//! `merge-authors`: record that a group's author record and another author
//! record are one author, through migration 476's audited maintenance definer
//! `epigraph_merge_authors` (backlog 34864fb5), re-stated by 517.
//!
//! The widening acts merge two author records only when both carry the same
//! ORCID and no one has marked the pair as two people. This verb is for the
//! rest: a person says that two records are one author, including a pair kept
//! apart by an earlier revert. It ends that mark; reverting the merge
//! (`epigraph_revert_agent_merge(merge, reason)`) sets it again.
//!
//! A PUBLIC record can be the duplicate too, when the canonical one is public
//! and public documents record the same ORCID on both (migration 517; else
//! AGM07). No widening act joins such a pair, since neither is a group's.
//!
//! The reason is one of [`REASONS`], here as in the definer (migration 503):
//! the merge record and the security event hold a code, no text.
//!
//! Like every `epigraph-operator` verb it connects on [`super::DSN_ENV`]
//! alone and refuses a session user outside `epigraph_maintenance`.
//!
//! Both modes call the definer, so a dry run meets every refusal it would
//! (AGM02, AGM06..AGM10). The dry run then ROLLS BACK: it writes nothing, not
//! even the audit row.
//!
//! Nobody verified a recorded ORCID: it is what the writer of a document gave.
//! So both modes first print, for each record, the documents that give one,
//! who wrote the credit and whether it was retracted, for a person to look at.

use anyhow::bail;
use sqlx::{Connection, PgConnection};
use std::io::Write;
use uuid::Uuid;

/// How it is known that the two records are one author: the codes of
/// `epigraph_author_merge_reasons('merge')`, in its order (a test compares).
/// The definer takes `same_orcid` only for two records with the same recorded
/// ORCID.
pub const REASONS: [&str; 4] = [
    "same_orcid",
    "author_confirmed",
    "publication_record",
    "mistaken_undo",
];

/// Why a merge is taken back, for the undo this verb prints: the codes of
/// `epigraph_author_merge_reasons('undo')`, likewise.
pub const UNDO_REASONS: [&str; 5] = [
    "different_people",
    "wrong_orcid",
    "author_request",
    "not_confirmed",
    "rollback",
];

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    /// The record that stays.
    pub canonical: Uuid,
    /// The record that is merged into it: a group's, or a public one.
    pub duplicate: Uuid,
    /// One of [`REASONS`].
    pub reason: String,
    pub apply: bool,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// The same id twice, or a `--reason` that is not one of [`REASONS`]; what was
/// given is not repeated.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.canonical == o.duplicate {
        bail!("merge-authors needs two different author records");
    }
    if !REASONS.contains(&o.reason.as_str()) {
        bail!(
            "merge-authors needs --reason, one of: {}",
            REASONS.join(", ")
        );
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
    evidence(conn, id, out).await
}

/// Most credits listed for one record.
const EVIDENCE_LIMIT: usize = 20;

/// The credits of `id` that record an ORCID, the public ones first: only those
/// let a public record be merged away (AGM07).
async fn evidence(conn: &mut PgConnection, id: Uuid, out: &mut impl Write) -> anyhow::Result<()> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(String, String, bool, Option<String>, Option<String>, bool)> = sqlx::query_as(
        "SELECT e.properties -> 'ingest_written' ->> 'author_orcid', COALESCE(p.doi, p.title), \
                e.visibility::text = 'public', e.properties -> 'ingest_written' ->> 'by', \
                w.display_name, COALESCE(e.valid_to <= now(), false) \
           FROM public.edges e JOIN public.papers p ON p.id = e.target_id \
           LEFT JOIN public.agents w \
             ON w.id::text = e.properties -> 'ingest_written' ->> 'by' \
          WHERE e.source_type = 'agent' AND e.source_id = $1 AND e.target_type = 'paper' \
            AND e.relationship = 'authored' \
            AND e.properties -> 'ingest_written' ->> 'author_orcid' IS NOT NULL \
          ORDER BY 3 DESC, 6, 2, e.id",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        writeln!(out, "  no document records an ORCID for it")?;
    }
    for (orcid, document, public, by, writer, retracted) in rows.iter().take(EVIDENCE_LIMIT) {
        writeln!(
            out,
            "  ORCID {orcid:?} from {} document {document:?}, written by {} {:?}{}",
            if *public { "public" } else { "private" },
            by.as_deref().unwrap_or("(not recorded)"),
            writer.as_deref().unwrap_or_default(),
            if *retracted { " (RETRACTED)" } else { "" }
        )?;
    }
    if rows.len() > EVIDENCE_LIMIT {
        writeln!(out, "  and {} more", rows.len() - EVIDENCE_LIMIT)?;
    }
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
             DSN: SELECT epigraph_revert_agent_merge('{merge}', '<reason>'); the reason is one \
             of: {}",
            o.duplicate,
            o.canonical,
            UNDO_REASONS.join(", ")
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
