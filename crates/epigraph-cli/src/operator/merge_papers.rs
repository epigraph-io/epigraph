//! `merge-papers`: fold a DUPLICATE `papers` row into the CANONICAL row of
//! the same document, and `reverse-merge-papers`, its reversal from the run's
//! manifest (backlog ab6aa8f4).
//!
//! A duplicate is a second row of one document in one scope, keyed under
//! another spelling of its key: an arXiv link beside the arXiv DOI (stored
//! verbatim before backlog 82ae05b3), or a case variant of a DOI.
//!
//! # What the merge does
//!
//! In ONE transaction, holding the advisory lock [`LOCK_NAME`]:
//!
//! 1. every edge that names the duplicate (as `source_type = 'paper'` or as
//!    `target_type = 'paper'`; any relationship, in force or retracted: the
//!    paper's `asserts` edges and `ingested_claim` records, its `authored`
//!    edges, and anything else) is RE-POINTED to the canonical row: the same
//!    edge row, that one endpoint changed, under the
//!    `epigraph.ingest_written_edge` declaration so each edge keeps its ingest
//!    marker (as `split-paper` does). A maintenance session is a privileged
//!    writer, so a signed edge keeps its signature columns and reads "changed
//!    since it was signed" until the reversal moves it back. An in-force
//!    edge that states a fact the canonical row already holds in force (the
//!    same end, other endpoint, relationship, ingest principal and tenancy:
//!    [`PARALLEL_SQL`]; the usual case when one ingester wrote the document
//!    under both keys) is re-pointed CLOSED (`valid_to = now()`), so no fact
//!    is held twice in force on the canonical row; the dry run counts these.
//!    An edge that records an operator's author replacement
//!    (`replaces_author`) also states WHOM it replaced: it is closed only
//!    beside one naming the same author, written no earlier;
//! 2. each `paper_ingest_records` row of the duplicate is COPIED onto the
//!    canonical row for a principal the canonical row has no record of (`ON
//!    CONFLICT DO NOTHING`: the canonical row's own record wins);
//! 3. the duplicate is RETIRED: re-keyed to [`retired_key`] through migration
//!    376's audited definer `epigraph_correct_paper_doi` (one `doi.correct`
//!    row in `paper_correction_audit` naming the old key and the reason), so no
//!    lookup of the document's key reaches it any more. It is not deleted: the
//!    maintenance role holds no DELETE on `papers`, and the row with its
//!    audit trail is what the reversal restores;
//! 4. one `security_events` row ([`EVENT_APPLY`]).
//!
//! The manifest (every re-pointed edge and which end moved, every copied
//! record, the retired key) is `fsync`ed BEFORE the commit and gets a
//! `committed` line after it.
//!
//! # What it refuses (nothing is written)
//!
//! Two ids that are the same row, or a row that does not exist; two rows in
//! different scopes (a public row and a group's, or two groups': a merge
//! would hand one scope's assertions to another's readers); two keys that do
//! not name one document ([`same_document`]); a row already retired by a
//! merge; a duplicate that carries a licence (376's PKC06: clear it with
//! `epigraph_set_paper_licence`, and set the canonical row's if it needs
//! one); a duplicate another row was merged into by a publicize or a share
//! (`paper_merges`, migration 406) that is not reverted, because
//! `epigraph_revert_paper_merge` moves back only the edges that still name the
//! row it merged into, and this merge would re-point them away; an edge
//! between the two rows or from the duplicate to itself; and, under
//! `--apply`, a `--confirm-count` that is not the number of edges the run
//! re-points.
//!
//! # What it leaves
//!
//! The claims' `doi:<key>` labels keep the duplicate's spelling (as 376's
//! key correction leaves them); the duplicate's `source_digest` is not
//! copied; audit rows naming the duplicate stay as written. A duplicate whose
//! key is marked unresolved (`paper_key_unresolved`) loses the mark with the
//! re-key (376's definer deletes it); the dry run says so and the manifest
//! records it.
//!
//! # Concurrency
//!
//! The advisory lock serialises merge runs and reversals only; an ingest
//! does not take it. An ingest whose key lookup found the duplicate before
//! the merge committed waits on the row lock, then writes its edges onto the
//! duplicate after the merge retired it. Run a merge while no ingest of that document is in
//! flight, and check afterwards that no edge names the retired row (a
//! reversal and a fresh merge fold any that do).
//!
//! # Reversal
//!
//! `reverse-merge-papers --manifest <file>` re-points each recorded edge
//! back, only while it still runs from or to the canonical row at the
//! recorded end with the recorded relationship (an edge moved since is left
//! alone and counted), re-opens each edge the merge closed while it still
//! holds the window the merge set, and restores the duplicate's key, only
//! while it still holds [`retired_key`], with a hand-written `doi.correct` audit row (the
//! definer would refuse a case variant of the canonical key as already held),
//! and, with the key, the unresolved-key mark the merge cleared (its original
//! `marked_at` and audit row).
//! It refuses, writing nothing, while another row of the duplicate's scope
//! holds the old key exactly. The record copies stay: the maintenance role
//! holds no DELETE on `paper_ingest_records`; each copy names a principal
//! whose ingest of this document is real, and is read only beside that
//! principal's edges on the canonical row. A dry reversal rolls back.

use anyhow::{anyhow, bail, Context};
use chrono::Utc;
use epigraph_db::repos::paper::{canonical_document_key, document_identity_key};
use epigraph_db::{
    ingest_written_by_sql, AUTHORED_REPLACES_KEY, INGESTED_BY_PROPERTY, INGEST_WRITTEN_SETTING,
};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, Row};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "merge-papers";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied merge.
pub const EVENT_APPLY: &str = "paper.merge";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "paper.merge_reverse";
/// The session advisory lock an applied merge or reversal holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:merge-papers";
/// The key prefix of a duplicate retired by a merge.
pub const RETIRED_KEY_PREFIX: &str = "urn:epigraph:merged:";

/// The key a merged duplicate is retired to: [`RETIRED_KEY_PREFIX`] and its
/// own id. Unique per row, so no two retired rows collide on a scope's key
/// index, and never a document key an ingest computes.
#[must_use]
pub fn retired_key(duplicate: Uuid) -> String {
    format!("{RETIRED_KEY_PREFIX}{duplicate}")
}

/// Whether two stored keys name ONE document: the case-folded identity
/// (`document_identity_key`) of each key's `canonical_document_key` is the
/// same and is not empty. So an arXiv link and the arXiv DOI are one
/// document, and so are two case variants of one DOI; a placeholder or a
/// blank key names no document and matches nothing.
#[must_use]
pub fn same_document(a: &str, b: &str) -> bool {
    match (
        document_identity_key(&canonical_document_key(a)),
        document_identity_key(&canonical_document_key(b)),
    ) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// How it is known that the two rows are one document: the codes of
/// `epigraph_paper_merge_reasons('merge')`, in its order (a test compares).
/// They are the author merge's where they can be true of a document. The
/// manifest and the audit rows hold a code, no text (migration 517).
pub const REASONS: [&str; 4] = [
    "same_document_key",
    "author_confirmed",
    "publication_record",
    "mistaken_undo",
];

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub duplicate: Uuid,
    pub canonical: Uuid,
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    /// One of [`REASONS`]; a dry run may leave it empty.
    pub reason: String,
    pub lock_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// The two ids are equal; a `--reason` that is not one of [`REASONS`] (what
/// was given is not repeated); under `--apply`, no `--confirm-count`,
/// `--manifest-out` or `--reason`, or a manifest path that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.duplicate == o.canonical {
        bail!("--duplicate and --canonical name the same paper; nothing to merge");
    }
    if !(REASONS.contains(&o.reason.as_str()) || o.reason.is_empty() && !o.apply) {
        bail!(
            "merge-papers needs --reason, one of: {}",
            REASONS.join(", ")
        );
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's to_move>");
        }
        let Some(path) = &o.manifest_out else {
            bail!("--apply needs --manifest-out <a new file>");
        };
        if path.exists() {
            bail!(
                "--manifest-out {} exists; a manifest is never overwritten",
                path.display()
            );
        }
    }
    Ok(())
}

/// One `papers` row as the merge reads it.
#[derive(Debug, Clone)]
pub struct PaperRow {
    pub id: Uuid,
    pub doi: String,
    pub visibility: String,
    pub owner_group_id: Uuid,
    pub licence: Option<String>,
    pub has_source_digest: bool,
}

impl PaperRow {
    /// The scope a key is unique in (migration 246): the world for a public
    /// row, else its owner group.
    fn scope(&self) -> Option<Uuid> {
        if self.visibility == "public" {
            None
        } else {
            Some(self.owner_group_id)
        }
    }
}

/// One edge naming the duplicate, and which end names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperEdge {
    pub id: Uuid,
    /// `"source"` or `"target"`.
    pub end: &'static str,
    /// The other endpoint, and its type.
    pub other: Uuid,
    pub other_type: String,
    pub relationship: String,
    pub in_force: bool,
    /// In force, and the canonical row already holds an in-force edge of the
    /// same fact: the same end, other endpoint, relationship, ingest
    /// principal and tenancy ([`PARALLEL_SQL`]). The merge closes it
    /// (`valid_to = now()`) as it re-points it.
    pub parallel: bool,
}

/// SQL over the duplicate's edge `e` (`$2` = the canonical row): the
/// canonical row already holds an in-force edge `c` that states the same fact
/// as `e` would once re-pointed. The same end names the paper, the same other
/// endpoint and relationship, the same ingest principal (the marker's `by`
/// and the `ingested_by` property, each NULL-safe: the ingest writes one row
/// of a fact PER PRINCIPAL, so two principals' rows are not parallel), and
/// the same tenancy (visibility, owner and co-owner group: closing an edge
/// that another reader set relies on would hide the fact from it).
///
/// An `e` carrying `{replaces}` (`AUTHORED_REPLACES_KEY`: an operator's author
/// replacement, on an `authored` or an `author_replacement` edge) is also the
/// record of WHOM its agent replaced, so only a `c` naming the same replaced
/// author states its fact. `c` must also be no older than `e`: the readers
/// count a replacement only when it was written at or after the replaced
/// author's last retraction, and the merge brings the duplicate's retraction
/// along, so an older `c` could stop counting while `e` is closed.
const PARALLEL_SQL: &str = "EXISTS (SELECT 1 FROM public.edges c \
     WHERE c.id <> e.id AND c.relationship = e.relationship \
       AND (c.valid_to IS NULL OR c.valid_to > now()) \
       AND CASE WHEN e.source_type = 'paper' AND e.source_id = $1 \
                THEN c.source_type = 'paper' AND c.source_id = $2 \
                     AND c.target_id = e.target_id AND c.target_type = e.target_type \
                ELSE c.target_type = 'paper' AND c.target_id = $2 \
                     AND c.source_id = e.source_id AND c.source_type = e.source_type END \
       AND ({by_c}) IS NOT DISTINCT FROM ({by_e}) \
       AND (c.properties ->> '{ingested_by}') IS NOT DISTINCT FROM \
           (e.properties ->> '{ingested_by}') \
       AND (e.properties ->> '{replaces}' IS NULL \
            OR (c.properties ->> '{replaces}' = e.properties ->> '{replaces}' \
                AND c.created_at >= e.created_at)) \
       AND c.visibility = e.visibility \
       AND c.owner_group_id IS NOT DISTINCT FROM e.owner_group_id \
       AND c.co_owner_group_id IS NOT DISTINCT FROM e.co_owner_group_id)";

/// What the merge would do.
#[derive(Debug, Clone)]
pub struct Plan {
    pub duplicate: PaperRow,
    pub canonical: PaperRow,
    pub edges: Vec<PaperEdge>,
    /// Principals with an ingest record on the duplicate and none on the
    /// canonical row (copied).
    pub records_to_copy: Vec<Uuid>,
    /// Principals with a record on both rows (the canonical one is kept).
    pub records_on_both: Vec<Uuid>,
    /// The duplicate's unresolved-key mark (`paper_key_unresolved`, migration
    /// 376) as `(marked_at, audit_id)`, if it carries one: the retirement's
    /// key correction clears it, the manifest records it and the reversal
    /// restores it.
    pub unresolved_mark: Option<(String, Uuid)>,
    /// Why the merge may not run; empty when it may.
    pub refusals: Vec<String>,
}

impl Plan {
    /// The number of edges the merge re-points: `--confirm-count`.
    #[must_use]
    pub fn to_move(&self) -> u64 {
        self.edges.len() as u64
    }

    /// The number of edges the merge closes as it re-points them
    /// ([`PaperEdge::parallel`]).
    #[must_use]
    pub fn to_close(&self) -> u64 {
        self.edges.iter().filter(|e| e.parallel).count() as u64
    }
}

async fn read_row(
    conn: &mut PgConnection,
    id: Uuid,
    lock: bool,
) -> anyhow::Result<Option<PaperRow>> {
    let sql = format!(
        "SELECT id, doi, visibility::text, owner_group_id, licence, source_digest IS NOT NULL \
           FROM public.papers WHERE id = $1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row: Option<(Uuid, String, String, Uuid, Option<String>, bool)> = sqlx::query_as(&sql)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row.map(
        |(id, doi, visibility, owner_group_id, licence, has_source_digest)| PaperRow {
            id,
            doi,
            visibility,
            owner_group_id,
            licence,
            has_source_digest,
        },
    ))
}

async fn read_plan(conn: &mut PgConnection, o: &Options, lock: bool) -> anyhow::Result<Plan> {
    let Some(duplicate) = read_row(conn, o.duplicate, lock).await? else {
        bail!(
            "no papers row {} (--duplicate); nothing was done",
            o.duplicate
        );
    };
    let Some(canonical) = read_row(conn, o.canonical, lock).await? else {
        bail!(
            "no papers row {} (--canonical); nothing was done",
            o.canonical
        );
    };
    let parallel = PARALLEL_SQL
        .replace("{by_c}", &ingest_written_by_sql("c"))
        .replace("{by_e}", &ingest_written_by_sql("e"))
        .replace("{ingested_by}", INGESTED_BY_PROPERTY)
        .replace("{replaces}", AUTHORED_REPLACES_KEY);
    let edges: Vec<PaperEdge> = sqlx::query(&format!(
        "SELECT e.id, \
                CASE WHEN e.source_type = 'paper' AND e.source_id = $1 THEN 'source' \
                     ELSE 'target' END, \
                CASE WHEN e.source_type = 'paper' AND e.source_id = $1 THEN e.target_id \
                     ELSE e.source_id END, \
                CASE WHEN e.source_type = 'paper' AND e.source_id = $1 THEN e.target_type \
                     ELSE e.source_type END, \
                e.relationship::text, \
                (e.valid_to IS NULL OR e.valid_to > now()), \
                ((e.valid_to IS NULL OR e.valid_to > now()) AND {parallel}) \
           FROM public.edges e \
          WHERE (e.source_type = 'paper' AND e.source_id = $1) \
             OR (e.target_type = 'paper' AND e.target_id = $1) \
          ORDER BY e.id",
    ))
    .bind(o.duplicate)
    .bind(o.canonical)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| PaperEdge {
        id: r.get(0),
        end: if r.get::<String, _>(1) == "source" {
            "source"
        } else {
            "target"
        },
        other: r.get(2),
        other_type: r.get(3),
        relationship: r.get(4),
        in_force: r.get(5),
        parallel: r.get(6),
    })
    .collect();
    let records: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT d.ingested_by, \
                EXISTS (SELECT 1 FROM public.paper_ingest_records c \
                         WHERE c.paper_id = $2 AND c.ingested_by = d.ingested_by) \
           FROM public.paper_ingest_records d WHERE d.paper_id = $1 ORDER BY d.ingested_by",
    )
    .bind(o.duplicate)
    .bind(o.canonical)
    .fetch_all(&mut *conn)
    .await?;
    let unresolved_mark: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT marked_at::text, audit_id FROM public.paper_key_unresolved WHERE paper_id = $1",
    )
    .bind(o.duplicate)
    .fetch_optional(&mut *conn)
    .await?;
    let merged_in: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM public.paper_merges \
          WHERE merged_into = $1 AND reverted_at IS NULL ORDER BY merged_at, id",
    )
    .bind(o.duplicate)
    .fetch_all(&mut *conn)
    .await?;
    let mut refusals = Vec::new();
    if duplicate.visibility != canonical.visibility || duplicate.scope() != canonical.scope() {
        refusals.push(format!(
            "the two rows are in different scopes ({}/{} and {}/{}); a merge would hand one \
             scope's assertions to another's readers",
            duplicate.visibility,
            duplicate.owner_group_id,
            canonical.visibility,
            canonical.owner_group_id
        ));
    }
    for row in [&duplicate, &canonical] {
        if row.doi.starts_with(RETIRED_KEY_PREFIX) {
            refusals.push(format!(
                "paper {} is already retired by a merge (key {:?})",
                row.id, row.doi
            ));
        }
    }
    if !same_document(&duplicate.doi, &canonical.doi) {
        refusals.push(format!(
            "the keys {:?} and {:?} do not name one document (their canonical identities \
             differ, or one is a placeholder)",
            duplicate.doi, canonical.doi
        ));
    }
    if let Some(l) = &duplicate.licence {
        refusals.push(format!(
            "the duplicate carries the licence {l:?}, set for its own key; clear it with \
             epigraph_set_paper_licence(duplicate, NULL, reason) first (and set the canonical \
             row's licence if it needs one)"
        ));
    }
    if !merged_in.is_empty() {
        let ids: Vec<String> = merged_in.iter().map(Uuid::to_string).collect();
        refusals.push(format!(
            "{} merge(s) into the duplicate are in force (paper_merges {}); re-pointing its edges \
             would leave each one unable to be reverted in full. Revert them first \
             (epigraph_revert_paper_merge(merge, reason code)), or keep this row as the canonical \
             one",
            ids.len(),
            ids.join(", ")
        ));
    }
    let crossing = edges
        .iter()
        .filter(|e| e.other_type == "paper" && (e.other == o.duplicate || e.other == o.canonical))
        .count();
    if crossing > 0 {
        refusals.push(format!(
            "{crossing} edge(s) join the duplicate to itself or to the canonical row; re-pointed, \
             each would join the canonical row to itself"
        ));
    }
    Ok(Plan {
        duplicate,
        canonical,
        edges,
        records_to_copy: records.iter().filter(|r| !r.1).map(|r| r.0).collect(),
        records_on_both: records.iter().filter(|r| r.1).map(|r| r.0).collect(),
        unresolved_mark,
        refusals,
    })
}

fn describe(p: &Plan, out: &mut impl Write) -> anyhow::Result<()> {
    for (role, row) in [("duplicate", &p.duplicate), ("canonical", &p.canonical)] {
        writeln!(
            out,
            "{role} {}: key {:?}, {} (owner {}), licence {}, source digest {}",
            row.id,
            row.doi,
            row.visibility,
            row.owner_group_id,
            row.licence.as_deref().unwrap_or("none"),
            if row.has_source_digest { "set" } else { "none" },
        )?;
    }
    let mut by_rel: BTreeMap<(&str, &str), (u64, u64)> = BTreeMap::new();
    for e in &p.edges {
        let c = by_rel.entry((e.end, e.relationship.as_str())).or_default();
        if e.in_force {
            c.0 += 1;
        } else {
            c.1 += 1;
        }
    }
    writeln!(
        out,
        "edges naming the duplicate: {}{}",
        p.edges.len(),
        by_rel
            .iter()
            .map(|((end, rel), (live, retracted))| format!(
                "; as {end} of {rel}: {live} in force, {retracted} retracted"
            ))
            .collect::<String>()
    )?;
    if p.to_close() > 0 {
        writeln!(
            out,
            "parallel: {} in-force edge(s) state a fact the canonical row already holds in \
             force (same end, endpoint, relationship, ingest principal and tenancy); each is \
             re-pointed CLOSED (valid_to = now()) so the fact is not held twice, and the \
             reversal re-opens it",
            p.to_close()
        )?;
    }
    writeln!(
        out,
        "ingest records: {} to copy onto the canonical row, {} already on it (kept)",
        p.records_to_copy.len(),
        p.records_on_both.len()
    )?;
    if p.duplicate.has_source_digest && !p.canonical.has_source_digest {
        writeln!(
            out,
            "note: the duplicate's source digest is not copied (set once, by ingest)"
        )?;
    }
    writeln!(
        out,
        "retire: the duplicate is re-keyed to {:?} (epigraph_correct_paper_doi, audited)",
        retired_key(p.duplicate.id)
    )?;
    if let Some((_, audit)) = &p.unresolved_mark {
        writeln!(
            out,
            "note: the duplicate's key is marked unresolved (audit row {audit}); the re-key \
             clears the mark, the manifest records it and the reversal restores it"
        )?;
    }
    for r in &p.refusals {
        writeln!(out, "REFUSED: {r}")?;
    }
    writeln!(out, "to_move: {} edge(s)", p.to_move())?;
    Ok(())
}

async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!("refusing: another merge-papers run holds `{LOCK_NAME}`; nothing was written");
    }
    Ok(())
}

async fn unlock(conn: &mut PgConnection) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
}

async fn declare(conn: &mut PgConnection, on: bool) -> anyhow::Result<()> {
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(INGEST_WRITTEN_SETTING)
        .bind(if on { "on" } else { "" })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Re-point the `end` of each edge in `ids` from paper `from` to paper `to`
/// (a compare-and-swap on the end, its type and, when given, the
/// relationship), keeping ingest markers. Returns the number moved.
async fn repoint(
    conn: &mut PgConnection,
    id: Uuid,
    end: &str,
    from: Uuid,
    to: Uuid,
    relationship: Option<&str>,
) -> anyhow::Result<u64> {
    let sql = if end == "source" {
        "UPDATE public.edges SET source_id = $3 \
          WHERE id = $1 AND source_type = 'paper' AND source_id = $2 \
            AND ($4::text IS NULL OR relationship = $4)"
    } else {
        "UPDATE public.edges SET target_id = $3 \
          WHERE id = $1 AND target_type = 'paper' AND target_id = $2 \
            AND ($4::text IS NULL OR relationship = $4)"
    };
    Ok(sqlx::query(sql)
        .bind(id)
        .bind(from)
        .bind(to)
        .bind(relationship)
        .execute(&mut *conn)
        .await?
        .rows_affected())
}

/// Close the in-force edge `id` (`valid_to = now()`, the transaction's
/// start). Returns its prior `valid_to` (NULL or a future time) and the value
/// set, both as `timestamptz` text, for the manifest.
async fn close(conn: &mut PgConnection, id: Uuid) -> anyhow::Result<(Option<String>, String)> {
    let prior: Option<String> =
        sqlx::query_scalar("SELECT valid_to::text FROM public.edges WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
    let set: String = sqlx::query_scalar(
        "UPDATE public.edges SET valid_to = now() \
          WHERE id = $1 AND (valid_to IS NULL OR valid_to > now()) \
          RETURNING valid_to::text",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| anyhow!("edge {id} was not in force when closed; rolled back"))?;
    Ok((prior, set))
}

fn manifest_line(file: &mut File, v: &Value) -> anyhow::Result<()> {
    let mut s = serde_json::to_string(v)?;
    s.push('\n');
    file.write_all(s.as_bytes())?;
    Ok(())
}

/// What a run did.
#[derive(Debug, Default, Clone, Copy)]
pub struct Report {
    pub to_move: u64,
    pub moved: u64,
    /// Of `moved`, the parallel edges closed as they were re-pointed.
    pub closed: u64,
    pub records_copied: u64,
    pub refused: bool,
}

/// The dry run (read-only) or the applied merge.
///
/// # Errors
/// No such paper; under `--apply`, a refusal (module doc), the lock held, a
/// `--confirm-count` that is not the plan's, or a statement failing (the one
/// transaction rolls back).
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    if !o.apply {
        let mut tx = conn.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let p = read_plan(&mut tx, o, false).await?;
        tx.rollback().await?;
        describe(&p, out)?;
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written.{}",
            if p.refusals.is_empty() {
                format!(
                    " --apply --confirm-count {} --manifest-out <new file> --reason <code> \
                     merges the duplicate.",
                    p.to_move()
                )
            } else {
                " --apply refuses while any REFUSED line stands.".to_string()
            }
        )?;
        return Ok(Report {
            to_move: p.to_move(),
            refused: !p.refusals.is_empty(),
            ..Report::default()
        });
    }
    try_lock(conn).await?;
    let result = apply(conn, o, session_user, out).await;
    unlock(conn).await;
    result
}

async fn apply(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    let p = read_plan(&mut tx, o, true).await?;
    describe(&p, out)?;
    if !p.refusals.is_empty() {
        bail!(
            "refusing --apply: {} REFUSED line(s) above; nothing was written",
            p.refusals.len()
        );
    }
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != p.to_move() {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not the plan's to_move {}; re-run \
             the dry run. Nothing was written",
            p.to_move()
        );
    }
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    let (dup, canon) = (p.duplicate.id, p.canonical.id);
    let retired = retired_key(dup);
    sqlx::query(
        "INSERT INTO public.security_events (event_type, agent_id, success, details) \
         VALUES ($1, NULL, true, $2)",
    )
    .bind(EVENT_APPLY)
    .bind(json!({
        "reason": o.reason,
        "session_user": session_user,
        "duplicate_paper": dup,
        "canonical_paper": canon,
        "duplicate_key": p.duplicate.doi,
        "canonical_key": p.canonical.doi,
        "confirm_count": confirm,
        "manifest": path.display().to_string(),
    }))
    .execute(&mut *tx)
    .await?;

    let mut lines = Vec::new();
    declare(&mut tx, true).await?;
    let (mut moved, mut closed) = (0, 0);
    for e in &p.edges {
        let n = repoint(&mut tx, e.id, e.end, dup, canon, None).await?;
        if n != 1 {
            bail!(
                "edge {} was not re-pointed ({n} rows); rolled back, nothing was written",
                e.id
            );
        }
        moved += 1;
        let mut line = json!({
            "edge_id": e.id,
            "end": e.end,
            "from": dup,
            "to": canon,
            "relationship": e.relationship,
        });
        if e.parallel {
            let (prior, set) = close(&mut tx, e.id).await?;
            closed += 1;
            line["closed"] = json!({ "prior_valid_to": prior, "valid_to": set });
        }
        lines.push(line);
    }
    declare(&mut tx, false).await?;

    let copied: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO public.paper_ingest_records \
             (paper_id, ingested_by, human_id, prompt_snapshot_id, snapshot_started_at, \
              workflow_id, tool, ingested_at) \
         SELECT $2, d.ingested_by, d.human_id, d.prompt_snapshot_id, d.snapshot_started_at, \
                d.workflow_id, d.tool, d.ingested_at \
           FROM public.paper_ingest_records d WHERE d.paper_id = $1 \
         ON CONFLICT DO NOTHING \
         RETURNING ingested_by",
    )
    .bind(dup)
    .bind(canon)
    .fetch_all(&mut *tx)
    .await?;
    for agent in &copied {
        lines.push(json!({ "record_copied": agent, "onto": canon }));
    }

    // `epigraph_correct_paper_doi` deletes the duplicate's unresolved-key
    // mark; record it so the reversal can put it back.
    if let Some((marked_at, mark_audit)) = &p.unresolved_mark {
        lines.push(json!({
            "unresolved_mark": dup,
            "marked_at": marked_at,
            "audit_id": mark_audit,
        }));
    }
    let audit: Uuid = sqlx::query_scalar("SELECT public.epigraph_correct_paper_doi($1, $2, $3)")
        .bind(dup)
        .bind(&retired)
        .bind(format!(
            "merge-papers: merged into paper {canon}: {}",
            o.reason
        ))
        .fetch_one(&mut *tx)
        .await
        .context("retiring the duplicate's key (epigraph_correct_paper_doi)")?;
    lines.push(json!({
        "retired": dup,
        "old_key": p.duplicate.doi,
        "retired_key": retired,
        "audit_id": audit,
    }));

    // Created only now, after every refusal above (a refused run leaves no
    // manifest, so a retry may name the same path), and durable BEFORE the
    // commit. A failure here drops `tx`, which rolls the merge back.
    let mut file = super::create_private(path)
        .with_context(|| format!("creating manifest {}", path.display()))?;
    manifest_line(
        &mut file,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "duplicate_paper": dup,
            "canonical_paper": canon,
            "confirm_count": confirm,
        }),
    )?;
    for l in &lines {
        manifest_line(&mut file, l)?;
    }
    file.sync_all()?;
    tx.commit().await?;
    manifest_line(&mut file, &json!({ "committed": true }))?;
    file.sync_all()?;
    writeln!(
        out,
        "APPLIED: {moved} edge(s) re-pointed onto paper {canon} ({closed} closed as parallel); \
         {} ingest record(s) copied; paper {dup} retired as {retired:?} (audit row {audit}); \
         manifest {}",
        copied.len(),
        path.display()
    )?;
    Ok(Report {
        to_move: p.to_move(),
        moved,
        closed,
        records_copied: copied.len() as u64,
        refused: false,
    })
}

/// What a reversal did.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReverseReport {
    pub recorded: u64,
    pub restored: u64,
    /// Of `restored`, the edges the merge closed as parallel and the reversal
    /// re-opened.
    pub reopened: u64,
    /// Of `restored`, the edges the merge closed whose window changed since:
    /// re-pointed back, the window left alone.
    pub left_closed: u64,
    pub not_matched: u64,
    pub key_restored: bool,
    /// The duplicate's unresolved-key mark was put back.
    pub mark_restored: bool,
    pub records_left: u64,
}

impl ReverseReport {
    /// 3 when a recorded edge, its validity window or the duplicate's key was
    /// not put back, else 0. `records_left` does not count: no run removes them.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.not_matched > 0 || self.left_closed > 0 || !self.key_restored {
            3
        } else {
            0
        }
    }
}

#[derive(Debug)]
struct EdgeLine {
    edge: Uuid,
    end: String,
    from: Uuid,
    to: Uuid,
    relationship: String,
    /// Closed by the merge as parallel: `(prior valid_to, valid_to set)`.
    closed: Option<(Option<String>, String)>,
}

#[derive(Debug)]
struct Retired {
    paper: Uuid,
    old_key: String,
    retired_key: String,
}

#[derive(Debug)]
struct Manifest {
    canonical: Uuid,
    edges: Vec<EdgeLine>,
    records: Vec<Uuid>,
    retired: Retired,
    /// The duplicate's unresolved-key mark the merge cleared:
    /// `(marked_at, audit_id)`.
    unresolved_mark: Option<(String, Uuid)>,
}

fn read_manifest(path: &Path) -> anyhow::Result<Manifest> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    if header.get("manifest").and_then(Value::as_str) != Some(OPERATION)
        || header.get("version").and_then(Value::as_i64) != Some(VERSION)
    {
        bail!(
            "{} is not a version {VERSION} {OPERATION} manifest; nothing was done",
            path.display()
        );
    }
    let uuid_of = |v: &Value, k: &str| -> anyhow::Result<Uuid> {
        v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("manifest line without {k}: {v}"))?
            .parse()
            .with_context(|| format!("{k} in {v}"))
    };
    let str_of = |v: &Value, k: &str| -> anyhow::Result<String> {
        Ok(v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("manifest line without {k}: {v}"))?
            .to_string())
    };
    let canonical = uuid_of(&header, "canonical_paper")?;
    let (mut edges, mut records, mut retired) = (Vec::new(), Vec::new(), None);
    let mut unresolved_mark = None;
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line)?;
        if v.get("committed").is_some() {
            continue;
        }
        if v.get("edge_id").is_some() {
            let end = str_of(&v, "end")?;
            if end != "source" && end != "target" {
                bail!("manifest line with end {end:?}: {line}");
            }
            let closed = match v.get("closed") {
                None => None,
                Some(c) => Some((
                    c.get("prior_valid_to")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    str_of(c, "valid_to")?,
                )),
            };
            edges.push(EdgeLine {
                edge: uuid_of(&v, "edge_id")?,
                end,
                from: uuid_of(&v, "from")?,
                to: uuid_of(&v, "to")?,
                relationship: str_of(&v, "relationship")?,
                closed,
            });
        } else if v.get("record_copied").is_some() {
            records.push(uuid_of(&v, "record_copied")?);
        } else if v.get("unresolved_mark").is_some() {
            unresolved_mark = Some((str_of(&v, "marked_at")?, uuid_of(&v, "audit_id")?));
        } else if v.get("retired").is_some() {
            retired = Some(Retired {
                paper: uuid_of(&v, "retired")?,
                old_key: str_of(&v, "old_key")?,
                retired_key: str_of(&v, "retired_key")?,
            });
        }
    }
    let retired = retired.ok_or_else(|| {
        anyhow!(
            "{} records no retired duplicate; it is not a complete manifest",
            path.display()
        )
    })?;
    Ok(Manifest {
        canonical,
        edges,
        records,
        retired,
        unresolved_mark,
    })
}

/// Undo a merge from its manifest (see the module doc).
///
/// # Errors
/// The manifest cannot be read or is not this operation's; the lock is held;
/// another row of the duplicate's scope holds its old key; a statement fails
/// (the reversal's one transaction rolls back).
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let m = read_manifest(manifest)?;
    if apply {
        try_lock(conn).await?;
    }
    let result = reverse_inner(conn, &m, manifest, apply, lock_timeout, session_user, out).await;
    if apply {
        unlock(conn).await;
    }
    result
}

async fn reverse_inner(
    conn: &mut PgConnection,
    m: &Manifest,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let mut r = ReverseReport {
        recorded: m.edges.len() as u64,
        ..ReverseReport::default()
    };
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *tx)
        .await?;
    let dup = m.retired.paper;
    // The old key, back in the duplicate's scope, must not collide with a row
    // written under it since (the scope's key index would refuse it).
    let holder: Option<Uuid> = sqlx::query_scalar(
        "SELECT k.id FROM public.papers k, public.papers d \
          WHERE d.id = $1 AND k.id <> d.id AND k.doi = $2 \
            AND k.visibility = d.visibility \
            AND (k.visibility = 'public' OR k.owner_group_id = d.owner_group_id) \
          LIMIT 1",
    )
    .bind(dup)
    .bind(&m.retired.old_key)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(h) = holder {
        bail!(
            "refusing: paper {h} of the duplicate's scope now holds its old key {:?}; the \
             duplicate cannot take it back. Nothing was written",
            m.retired.old_key
        );
    }
    declare(&mut tx, true).await?;
    for l in &m.edges {
        let n = repoint(&mut tx, l.edge, &l.end, l.to, l.from, Some(&l.relationship)).await?;
        if n > 0 {
            r.restored += 1;
            // Re-open an edge the merge closed, only while it still holds
            // the window the merge set (one closed or re-opened since is
            // left alone).
            if let Some((prior, set)) = &l.closed {
                let reopened = sqlx::query(
                    "UPDATE public.edges SET valid_to = $2::timestamptz \
                      WHERE id = $1 AND valid_to = $3::timestamptz",
                )
                .bind(l.edge)
                .bind(prior)
                .bind(set)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                r.reopened += reopened;
                r.left_closed += u64::from(reopened == 0);
            }
        } else {
            r.not_matched += 1;
        }
    }
    declare(&mut tx, false).await?;
    let rekeyed = sqlx::query("UPDATE public.papers SET doi = $2 WHERE id = $1 AND doi = $3")
        .bind(dup)
        .bind(&m.retired.old_key)
        .bind(&m.retired.retired_key)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if rekeyed == 1 {
        r.key_restored = true;
        sqlx::query(
            "INSERT INTO public.paper_correction_audit \
                 (paper_id, act, old_doi, new_doi, reason, principal_id, actor) \
             VALUES ($1, 'doi.correct', $2, $3, $4, public.epigraph_principal_id(), \
                     session_user::text)",
        )
        .bind(dup)
        .bind(&m.retired.retired_key)
        .bind(&m.retired.old_key)
        .bind(format!(
            "reverse-merge-papers: un-merged from paper {} ({})",
            m.canonical,
            manifest.display()
        ))
        .execute(&mut *tx)
        .await?;
        // The mark the merge's key correction cleared, with its own time and
        // audit row (the audit row outlives the mark: no foreign key cascade).
        if let Some((marked_at, mark_audit)) = &m.unresolved_mark {
            r.mark_restored = sqlx::query(
                "INSERT INTO public.paper_key_unresolved (paper_id, marked_at, audit_id) \
                 VALUES ($1, $2::timestamptz, $3) ON CONFLICT (paper_id) DO NOTHING",
            )
            .bind(dup)
            .bind(marked_at)
            .bind(mark_audit)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
        }
    }
    r.records_left = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM public.paper_ingest_records \
          WHERE paper_id = $1 AND ingested_by = ANY($2)",
    )
    .bind(m.canonical)
    .bind(&m.records)
    .fetch_one(&mut *tx)
    .await?
    .try_into()
    .unwrap_or(0);
    if apply {
        if r.restored > 0 || r.key_restored {
            sqlx::query(
                "INSERT INTO public.security_events (event_type, agent_id, success, details) \
                 VALUES ($1, NULL, true, $2)",
            )
            .bind(EVENT_REVERSE)
            .bind(json!({
                "manifest": manifest.display().to_string(),
                "session_user": session_user,
                "duplicate_paper": dup,
                "canonical_paper": m.canonical,
            }))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    writeln!(
        out,
        "{}: {} recorded edge(s); {} re-pointed back ({} re-opened{}); {} moved or changed since \
         (left alone); \
         duplicate key {}{}; {} copied ingest record(s) left on the canonical row (the \
         maintenance role holds no DELETE on paper_ingest_records)",
        if apply {
            "REVERSED"
        } else {
            "DRY RUN (rolled back)"
        },
        r.recorded,
        r.restored,
        r.reopened,
        if r.left_closed > 0 {
            format!(
                ", {} with a window changed since, left alone",
                r.left_closed
            )
        } else {
            String::new()
        },
        r.not_matched,
        if r.key_restored {
            format!("restored to {:?}", m.retired.old_key)
        } else {
            "not restored (it no longer holds the retired key)".to_string()
        },
        if r.mark_restored {
            "; unresolved-key mark restored"
        } else {
            ""
        },
        r.records_left
    )?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_document_by_its_canonical_identity() {
        // An arXiv link and the arXiv DOI (synthetic id).
        assert!(same_document(
            "https://arxiv.org/abs/2601.01234",
            "10.48550/arXiv.2601.01234"
        ));
        assert!(same_document(
            "arXiv:2601.01234v2",
            "10.48550/arXiv.2601.01234"
        ));
        // Case variants of one DOI.
        assert!(same_document("10.5555/AbC.1", "10.5555/abc.1"));
        assert!(same_document(
            "https://doi.org/10.5555/abc.1",
            "10.5555/ABC.1"
        ));
        // Two documents.
        assert!(!same_document("10.5555/abc.1", "10.5555/abc.2"));
        assert!(!same_document(
            "https://arxiv.org/abs/2601.01234",
            "10.48550/arXiv.2601.01235"
        ));
        // A placeholder names no document.
        assert!(!same_document("unknown", "unknown"));
        assert!(!same_document("", ""));
    }

    #[test]
    fn a_retired_key_is_unique_and_no_document_key() {
        let a = retired_key(Uuid::from_u128(1));
        assert!(a.starts_with(RETIRED_KEY_PREFIX));
        assert_ne!(a, retired_key(Uuid::from_u128(2)));
        assert!(!epigraph_db::repos::paper::is_placeholder_document_key(&a));
        assert_eq!(canonical_document_key(&a), a);
    }
}
