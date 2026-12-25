//! `type-retirements`: give every claim retired before the typed retirement
//! record existed its record (`retired_kind`, `retired_into`, `retired_at`,
//! `retired_by`, migration 398), and `reverse-retirement-types`, its exact
//! reversal from the run's manifest (backlog de65d02f, supersede phase 2,
//! backfill B-1).
//!
//! # Why
//!
//! Since this backlog item every act that retires a claim writes the record
//! in the act (`ClaimRepository::retirement_record_set_sql`). A claim retired
//! before that has `is_current = false` and four NULL columns, so a reader
//! cannot tell a revision from a duplicate mark, a merge or a withdrawal
//! without reconstructing it from edges. This reconstructs it once.
//!
//! # Selection
//!
//! Every claim that is RETIRED (`NOT is_current`) and has NO kind yet
//! (`retired_kind IS NULL`). A current claim is never selected, whatever it
//! carries: in particular a current claim with a legacy dedup property
//! (`properties.deduped_by`) and no `supersedes` is excluded by construction
//! (it was never retired; its cleanup is a separate item). The census counts
//! those rows so the operator can see they were left alone. A claim already
//! typed (by an act, or by an earlier run) is never re-typed.
//!
//! # Classes (first match wins), and the record each gets
//!
//! | class | how it is recognised | kind | `retired_into` |
//! |---|---|---|---|
//! | `identity_edge` | a dedup `same_as` edge from the row to its `supersedes` | identity | `supersedes` |
//! | `identity_legacy` | `properties.deduped_by` set (a raw-SQL dedup mark), unless it has no `supersedes` and an edge-backed revision successor | identity | `supersedes` |
//! | `merge` | `supersedes` set and a `supersedes` edge from it to the row | merge | `supersedes` |
//! | `revision` | a successor names the row in `supersedes` and has a `supersedes` edge to it | revision | the successor |
//! | `revision_column_only` | a successor names the row in `supersedes` (not a duplicate or a merge), no edge, and the successor is current or has its own `supersedes` edge to the row | revision | the successor |
//! | `replaced_edge_only` | a `supersedes` edge (either spelling) targets the row, no column link | replaced | the edge's source |
//! | `deprecated` | truth 0.05 (the deprecation sentinel) | withdrawal | NULL |
//! | `reverted_head` | `supersedes` set and the row's own `supersedes` edge to it (a reverted revision head) | withdrawal | NULL |
//! | `pointer_dedup` | `supersedes` set and no other record (a dedup mark made before identity edges) | identity | `supersedes` |
//! | `unknown` | none of the above | withdrawal | NULL |
//!
//! A RETIRED successor that names the row only in `supersedes` (no edge, no
//! dedup record) is read as a pointer-only duplicate of the row, not as its
//! revision: it is itself a `pointer_dedup` row into this one, and the two
//! readings cannot both hold. Pointer-only dedup marks outnumber column-only
//! revisions by orders of magnitude, so the row keeps its later class.
//!
//! Rows left for a person (HAND lines, never written): a legacy dedup mark
//! with no `supersedes`; a `replaced_edge_only` row without exactly one
//! in-force `supersedes` edge from a claim; any row whose pointer would name
//! itself; any row whose pointer a reader of the row may not see (it names a
//! missing claim, or a claim that is neither public nor private to the row's
//! own group, or the row is public and the claim is not). Migration 398's
//! guard refuses such a pointer on an app session; this run is privileged,
//! so it applies the row's audience itself.
//!
//! A revision with more than one successor (a FORK line) is typed into the
//! current successor, else the newest, with no time or actor (the
//! predecessor retired at an earlier successor's act), and listed.
//!
//! Rows typed but listed for review: every column-only revision, every
//! unknown withdrawal, and every row a retired pointer-only successor names
//! (LIST lines; the last carry a note), and every identity or merge row that a
//! successor also names as a revision predecessor (AMBIGUOUS lines). Review
//! them before `--apply`; a row that must be typed otherwise is resolved by
//! hand first.
//!
//! # Who and when: exact sources only
//!
//! `retired_at` and `retired_by` are written only from a source that records
//! the retirement itself, else left NULL; never from `updated_at`:
//! * identity: the dedup edge's `created_at` and its `dedup.marked_by` (a
//!   reconstructed edge, `dedup.backfilled_at` set, gives no time);
//! * merge: the merge's `supersedes` edge's `created_at`;
//! * revision: the successor's `created_at` (inserted in the act's
//!   transaction) and the agent of its supersede act edge;
//! * replaced: the edge's `created_at`;
//! * withdrawal: a live operator withdrawal record (`claim_withdrawals`), when
//!   there is one.
//!
//! Every row the run types says `retired_provenance = 'backfilled'` (migration
//! 489). No cause and no operator the retirer acted for is written: nothing
//! read here records either.
//!
//! A row that already carries a time or an actor keeps it. The UPDATE does
//! not set `updated_at`, but the `claims_updated_at` trigger bumps it on
//! every typed row (as migrations 052 and 144 accepted for their backfills).
//!
//! # Run shape
//!
//! Maintenance DSN only (`operator::connect`), and the session must be a
//! privileged writer (migration 398's guard would otherwise re-stamp the actor
//! and time, and refuse pointers it cannot see). A dry run is READ-ONLY: the
//! census (per class, HAND and FORK lines), nothing written. `--apply` needs
//! `--confirm-count` (the dry run's `to_type`), `--manifest-out` (a new file)
//! and `--reason`. It types batches of `--batch-size` selected rows in id
//! order, each in its own transaction under `lock_timeout`; each batch's lines
//! (with the row's prior time and actor) are appended to the manifest and
//! `fsync`ed BEFORE its COMMIT, and a `committed_batch` line follows it. One
//! `security_events` row per applied run, in its first batch.
//! `--max-batches` stops early; a re-run (a new manifest) picks up the rest,
//! since the selection is "untyped". An applied run holds the advisory lock
//! [`LOCK_NAME`].
//!
//! # Reversal
//!
//! `reverse-retirement-types --manifest <file>` clears exactly the records the
//! manifest names (restoring the prior time and actor), and only on a row
//! that is still retired and still carries exactly the record the run wrote
//! (kind, pointer, time and actor, and a provenance of `backfilled`, or none
//! from a build older than migration 489); any other row (reopened, re-typed or
//! re-retired by a live act since) is kept and counted. Only the rows of a
//! batch that a `committed_batch` line confirms are cleared: a batch with no
//! marker (the run stopped between its fsync and its marker, so it may or
//! may not have committed) is skipped and reported on an UNCONFIRMED line,
//! since a later run may have written the identical record to the same rows.
//! A dry run rolls back.

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "type-retirements";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "operator.retirements_typed";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "operator.retirement_types_reversed";
/// The largest batch a run takes.
pub const MAX_BATCH: usize = 10_000;
/// The session advisory lock an applied run or reversal holds.
pub const LOCK_NAME: &str = "epigraph-operator:type-retirements";

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub batch_size: usize,
    pub max_batches: Option<usize>,
    pub lock_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// `--batch-size` out of range; under `--apply`, a missing `--confirm-count`,
/// `--manifest-out` or `--reason`, or a manifest path that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.batch_size == 0 || o.batch_size > MAX_BATCH {
        bail!("--batch-size must be 1..={MAX_BATCH}");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's to_type>");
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
        if o.reason.trim().is_empty() {
            bail!("--apply needs --reason <text>");
        }
    }
    Ok(())
}

async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!(
            "refusing: another applied type-retirements or reverse-retirement-types holds the \
             advisory lock `{LOCK_NAME}`; nothing was written"
        );
    }
    Ok(())
}

async fn unlock(conn: &mut PgConnection) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
}

/// Refuse a session migration 398's guard would re-stamp.
async fn refuse_unprivileged(conn: &mut PgConnection) -> anyhow::Result<()> {
    let privileged: bool =
        sqlx::query_scalar("SELECT public.epigraph_session_is_privileged_writer()")
            .fetch_one(&mut *conn)
            .await
            .context("reading whether the session is a privileged writer")?;
    if !privileged {
        bail!(
            "refusing: this session is not a privileged writer (run it on the maintenance DSN); \
             nothing was written"
        );
    }
    Ok(())
}

/// The classifier: the untyped retired rows after `$1` in id order, at most
/// `$2` (NULL: all), each with its class and the candidate sources of its
/// record. The CASE order is the class table's (module doc).
const CLASSIFY_SQL: &str = r#"
WITH r AS (
    SELECT c.id, c.supersedes, c.truth_value, c.properties, c.retired_at, c.retired_by
      FROM public.claims c
     WHERE NOT c.is_current AND c.retired_kind IS NULL AND c.id > $1
     ORDER BY c.id
     LIMIT $2
), k AS (
    SELECT r.*,
      CASE
        WHEN EXISTS (SELECT 1 FROM public.edges e
                      WHERE e.source_id = r.id AND e.relationship = 'same_as'
                        AND e.properties ? 'dedup' AND e.target_id = r.supersedes)
             THEN 'identity_edge'
        WHEN r.properties->>'deduped_by' IS NOT NULL
             AND (r.supersedes IS NOT NULL
                  OR NOT EXISTS (SELECT 1 FROM public.edges e
                                   JOIN public.claims n ON n.id = e.source_id
                                  WHERE e.target_id = r.id AND e.relationship = 'supersedes'
                                    AND n.supersedes = r.id))
             THEN 'identity_legacy'
        WHEN r.supersedes IS NOT NULL
             AND EXISTS (SELECT 1 FROM public.edges e
                          WHERE e.source_id = r.supersedes AND e.target_id = r.id
                            AND e.relationship = 'supersedes')
             THEN 'merge'
        WHEN EXISTS (SELECT 1 FROM public.edges e JOIN public.claims n ON n.id = e.source_id
                      WHERE e.target_id = r.id AND e.relationship = 'supersedes'
                        AND n.supersedes = r.id)
             THEN 'revision'
        WHEN EXISTS (SELECT 1 FROM public.claims n WHERE n.supersedes = r.id
                        AND n.properties->>'deduped_by' IS NULL
                        AND NOT EXISTS (SELECT 1 FROM public.edges e
                                         WHERE e.source_id = n.id AND e.target_id = r.id
                                           AND e.relationship = 'same_as'
                                           AND e.properties ? 'dedup')
                        AND NOT EXISTS (SELECT 1 FROM public.edges e
                                         WHERE e.source_id = r.id AND e.target_id = n.id
                                           AND e.relationship = 'supersedes')
                        AND (n.is_current
                             OR EXISTS (SELECT 1 FROM public.edges e
                                         WHERE e.source_id = n.id AND e.target_id = r.id
                                           AND lower(e.relationship) = 'supersedes')))
             THEN 'revision_column_only'
        WHEN EXISTS (SELECT 1 FROM public.edges e
                      WHERE e.target_id = r.id AND lower(e.relationship) = 'supersedes')
             THEN 'replaced_edge_only'
        WHEN abs(r.truth_value - 0.05) < 1e-9
             THEN 'deprecated'
        WHEN r.supersedes IS NOT NULL
             AND EXISTS (SELECT 1 FROM public.edges e
                          WHERE e.source_id = r.id AND e.target_id = r.supersedes
                            AND lower(e.relationship) = 'supersedes')
             THEN 'reverted_head'
        WHEN r.supersedes IS NOT NULL
             THEN 'pointer_dedup'
        ELSE 'unknown'
      END AS class
      FROM r
)
SELECT k.id, k.class, k.supersedes, k.retired_at, k.retired_by,
       ie.at AS ie_at, ie.by AS ie_by,
       mg.at AS mg_at,
       rv.id AS rv_id, rv.at AS rv_at, rv.by AS rv_by, rv.n AS rv_n,
       re.id AS re_id, re.at AS re_at, re.n AS re_n,
       cw.at AS cw_at, cw.by AS cw_by,
       (k.class IN ('identity_edge', 'identity_legacy', 'merge')
        AND EXISTS (SELECT 1 FROM public.claims n
                      JOIN public.edges e ON e.source_id = n.id AND e.target_id = k.id
                                         AND e.relationship = 'supersedes'
                     WHERE n.supersedes = k.id)) AS ambiguous,
       EXISTS (SELECT 1 FROM public.claims n
                WHERE n.supersedes = k.id AND NOT n.is_current
                  AND n.properties->>'deduped_by' IS NULL
                  AND NOT EXISTS (SELECT 1 FROM public.edges e
                                   WHERE e.source_id = n.id AND e.target_id = k.id
                                     AND e.relationship = 'same_as'
                                     AND e.properties ? 'dedup')
                  AND NOT EXISTS (SELECT 1 FROM public.edges e
                                   WHERE e.source_id = k.id AND e.target_id = n.id
                                     AND e.relationship = 'supersedes')
                  AND NOT EXISTS (SELECT 1 FROM public.edges e
                                   WHERE e.source_id = n.id AND e.target_id = k.id
                                     AND lower(e.relationship) = 'supersedes'))
         AS retired_successor
  FROM k
  LEFT JOIN LATERAL (
      SELECT CASE WHEN e.properties->'dedup' ? 'backfilled_at' THEN NULL
                  ELSE e.created_at END AS at,
             CASE WHEN (e.properties->'dedup'->>'marked_by')
                       ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                  THEN (e.properties->'dedup'->>'marked_by')::uuid END AS by
        FROM public.edges e
       WHERE k.class = 'identity_edge' AND e.source_id = k.id
         AND e.relationship = 'same_as' AND e.properties ? 'dedup'
         AND e.target_id = k.supersedes
       ORDER BY e.created_at DESC, e.id
       LIMIT 1) ie ON true
  LEFT JOIN LATERAL (
      SELECT e.created_at AS at
        FROM public.edges e
       WHERE k.class = 'merge' AND e.source_id = k.supersedes AND e.target_id = k.id
         AND e.relationship = 'supersedes'
       ORDER BY e.created_at DESC, e.id
       LIMIT 1) mg ON true
  LEFT JOIN LATERAL (
      SELECT n.id, n.created_at AS at,
             (SELECT a.source_id FROM public.edges a
               WHERE a.target_id = n.id AND a.relationship = 'AUTHORED'
                 AND a.source_type = 'agent' AND a.properties ? 'supersede_act'
               ORDER BY a.created_at, a.id LIMIT 1) AS by,
             count(*) OVER () AS n
        FROM public.claims n
       WHERE n.supersedes = k.id
         AND ((k.class = 'revision'
               AND EXISTS (SELECT 1 FROM public.edges e
                            WHERE e.source_id = n.id AND e.target_id = k.id
                              AND e.relationship = 'supersedes'))
           OR (k.class = 'revision_column_only'
               AND n.properties->>'deduped_by' IS NULL
               AND NOT EXISTS (SELECT 1 FROM public.edges e
                                WHERE e.source_id = n.id AND e.target_id = k.id
                                  AND e.relationship = 'same_as'
                                  AND e.properties ? 'dedup')
               AND NOT EXISTS (SELECT 1 FROM public.edges e
                                WHERE e.source_id = k.id AND e.target_id = n.id
                                  AND e.relationship = 'supersedes')
               AND (n.is_current
                    OR EXISTS (SELECT 1 FROM public.edges e
                                WHERE e.source_id = n.id AND e.target_id = k.id
                                  AND lower(e.relationship) = 'supersedes'))))
       ORDER BY n.is_current DESC, n.created_at DESC, n.id
       LIMIT 1) rv ON true
  LEFT JOIN LATERAL (
      SELECT e.source_id AS id, e.created_at AS at, count(*) OVER () AS n
        FROM public.edges e
       WHERE k.class = 'replaced_edge_only' AND e.target_id = k.id
         AND lower(e.relationship) = 'supersedes' AND e.source_type = 'claim'
         AND (e.valid_to IS NULL OR e.valid_to > now())
       ORDER BY e.created_at DESC, e.id
       LIMIT 1) re ON true
  LEFT JOIN LATERAL (
      SELECT w.retired_at AS at, w.retired_by AS by
        FROM public.claim_withdrawals w
       WHERE k.class IN ('deprecated', 'reverted_head', 'unknown')
         AND w.claim_id = k.id AND w.reverted_at IS NULL
       ORDER BY w.retired_at DESC, w.id
       LIMIT 1) cw ON true
 ORDER BY k.id
"#;

/// One row of [`CLASSIFY_SQL`].
#[derive(Debug, sqlx::FromRow)]
struct ClassifiedRow {
    id: Uuid,
    class: String,
    supersedes: Option<Uuid>,
    retired_at: Option<DateTime<Utc>>,
    retired_by: Option<Uuid>,
    ie_at: Option<DateTime<Utc>>,
    ie_by: Option<Uuid>,
    mg_at: Option<DateTime<Utc>>,
    rv_id: Option<Uuid>,
    rv_at: Option<DateTime<Utc>>,
    rv_by: Option<Uuid>,
    rv_n: Option<i64>,
    re_id: Option<Uuid>,
    re_at: Option<DateTime<Utc>>,
    re_n: Option<i64>,
    cw_at: Option<DateTime<Utc>>,
    cw_by: Option<Uuid>,
    ambiguous: Option<bool>,
    retired_successor: Option<bool>,
}

/// One untyped retired row and the record the run gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub claim_id: Uuid,
    pub class: String,
    /// `None`: left for a person ([`Self::hand`] says why).
    pub kind: Option<&'static str>,
    pub into: Option<Uuid>,
    pub at: Option<DateTime<Utc>>,
    pub by: Option<Uuid>,
    /// The time and actor the row carried before (kept, and restored by a
    /// reversal).
    pub prior_at: Option<DateTime<Utc>>,
    pub prior_by: Option<Uuid>,
    pub hand: Option<String>,
    /// More than one successor (a fork): how many.
    pub fork: Option<i64>,
    /// Typed identity or merge, yet a successor also names it as a revision
    /// predecessor (a `supersedes` column AND edge): listed for a person.
    pub ambiguous: bool,
    /// A retired claim names this row in `supersedes` with no edge and no
    /// dedup record: read as a pointer-only duplicate of this row (not its
    /// revision successor), so the row kept a later class; listed.
    pub retired_successor: bool,
}

fn plan_row(r: ClassifiedRow) -> Planned {
    let ClassifiedRow {
        id,
        class,
        supersedes: sup,
        retired_at: prior_at,
        retired_by: prior_by,
        ie_at,
        ie_by,
        mg_at,
        rv_id,
        rv_at,
        rv_by,
        rv_n,
        re_id,
        re_at,
        re_n,
        cw_at,
        cw_by,
        ambiguous,
        retired_successor,
    } = r;
    let mut p = Planned {
        claim_id: id,
        class: class.clone(),
        kind: None,
        into: None,
        at: None,
        by: None,
        prior_at,
        prior_by,
        hand: None,
        fork: None,
        ambiguous: ambiguous.unwrap_or(false),
        retired_successor: retired_successor.unwrap_or(false)
            && matches!(
                class.as_str(),
                "replaced_edge_only" | "deprecated" | "reverted_head" | "pointer_dedup" | "unknown"
            ),
    };
    let (kind, into, at, by): (&'static str, Option<Uuid>, _, _) = match class.as_str() {
        "identity_edge" => ("identity", sup, ie_at, ie_by),
        "identity_legacy" | "pointer_dedup" => {
            if sup.is_none() {
                p.hand = Some("a dedup mark with no supersedes pointer".into());
                return p;
            }
            ("identity", sup, None, None)
        }
        "merge" => ("merge", sup, mg_at, None),
        "revision" | "revision_column_only" => {
            let Some(succ) = rv_id else {
                p.hand = Some("no successor found".into());
                return p;
            };
            if rv_n.unwrap_or(0) > 1 {
                // A fork: the predecessor retired at the EARLIER successor's
                // act, so the chosen successor's time and actor are not an
                // exact source; both stay NULL.
                p.fork = rv_n;
                ("revision", Some(succ), None, None)
            } else {
                ("revision", Some(succ), rv_at, rv_by)
            }
        }
        "replaced_edge_only" => {
            if re_n != Some(1) {
                p.hand = Some(format!(
                    "{} in-force supersedes edge(s) from a claim, not exactly one",
                    re_n.unwrap_or(0)
                ));
                return p;
            }
            ("replaced", re_id, re_at, None)
        }
        "deprecated" | "reverted_head" | "unknown" => ("withdrawal", None, cw_at, cw_by),
        other => {
            p.hand = Some(format!("unrecognised class {other}"));
            return p;
        }
    };
    if into == Some(id) {
        p.hand = Some("its pointer would name itself".into());
        return p;
    }
    p.kind = Some(kind);
    p.into = into;
    p.at = prior_at.or(at);
    p.by = prior_by.or(by);
    p
}

async fn classify(
    conn: &mut PgConnection,
    after: Uuid,
    limit: Option<i64>,
) -> anyhow::Result<Vec<Planned>> {
    let rows: Vec<ClassifiedRow> = sqlx::query_as(CLASSIFY_SQL)
        .bind(after)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .context("classifying the untyped retired claims")?;
    let mut planned: Vec<Planned> = rows.into_iter().map(plan_row).collect();
    let (ids, intos): (Vec<Uuid>, Vec<Uuid>) = planned
        .iter()
        .filter(|p| p.kind.is_some())
        .filter_map(|p| p.into.map(|into| (p.claim_id, into)))
        .unzip();
    if ids.is_empty() {
        return Ok(planned);
    }
    let outside: HashSet<Uuid> = sqlx::query_scalar::<_, Uuid>(OUTSIDE_AUDIENCE_SQL)
        .bind(&ids)
        .bind(&intos)
        .fetch_all(&mut *conn)
        .await
        .context("checking each pointer's audience")?
        .into_iter()
        .collect();
    for p in planned.iter_mut().filter(|p| outside.contains(&p.claim_id)) {
        p.kind = None;
        p.into = None;
        p.at = None;
        p.by = None;
        p.fork = None;
        p.hand = Some(OUTSIDE_AUDIENCE.into());
    }
    Ok(planned)
}

/// The HAND reason of a row whose pointer is outside its audience.
const OUTSIDE_AUDIENCE: &str = "its pointer names a claim that is neither public nor private to \
                                its own group (or no claim at all): readers of the row would \
                                learn an id they cannot see";

/// Of the planned `(row, pointer)` pairs, the rows whose pointer a reader of
/// the row may not see: the pointer names a missing claim, or a claim that is
/// not public and is not private to the row's own group, or the row is public
/// and the pointer is not. (Migration 398's guard refuses such a pointer on
/// an app session; this run is privileged, so it checks the row's audience
/// itself.)
const OUTSIDE_AUDIENCE_SQL: &str = r#"
SELECT v.id
  FROM unnest($1::uuid[], $2::uuid[]) AS v(id, into_id)
  JOIN public.claims r ON r.id = v.id
  LEFT JOIN public.claims t ON t.id = v.into_id
 WHERE t.id IS NULL
    OR NOT (t.visibility::text = 'public'
            OR (r.visibility::text IS DISTINCT FROM 'public'
                AND t.owner_group_id = r.owner_group_id))
"#;

/// The LIST note of a row a retired pointer-only successor names.
const RETIRED_SUCCESSOR: &str =
    "a retired successor names it (read as a duplicate, not a revision)";

/// What the dry run reports.
#[derive(Debug, Clone, Default)]
pub struct Census {
    /// Per class: how many rows.
    pub by_class: BTreeMap<String, u64>,
    /// Rows the run would type.
    pub to_type: u64,
    /// Rows left for a person, with why.
    pub hand: Vec<(Uuid, String, String)>,
    /// Revisions with more than one successor: (claim, successors, into).
    pub forks: Vec<(Uuid, i64, Option<Uuid>)>,
    /// Typed rows the approved rules say to list for review (a column-only
    /// revision, an unknown withdrawal, a row a retired pointer-only
    /// successor names): (claim, class, into, why when not the class).
    pub listed: Vec<(Uuid, String, Option<Uuid>, Option<&'static str>)>,
    /// Rows typed identity or merge that a successor also names as a
    /// revision predecessor: (claim, class).
    pub ambiguous: Vec<(Uuid, String)>,
    /// Current claims carrying a legacy dedup property, no `supersedes` and
    /// no duplicate naming them: never selected (left as they are).
    pub excluded_current_legacy: i64,
}

/// The census (read-only).
///
/// # Errors
/// A database error.
pub async fn census(conn: &mut PgConnection) -> anyhow::Result<Census> {
    let rows = classify(conn, Uuid::nil(), None).await?;
    let mut c = Census::default();
    for p in rows {
        *c.by_class.entry(p.class.clone()).or_default() += 1;
        if let Some(why) = &p.hand {
            c.hand.push((p.claim_id, p.class.clone(), why.clone()));
            continue;
        }
        c.to_type += 1;
        if let Some(n) = p.fork {
            c.forks.push((p.claim_id, n, p.into));
        }
        if p.retired_successor {
            c.listed
                .push((p.claim_id, p.class.clone(), p.into, Some(RETIRED_SUCCESSOR)));
        } else if matches!(p.class.as_str(), "revision_column_only" | "unknown") {
            c.listed.push((p.claim_id, p.class.clone(), p.into, None));
        }
        if p.ambiguous {
            c.ambiguous.push((p.claim_id, p.class.clone()));
        }
    }
    c.excluded_current_legacy = sqlx::query_scalar(
        "SELECT count(*) FROM public.claims c \
          WHERE c.is_current AND c.properties->>'deduped_by' IS NOT NULL \
            AND c.supersedes IS NULL \
            AND NOT EXISTS (SELECT 1 FROM public.claims d WHERE d.supersedes = c.id)",
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(c)
}

/// The census as report lines.
#[must_use]
pub fn describe(c: &Census) -> Vec<String> {
    let mut out = Vec::new();
    for (class, n) in &c.by_class {
        out.push(format!("CLASS\t{class}\t{n}"));
    }
    for (id, class, why) in &c.hand {
        out.push(format!("HAND\t{id}\t{class}\t{why}"));
    }
    for (id, n, into) in &c.forks {
        let into = into.map_or_else(|| "-".to_string(), |u| u.to_string());
        out.push(format!("FORK\t{id}\tsuccessors={n}\tinto={into}"));
    }
    for (id, class, into, why) in &c.listed {
        let into = into.map_or_else(|| "-".to_string(), |u| u.to_string());
        match why {
            Some(why) => out.push(format!("LIST\t{id}\t{class}\tinto={into}\t{why}")),
            None => out.push(format!("LIST\t{id}\t{class}\tinto={into}")),
        }
    }
    for (id, class) in &c.ambiguous {
        out.push(format!(
            "AMBIGUOUS\t{id}\t{class}\talso a revision predecessor"
        ));
    }
    out.push(format!(
        "EXCLUDED\tcurrent_legacy_dedup\t{}",
        c.excluded_current_legacy
    ));
    out.push(format!(
        "TOTAL\tto_type={}\thand={}\tforks={}\tlisted={}\tambiguous={}",
        c.to_type,
        c.hand.len(),
        c.forks.len(),
        c.listed.len(),
        c.ambiguous.len()
    ));
    out
}

/// What a run did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub census: Census,
    pub typed: u64,
    pub batches_committed: usize,
    pub batch_failure: Option<String>,
}

/// The census, then (under `--apply`) the batches.
///
/// # Errors
/// The session is not a privileged writer; the census fails; under
/// `--apply`, the lock is held by another run, `--confirm-count` differs from
/// the census, or the manifest cannot be written. A failed BATCH is reported
/// in [`Report::batch_failure`] and stops the run.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    refuse_unprivileged(conn).await?;
    if !o.apply {
        return run_locked(conn, o, session_user, out).await;
    }
    try_lock(conn).await?;
    let result = run_locked(conn, o, session_user, out).await;
    unlock(conn).await;
    result
}

async fn run_locked(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let c = {
        let mut tx = Connection::begin(&mut *conn).await?;
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await?;
        let c = census(&mut tx).await?;
        tx.rollback().await?;
        c
    };
    for line in describe(&c) {
        writeln!(out, "{line}")?;
    }
    let mut report = Report {
        census: c.clone(),
        ..Report::default()
    };
    if !o.apply {
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --confirm-count {} \
             --manifest-out <new file> --reason <text> types the rows above.",
            c.to_type
        )?;
        return Ok(report);
    }
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != c.to_type {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not the census's to_type {}; \
             re-run the dry run and repeat its count. Nothing was written",
            c.to_type
        );
    }
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    let mut manifest = ManifestWriter::create_new(
        path,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "census_to_type": c.to_type,
        }),
    )?;

    let mut after = Uuid::nil();
    let mut audited = false;
    let mut batch = 0usize;
    loop {
        if o.max_batches.is_some_and(|m| batch >= m) {
            break;
        }
        batch += 1;
        let mut tx = Connection::begin(&mut *conn).await?;
        let outcome = apply_batch(&mut tx, o, batch, after, !audited, session_user).await;
        match outcome {
            Ok(None) => {
                tx.rollback().await?;
                break;
            }
            Ok(Some((lines, last))) => {
                manifest.append(&lines)?;
                tx.commit().await?;
                manifest.append(&[json!({ "committed_batch": batch })])?;
                audited = true;
                after = last;
                report.batches_committed += 1;
                report.typed += lines.len() as u64;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                report.batch_failure = Some(format!("batch {batch}: {e:#}"));
                break;
            }
        }
    }
    writeln!(
        out,
        "APPLIED: {} row(s) typed in {} committed batch(es); manifest {}",
        report.typed,
        report.batches_committed,
        path.display()
    )?;
    if let Some(f) = &report.batch_failure {
        writeln!(
            out,
            "STOPPED on a failed batch (rolled back; earlier batches stand): {f}"
        )?;
    }
    Ok(report)
}

/// Type one batch on `tx`: `None` when nothing is left after `after`.
async fn apply_batch(
    tx: &mut PgConnection,
    o: &Options,
    batch: usize,
    after: Uuid,
    audit: bool,
    session_user: &str,
) -> anyhow::Result<Option<(Vec<Value>, Uuid)>> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    let limit = i64::try_from(o.batch_size).context("--batch-size")?;
    let page = classify(&mut *tx, after, Some(limit)).await?;
    let Some(last) = page.last().map(|p| p.claim_id) else {
        return Ok(None);
    };
    if audit {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_APPLY)
        .bind(json!({
            "reason": o.reason,
            "session_user": session_user,
            "confirm_count": o.confirm_count,
        }))
        .execute(&mut *tx)
        .await?;
    }
    let typed: Vec<&Planned> = page.iter().filter(|p| p.kind.is_some()).collect();
    let ids: Vec<Uuid> = typed.iter().map(|p| p.claim_id).collect();
    let kinds: Vec<&str> = typed.iter().filter_map(|p| p.kind).collect();
    let intos: Vec<Option<Uuid>> = typed.iter().map(|p| p.into).collect();
    let ats: Vec<Option<DateTime<Utc>>> = typed.iter().map(|p| p.at).collect();
    let bys: Vec<Option<Uuid>> = typed.iter().map(|p| p.by).collect();
    let written = sqlx::query(
        "UPDATE public.claims c \
            SET retired_kind = v.kind, retired_into = v.into_id, \
                retired_at = COALESCE(c.retired_at, v.at), \
                retired_by = COALESCE(c.retired_by, v.by), \
                retired_provenance = 'backfilled' \
           FROM unnest($1::uuid[], $2::text[], $3::uuid[], $4::timestamptz[], $5::uuid[]) \
                AS v(id, kind, into_id, at, by) \
          WHERE c.id = v.id AND NOT c.is_current AND c.retired_kind IS NULL",
    )
    .bind(&ids)
    .bind(&kinds)
    .bind(&intos)
    .bind(&ats)
    .bind(&bys)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if written != ids.len() as u64 {
        bail!(
            "typed {written} row(s), not the {} planned (a row changed under the run); the \
             batch was rolled back",
            ids.len()
        );
    }
    let lines = typed
        .iter()
        .map(|p| {
            json!({
                "batch": batch,
                "claim_id": p.claim_id,
                "class": p.class,
                "kind": p.kind,
                "into": p.into,
                "at": p.at,
                "by": p.by,
                "prior_at": p.prior_at,
                "prior_by": p.prior_by,
            })
        })
        .collect();
    Ok(Some((lines, last)))
}

/// One manifest row line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowLine {
    claim_id: Uuid,
    kind: String,
    into: Option<Uuid>,
    /// The time and actor the run wrote: a reversal clears only a row that
    /// still carries exactly the run's record.
    at: Option<DateTime<Utc>>,
    by: Option<Uuid>,
    prior_at: Option<DateTime<Utc>>,
    prior_by: Option<Uuid>,
}

/// A manifest's reversible rows.
#[derive(Debug, Default)]
struct ManifestRows {
    /// The rows of every batch a `committed_batch` line confirms.
    rows: Vec<RowLine>,
    /// Batches with row lines but no `committed_batch` line: the run stopped
    /// between the batch's fsync and its marker (a failed COMMIT, or a crash
    /// or a lost connection around it, after which the batch may or may not
    /// have committed). Their rows are never cleared: (batch, rows).
    unconfirmed: BTreeMap<u64, u64>,
}

fn read_manifest(path: &Path) -> anyhow::Result<ManifestRows> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )
    .context("the manifest header is not JSON")?;
    if header["manifest"] != OPERATION || header["version"] != VERSION {
        bail!(
            "{} is not a {OPERATION} version {VERSION} manifest",
            path.display()
        );
    }
    let mut out: Vec<(u64, RowLine)> = Vec::new();
    let mut committed: HashSet<u64> = HashSet::new();
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line).context("a manifest line is not JSON")?;
        if let Some(b) = v.get("committed_batch") {
            committed.insert(
                b.as_u64()
                    .ok_or_else(|| anyhow!("a committed_batch line is not a batch number"))?,
            );
            continue;
        }
        let batch = v["batch"]
            .as_u64()
            .ok_or_else(|| anyhow!("a row line has no batch number"))?;
        let uuid = |k: &str| -> anyhow::Result<Option<Uuid>> {
            match &v[k] {
                Value::Null => Ok(None),
                Value::String(s) => Ok(Some(s.parse()?)),
                other => bail!("manifest field {k} is {other}"),
            }
        };
        let time = |k: &str| -> anyhow::Result<Option<DateTime<Utc>>> {
            match &v[k] {
                Value::Null => Ok(None),
                Value::String(s) => Ok(Some(s.parse::<DateTime<Utc>>()?)),
                other => bail!("manifest field {k} is {other}"),
            }
        };
        out.push((
            batch,
            RowLine {
                claim_id: uuid("claim_id")?.ok_or_else(|| anyhow!("a line has no claim_id"))?,
                kind: v["kind"]
                    .as_str()
                    .ok_or_else(|| anyhow!("a line has no kind"))?
                    .to_string(),
                into: uuid("into")?,
                at: time("at")?,
                by: uuid("by")?,
                prior_at: time("prior_at")?,
                prior_by: uuid("prior_by")?,
            },
        ));
    }
    let mut m = ManifestRows::default();
    for (batch, row) in out {
        if committed.contains(&batch) {
            m.rows.push(row);
        } else {
            *m.unconfirmed.entry(batch).or_default() += 1;
        }
    }
    Ok(m)
}

/// What a reversal did (or, dry, would do).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReverseReport {
    pub cleared: u64,
    /// Rows the manifest names whose record is no longer the run's (reopened,
    /// re-typed or deleted since): kept.
    pub kept: u64,
    /// Rows of batches the manifest does not confirm committed: never
    /// cleared, listed for a person.
    pub unconfirmed: u64,
}

impl ReverseReport {
    /// 3 when a recorded row was kept, else 0. A batch the manifest does not
    /// confirm is reported but does not count: most were rolled back.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.kept > 0 {
            3
        } else {
            0
        }
    }
}

/// Clear what one applied run wrote. Dry run unless `apply`.
///
/// # Errors
/// An unreadable manifest, an unprivileged session, a held lock, or a
/// database error (the transaction is rolled back).
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let m = read_manifest(manifest)?;
    refuse_unprivileged(conn).await?;
    for (batch, n) in &m.unconfirmed {
        writeln!(
            out,
            "UNCONFIRMED\tbatch {batch}\t{n} row(s)\tno committed_batch line follows it; \
             skipped (check by hand whether it committed)"
        )?;
    }
    let unconfirmed = m.unconfirmed.values().sum();
    if apply {
        try_lock(conn).await?;
    }
    let result = reverse_locked(conn, &m.rows, unconfirmed, apply, lock_timeout, out).await;
    if apply {
        unlock(conn).await;
    }
    result
}

async fn reverse_locked(
    conn: &mut PgConnection,
    rows: &[RowLine],
    unconfirmed: u64,
    apply: bool,
    lock_timeout: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let mut tx = Connection::begin(&mut *conn).await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *tx)
        .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.claim_id).collect();
    let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
    let intos: Vec<Option<Uuid>> = rows.iter().map(|r| r.into).collect();
    let ats: Vec<Option<DateTime<Utc>>> = rows.iter().map(|r| r.prior_at).collect();
    let bys: Vec<Option<Uuid>> = rows.iter().map(|r| r.prior_by).collect();
    let run_ats: Vec<Option<DateTime<Utc>>> = rows.iter().map(|r| r.at).collect();
    let run_bys: Vec<Option<Uuid>> = rows.iter().map(|r| r.by).collect();
    let cleared = sqlx::query(
        "UPDATE public.claims c \
            SET retired_kind = NULL, retired_into = NULL, \
                retired_at = v.prior_at, retired_by = v.prior_by, \
                retired_provenance = NULL \
           FROM unnest($1::uuid[], $2::text[], $3::uuid[], $4::timestamptz[], $5::uuid[], \
                       $6::timestamptz[], $7::uuid[]) \
                AS v(id, kind, into_id, prior_at, prior_by, run_at, run_by) \
          WHERE c.id = v.id AND NOT c.is_current AND c.retired_kind = v.kind \
            AND c.retired_into IS NOT DISTINCT FROM v.into_id \
            AND c.retired_at IS NOT DISTINCT FROM v.run_at \
            AND c.retired_by IS NOT DISTINCT FROM v.run_by \
            AND (c.retired_provenance IS NULL OR c.retired_provenance = 'backfilled')",
    )
    .bind(&ids)
    .bind(&kinds)
    .bind(&intos)
    .bind(&ats)
    .bind(&bys)
    .bind(&run_ats)
    .bind(&run_bys)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let report = ReverseReport {
        cleared,
        kept: rows.len() as u64 - cleared,
        unconfirmed,
    };
    if apply {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_REVERSE)
        .bind(json!({
            "cleared": report.cleared,
            "kept": report.kept,
            "unconfirmed": report.unconfirmed,
        }))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        writeln!(
            out,
            "REVERSED: cleared={}\tkept={}\tunconfirmed={}",
            report.cleared, report.kept, report.unconfirmed
        )?;
    } else {
        tx.rollback().await?;
        writeln!(
            out,
            "DRY RUN (rolled back): cleared={}\tkept={}\tunconfirmed={}",
            report.cleared, report.kept, report.unconfirmed
        )?;
    }
    Ok(report)
}

/// Append-only JSON-lines manifest, created new and synced per append.
struct ManifestWriter {
    file: File,
}

impl ManifestWriter {
    fn create_new(path: &Path, header: &Value) -> anyhow::Result<Self> {
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        // Owner-only whatever the umask: the manifest names claim ids of
        // every group.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let file = open.open(path).with_context(|| {
            format!(
                "creating manifest {} (it must not exist: a manifest is never overwritten)",
                path.display()
            )
        })?;
        let mut w = Self { file };
        w.append(std::slice::from_ref(header))?;
        Ok(w)
    }

    fn append(&mut self, lines: &[Value]) -> anyhow::Result<()> {
        for v in lines {
            let mut line = serde_json::to_string(v)?;
            line.push('\n');
            self.file.write_all(line.as_bytes())?;
        }
        self.file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Options {
        Options {
            apply: true,
            confirm_count: Some(1),
            manifest_out: Some(PathBuf::from("/nonexistent-dir/type-retirements.jsonl")),
            reason: "r".into(),
            batch_size: 100,
            max_batches: None,
            lock_timeout: "5s".into(),
        }
    }

    #[test]
    fn an_apply_needs_its_count_manifest_and_reason() {
        assert!(validate(&opts()).is_ok());
        let mut o = opts();
        o.confirm_count = None;
        assert!(validate(&o).is_err());
        let mut o = opts();
        o.manifest_out = None;
        assert!(validate(&o).is_err());
        let mut o = opts();
        o.reason = " ".into();
        assert!(validate(&o).is_err());
        let mut o = opts();
        o.batch_size = 0;
        assert!(validate(&o).is_err());
    }
}
