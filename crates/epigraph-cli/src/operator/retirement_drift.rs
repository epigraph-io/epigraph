//! `retirement-drift`: the retired claims whose typed retirement record does
//! not agree with the pointers and edges the same act wrote (backlog
//! de65d02f). Read-only; it repairs nothing.
//!
//! An act that retires a claim writes the record (`retired_kind`,
//! `retired_into`, `retired_by`) beside an older statement of the same fact: a
//! `supersedes` column, and an edge. While both are written they can come
//! apart, and a reader of one then answers differently from a reader of the
//! other.
//!
//! # What is compared, for each claim that has a kind
//!
//! | kind | pointer ([`Drift::Pointer`]) | edge ([`Drift::Edge`]) |
//! |---|---|---|
//! | `revision` | `retired_into` names the claim in its `supersedes` | `supersedes`, from `retired_into` |
//! | `merge` | the claim's `supersedes` is `retired_into` | `supersedes`, from `retired_into` |
//! | `identity` | the claim's `supersedes` is `retired_into` | the mark's `same_as`, to `retired_into` |
//! | `replaced` | `retired_into` is set | `supersedes`, from `retired_into` |
//! | `retraction` | `retired_into` is set | the act's `retracted_by`, from the claim |
//! | `withdrawal` | `retired_into` is empty | none |
//!
//! * An edge counts while it is in force. A `supersedes` edge counts in either
//!   spelling.
//! * A `backfilled` record is not asked for its edge, except a `replaced` one,
//!   which was read from it: the typing also reads acts older than those edges.
//! * A `revision`, `merge` or `identity` record that says no provenance and has
//!   no such edge is not drift; it is listed apart ([`Report::no_edge`]).
//!   `type-retirements` wrote those kinds without saying `backfilled` before
//!   migration 489, from pointers alone where there was no edge, and an act of
//!   that time cannot be told from it. The pointer and the actor are compared.
//! * A successor that was itself merged or marked a duplicate names that
//!   claim in `supersedes`; the edge still says what it revised.
//! * A `retracted_by` edge follows the claim it named when that claim is
//!   superseded, merged or marked a duplicate, and `retired_into` does not. So
//!   only an edge from the retracted claim is asked, whatever it points at.
//! * [`Drift::Actor`]: `retired_by` is not the agent the act's own edge names
//!   (the successor's `AUTHORED` edge of a supersession, the `retracted_by`
//!   edge of a retraction). A record or an edge that names no one is not
//!   compared.
//!
//! A retired claim with no kind is not drift: it was retired before the record
//! existed and `type-retirements` types it. The census counts those.

use anyhow::{bail, Context};
use sqlx::{Connection, PgConnection};
use std::fmt;
use uuid::Uuid;

/// How a record disagrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Drift {
    /// `retired_into` against the `supersedes` column.
    Pointer,
    /// The kind against the edge the act wrote.
    Edge,
    /// `retired_by` against the agent the act's edge names.
    Actor,
}

impl Drift {
    pub const ALL: [Self; 3] = [Self::Pointer, Self::Edge, Self::Actor];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pointer => "pointer",
            Self::Edge => "edge",
            Self::Actor => "actor",
        }
    }
}

/// One claim whose record disagrees, in one way or more.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Row {
    pub claim_id: Uuid,
    pub retired_kind: String,
    pub retired_into: Option<Uuid>,
    pub pointer: bool,
    pub edge: bool,
    pub actor: bool,
    /// The act's edge is missing and the record does not say who wrote it.
    pub no_edge: bool,
}

impl Row {
    #[must_use]
    pub const fn has(&self, drift: Drift) -> bool {
        match drift {
            Drift::Pointer => self.pointer,
            Drift::Edge => self.edge,
            Drift::Actor => self.actor,
        }
    }

    #[must_use]
    pub const fn drifts(&self) -> bool {
        self.pointer || self.edge || self.actor
    }

    fn successor(&self) -> String {
        self.retired_into
            .map_or_else(|| "none".to_string(), |id| id.to_string())
    }

    /// This claim's line in the [`Report::no_edge`] list.
    #[must_use]
    pub fn no_edge_line(&self) -> String {
        format!(
            "NO-EDGE {} kind={} into={} provenance=none",
            self.claim_id,
            self.retired_kind,
            self.successor()
        )
    }
}

impl fmt::Display for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let how: Vec<&str> = Drift::ALL
            .into_iter()
            .filter(|d| self.has(*d))
            .map(Drift::as_str)
            .collect();
        write!(
            f,
            "DRIFT {} kind={} into={} differs=[{}]",
            self.claim_id,
            self.retired_kind,
            self.successor(),
            how.join(", "),
        )
    }
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Claims with a kind, all compared.
    pub typed: i64,
    /// Retired claims with none.
    pub untyped: i64,
    /// Every claim whose record disagrees, in id order.
    pub rows: Vec<Row>,
    /// Every claim whose act's edge is missing where the record does not say
    /// whether an act wrote it, in id order. Not drift; one whose pointer or
    /// actor disagrees is in `rows` too.
    pub no_edge: Vec<Row>,
}

impl Report {
    #[must_use]
    pub fn count(&self, drift: Drift) -> usize {
        self.rows.iter().filter(|r| r.has(drift)).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RETIREMENT-DRIFT {} pointer={} edge={} actor={} typed={} untyped={} no_edge={} \
             (read-only; nothing was changed)",
            self.rows.len(),
            self.count(Drift::Pointer),
            self.count(Drift::Edge),
            self.count(Drift::Actor),
            self.typed,
            self.untyped,
            self.no_edge.len(),
        )
    }
}

const DRIFT_SQL: &str = r"
SELECT claim_id, retired_kind, retired_into, pointer, actor,
       missing AND NOT unsaid AS edge, missing AND unsaid AS no_edge
  FROM (
    SELECT c.id AS claim_id, c.retired_kind, c.retired_into,
           NOT COALESCE(CASE c.retired_kind
               WHEN 'revision' THEN k.supersedes = c.id OR k.retired_kind IN ('identity', 'merge')
               WHEN 'merge' THEN c.supersedes = c.retired_into
               WHEN 'identity' THEN c.supersedes = c.retired_into
               WHEN 'withdrawal' THEN c.retired_into IS NULL
               ELSE c.retired_into IS NOT NULL
           END, false) AS pointer,
           CASE
               WHEN c.retired_kind = 'withdrawal' THEN false
               WHEN c.retired_provenance = 'backfilled' AND c.retired_kind <> 'replaced' THEN false
               WHEN c.retired_kind = 'identity' THEN NOT EXISTS (
                   SELECT 1 FROM public.edges e
                    WHERE e.source_id = c.id AND e.target_id = c.retired_into
                      AND e.relationship = 'same_as' AND e.properties ? 'dedup'
                      AND (e.valid_to IS NULL OR e.valid_to > now()))
               WHEN c.retired_kind = 'retraction' THEN NOT EXISTS (
                   SELECT 1 FROM public.edges e
                    WHERE e.source_id = c.id AND e.relationship = 'retracted_by'
                      AND e.properties ? 'retraction'
                      AND (e.valid_to IS NULL OR e.valid_to > now()))
               ELSE NOT EXISTS (
                   SELECT 1 FROM public.edges e
                    WHERE e.source_id = c.retired_into AND e.target_id = c.id
                      AND lower(e.relationship) = 'supersedes'
                      AND (e.valid_to IS NULL OR e.valid_to > now()))
           END AS missing,
           c.retired_provenance IS NULL
               AND c.retired_kind IN ('revision', 'merge', 'identity') AS unsaid,
           c.retired_by IS NOT NULL AND COALESCE(CASE c.retired_kind
               WHEN 'revision' THEN
                   (SELECT bool_and(a.source_id <> c.retired_by) FROM public.edges a
                     WHERE a.target_id = c.retired_into AND a.relationship = 'AUTHORED'
                       AND a.source_type = 'agent' AND a.properties ? 'supersede_act')
               WHEN 'retraction' THEN
                   (SELECT bool_and(e.properties -> 'retraction' ->> 'retracted_by_agent'
                                    <> c.retired_by::text) FROM public.edges e
                     WHERE e.source_id = c.id AND e.relationship = 'retracted_by'
                       AND e.properties ? 'retraction')
           END, false) AS actor
      FROM public.claims c
      LEFT JOIN public.claims k ON k.id = c.retired_into
     WHERE NOT c.is_current AND c.retired_kind IS NOT NULL) d
 WHERE pointer OR missing OR actor
 ORDER BY claim_id
";

/// Compare every typed retirement record, in one read-only transaction.
///
/// # Errors
/// A session that row security filters (its answer would cover only the claims
/// it reads), or a failed statement.
pub async fn check(conn: &mut PgConnection) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let reads_all: bool =
        sqlx::query_scalar("SELECT public.epigraph_session_is_privileged_writer()")
            .fetch_one(&mut *tx)
            .await
            .context("retirement-drift: the session's role")?;
    if !reads_all {
        bail!(
            "retirement-drift: this session does not read every claim, so a count of 0 would \
             say nothing; run it on the maintenance connection"
        );
    }
    let (typed, untyped): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE retired_kind IS NOT NULL), \
                count(*) FILTER (WHERE retired_kind IS NULL) \
           FROM public.claims WHERE NOT is_current",
    )
    .fetch_one(&mut *tx)
    .await
    .context("retirement-drift: count the retired claims")?;
    let found: Vec<Row> = sqlx::query_as(DRIFT_SQL)
        .fetch_all(&mut *tx)
        .await
        .context("retirement-drift: compare the records")?;
    tx.rollback().await?;
    Ok(Report {
        typed,
        untyped,
        rows: found.iter().filter(|r| r.drifts()).cloned().collect(),
        no_edge: found.into_iter().filter(|r| r.no_edge).collect(),
    })
}
