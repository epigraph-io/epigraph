//! `factor-audit` / `factor-audit-reverse`: classify the belief-propagation
//! factors that do not match the edge they name (or name none), and, by class,
//! delete them or delete and regenerate them from their edge; and the exact
//! reversal of such a run (backlog f92af2fe).
//!
//! # Why
//!
//! Until migration 217 an application session could insert, update or delete
//! any `factors` row (backlog a2c5f714): mint a factor over two claims it did
//! not own, or rewrite a factor's pair or potential. 217 restricts writes from
//! then on (only maintenance-owned trigger definers, and this maintenance
//! connection, write factors); it audited nothing already there. BP reads every
//! factor but a decomposition's (`bp_readable_factor_sql`) and never checks
//! that a factor's source edge still exists, so a forged, stale or orphaned
//! factor moves belief.
//!
//! # The classes
//!
//! A factor's edge is `properties->>'source_edge_id'` (the key every factor
//! writer since migration 001 stamps; there is no column). Each factor is in
//! exactly ONE class, the first that matches, in this order:
//!
//! | class | the factor |
//! |---|---|
//! | `X_decomposes_to` | is one BP never reads (`NOT bp_readable_factor_sql()`: keyed `decomposes_to`, or a legacy row on a decomposition pair): `decomposes_to_factor_sweep`'s set exactly, NEVER this verb's |
//! | `E_retired_or_missing_claim` | names a variable that is no claim, or a claim that is not current |
//! | `A_null_source_edge` | has no `source_edge_id` |
//! | `A2_unparseable_source_edge` | has a `source_edge_id` that is not a uuid |
//! | `B_dangling_edge` | names an edge that does not exist |
//! | `C1_pair_mismatch` | is not exactly its edge's sorted claim pair (or the edge is not claim-to-claim) |
//! | `C2_type_mismatch` | has a type other than today's `edge_to_factor_type` of its edge's relationship (or that maps to none), or names a `decomposes_to` edge (which mints no factor since migration 262) and is one BP reads, or would be `OK` but names a `refines` or `derived_from` edge (which mints none since migration 518) or a `derives_from` edge (none since 572); the last two only when not D2 |
//! | `C3_potential_mismatch` | has a potential other than today's mapping (with the cross-source matcher's score override) |
//! | `D2_edge_retracted_pair_live` | would be C3 or D, or C2 because its edge mints none (`decomposes_to`, `refines`, `derived_from`, `derives_from`); names such an edge or one no longer in force; and another in-force edge that mints a factor maps to the same type on the same pair |
//! | `D_edge_retracted` | names an edge that is no longer in force |
//! | `OK` | matches its edge |
//!
//! The A-D order and their tests restate the read-only measurement the
//! operator ran before ruling, with four differences, and every row records
//! the class that measurement gave it (`kit_class`, but for the last) so the
//! counts reconcile:
//!
//! * X. The measurement put in X every factor whose key OR whose edge's
//!   relationship is `decomposes_to`. BP reads a factor keyed to a
//!   `decomposes_to` edge unless its own key says `decomposes_to`, and the
//!   sweep (which takes exactly the rows BP does not read) never selects it;
//!   and BP does not read a legacy unkeyed `directional_support` row on a
//!   decomposition pair, which the measurement put in A. X here is the
//!   sweep's set exactly, so no factor BP reads is left to neither tool: the
//!   first row is C2 (its regeneration mints nothing) or D2, the second X. The
//!   dry run prints `MEASURED-AS <class> X_decomposes_to <n>` for the first and
//!   `X-FROM <measurement class> <n>` for the second.
//! * E is decided before A-D because a factor on a missing or retired claim
//!   can be neither kept nor regenerated (the mint skips an edge with a
//!   non-current endpoint), so the A-D counts are the measurement's minus the
//!   rows E takes; the dry run prints, for each E row, the class the
//!   measurement gave it (`E-FROM`).
//! * D2 is split out of the measurement's D (and out of C3, whose
//!   regeneration mints nothing from a retracted edge). A slot holds one
//!   factor, keyed on the edge written first, so such a factor is the
//!   in-force edge's only coupling and deleting it would decouple that edge
//!   (backlog fc6578c3). `--class D` therefore never selects it
//!   (`MEASURED-AS D2_... D_edge_retracted <n>`).
//! * A factor of a `refines`, `derived_from` or `derives_from` edge was `OK` to
//!   the measurement, which ran before migrations 518 and 572. Here it is C2, or D2 when it
//!   holds the slot of an in-force edge that does mint, and `kit_class` says
//!   C2 for both (as an E row does in `E-FROM`). Counts taken before 518, or
//!   before 572 for `derives_from`, are lower by these rows.
//!
//! The
//! expected `(type, pair, potential)` is the edge INSERT trigger's mapping, as
//! `REGENERATE_EDGE_FACTORS_SQL` (epigraph-db) states it over a set: every
//! factor an edge's trigger mints classifies `OK`, and every row this verb
//! regenerates must (checked before commit).
//!
//! `--class` takes the full names or their letters (`A`, `A2`, `B`, `C1`,
//! `C2`, `C3`, `D`, `D2`, `E`); `X` and `OK` are never selectable.
//! `--unframed-only` narrows class A, alone, to the rows with no `frame_id`
//! (a framed writer mints a factor with no source edge by design); the dry
//! run prints how many framed rows it left (`FRAMED-KEPT`), and an apply must
//! pass the option exactly as its review did.
//!
//! # What an apply does, by class
//!
//! * A, A2, B, D, E: delete the factor.
//! * C1, C2, C3: delete the factor, then mint its edge's factor afresh through
//!   the general K3 mint ([`epigraph_db::ClaimRepository::regenerate_superseded_edge_factors_conn`],
//!   the body of the edge INSERT trigger over the listed edges), one edge at a
//!   time in the trigger's order (`created_at`, then id). An edge whose slot
//!   `(type, pair, frame)` another factor holds, whose relationship mints no
//!   factor any more, or with a non-current endpoint, mints nothing; the run
//!   reports it (`REGENERATED-NONE`).
//! * D2: keep the row and re-key it, in place, to the slot's in-force edge
//!   ([`factor_rekey`]: which edge, and what is re-stated, the potential
//!   included). Its id, frame and `bp_messages` stay. The dry run counts the
//!   re-keys by relationship (`REKEY <old> -> <new>`), with how many change
//!   the potential, and by who may read them after (`REKEY-READERS`: BP
//!   serves a factor only to a viewer who can read its source edge, so the
//!   factor's readers become the in-force edge's), naming up to `--sample` of
//!   each change. The manifest carries, per row, the target edge, the whole
//!   new row, and both edges' visibility and groups; an apply that would write
//!   any other row, or whose edges have other readers since, refuses.
//!
//! `bp_messages` of a deleted factor go with it (`ON DELETE CASCADE`); the
//! manifest counts them. Deleting a factor that holds a `(type, pair)` slot
//! frees it: an in-force edge on the same pair with no factor of its own (its
//! trigger insert lost the slot to this row) is then factorless until a mint
//! fills it. A C1 or C2 row's regeneration refills its edge's slot, not the
//! forged one it frees. The manifest counts and names such edges per row
//! (`freed_slot_edges`, `freed_slot_edge_ids`, every class; an edge this run
//! regenerates or re-keys to is not counted) so the operator can measure
//! them; this verb does not mint for them. Only an edge that could hold a
//! factor counts, by the re-key's own rule (`factor_rekey::COUPLES_SQL`), so
//! `FREED-SLOT-EDGES 0` means no coupling is lost; the others (an uncommitted
//! edge or endpoint, a retired endpoint, a dedup `same_as`) are counted apart
//! (`INELIGIBLE-SLOT-EDGES`). An apply refuses when the edges a delete would
//! leave factorless are not exactly the review's.
//!
//! The classes are of factor ROWS, so none shows an edge that has no factor at
//! all. Every run therefore also counts the in-force edges that can hold a
//! factor and whose type and pair have none (`UNCOUPLED-EDGES`; the manifest's
//! header names them, `uncoupled_edge_ids`), and an apply counts them again
//! after its writes and names each new one (`UNCOUPLED-NEW`). A dry run
//! before an apply is the baseline to compare a later dry run with.
//!
//! A link's belief entry (its edge slot in `mass_functions`) is written apart
//! from its factor, so every run also counts the live links that should hold
//! one and do not (`EDGE-ENTRIES-MISSING`; the header names them,
//! `edge_entry_missing_ids`; `crate::edge_entries`). A link that repeats one
//! which holds the entry is counted apart, not listed. Reported only: no class
//! selects them and no apply writes them.
//! `backfill_factors --phase missing-factors` repairs both kinds from a list.
//!
//! # Dry run, review, apply
//!
//! A dry run (the default) is one `REPEATABLE READ READ ONLY` transaction: it
//! classifies, prints the counts, and writes `--manifest-out` (mode
//! `dry_run`): a header line, then one line per selected factor carrying its
//! WHOLE row (`to_jsonb`). That file is the review. An `--apply` takes it back
//! as `--reviewed`, with `--ruling`, `--reason` and `--operator`, and:
//!
//! 1. in one `REPEATABLE READ` transaction, first locks `edges` in `SHARE`
//!    mode when a selected class deletes (any but D2), before its snapshot: a
//!    writer whose edge lost its slot to a factor about to be deleted either
//!    commits first and is seen, or waits. EVERY edge write waits until the
//!    apply ends, so run it in a quiet hour. Then, under an advisory lock, on
//!    a session that bypasses row security (refused otherwise: `edges` and
//!    `claims` are row-secured, and a hidden edge would look dangling), locks
//!    the reviewed factors' claims `FOR SHARE`, then the factors `FOR UPDATE`
//!    (each by id), and re-classifies;
//! 2. refuses, before writing anything, unless the live selection equals the
//!    reviewed one exactly, id for id and class for class, and every reviewed
//!    row is still the whole row the review recorded (`to_jsonb` equality: a
//!    framed row whose frame moved since, say, still classifies the same);
//! 3. writes `--manifest-out` (mode `apply`) with every row it will delete and
//!    fsyncs it; deletes exactly those rows; regenerates; appends every row it
//!    minted and fsyncs again;
//! 4. checks that no selected id remains and that every minted row classifies
//!    `OK`, writes one `security_events` row (`operator.factors_audited`,
//!    naming the apply manifest's header hash and the reviewed manifest's
//!    file hash), and commits. Any check that fails rolls everything back.
//!
//! `--lock-timeout` and `--statement-timeout` bound each wait for a lock and
//! each statement of a dry run and of an apply; past either the run fails and
//! writes nothing. They do not bound how long an apply holds its locks.
//!
//! STOP EVERY GRAPH WRITER FIRST, for D2 as well. An apply and a reversal lock
//! `edges`, then claims, then factors; an ordinary writer may take them in
//! another order (retiring a match deletes factors, then writes edges), and of
//! the two in that deadlock PostgreSQL may fail the WRITER and let this run
//! commit. A D2 apply does not hold writers off, and one later change to a
//! re-keyed factor ends the undo of the run. The run order is
//! `docs/runbooks/factor-audit.md`.
//!
//! # Reversal (`factor-audit-reverse --manifest <apply manifest>`)
//!
//! Exact or nothing, in one transaction under the same lock: every minted row
//! must still be exactly as recorded (whole row), and is deleted; every
//! deleted row is inserted back whole (`jsonb_populate_record`; a re-keyed
//! row is recorded as both, so it gets its old key back), and must not
//! collide with an id or a `(type, pair, frame)` slot held since; the restored
//! rows are then compared whole with the manifest. Anything else refuses the
//! whole manifest, and nothing is written: ONE re-keyed or minted factor
//! changed or deleted since (its new edge's match retired, a claim
//! superseded) ends the undo of the entire run. On a graph that is being
//! written that window is short, so check an apply's result and decide on a
//! reversal at once, before writers resume. `bp_messages` are not restored (BP
//! re-derives them). One `security_events` row
//! (`operator.factors_audit_reversed`); a dry run writes and rolls back.
//!
//! Under `--apply` it takes the locks an apply takes (`edges`, the claims,
//! the factors), and it has the same two timeouts. Removing a minted factor
//! can uncouple an edge, one written since the run included: the reversal
//! goes ahead and names each (`UNCOUPLED-NEW`), saying which had no factor
//! before the run either.

use super::factor_rekey::{self, ReaderChange, Rekey};
use crate::edge_entries::links_without_entry;
use anyhow::{anyhow, bail, Context};
use epigraph_db::repos::factor::{bp_readable_factor_sql, mints_factor_sql};
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest header's `kind`.
pub const MANIFEST_KIND: &str = "epigraph.operator.factor_audit.manifest/1";
/// The advisory lock an apply and a reversal hold.
pub const LOCK_NAME: &str = "epigraph.operator.factor_audit";
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "operator.factors_audited";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "operator.factors_audit_reversed";
/// The class this verb never selects: `decomposes_to_factor_sweep`'s rows.
const X_CLASS: &str = "X_decomposes_to";

/// A selectable class (see the module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    E,
    A,
    A2,
    B,
    C1,
    C2,
    C3,
    D,
    D2,
}

impl Class {
    pub const ALL: [Class; 9] = [
        Class::E,
        Class::A,
        Class::A2,
        Class::B,
        Class::C1,
        Class::C2,
        Class::C3,
        Class::D,
        Class::D2,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::E => "E_retired_or_missing_claim",
            Self::A => "A_null_source_edge",
            Self::A2 => "A2_unparseable_source_edge",
            Self::B => "B_dangling_edge",
            Self::C1 => "C1_pair_mismatch",
            Self::C2 => "C2_type_mismatch",
            Self::C3 => "C3_potential_mismatch",
            Self::D => "D_edge_retracted",
            Self::D2 => "D2_edge_retracted_pair_live",
        }
    }

    fn letter(self) -> &'static str {
        match self {
            Self::E => "E",
            Self::A => "A",
            Self::A2 => "A2",
            Self::B => "B",
            Self::C1 => "C1",
            Self::C2 => "C2",
            Self::C3 => "C3",
            Self::D => "D",
            Self::D2 => "D2",
        }
    }

    /// A class name (as the classifier emits it) or its letter.
    ///
    /// # Errors
    /// Anything else, `X_decomposes_to` and `OK` included.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        Self::ALL
            .into_iter()
            .find(|c| c.name() == s || c.letter().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                anyhow!(
                    "--class {s:?} is not a class this verb repairs (A, A2, B, C1, C2, C3, D, D2, E, \
                     or their full names; X_decomposes_to is decomposes_to_factor_sweep's)"
                )
            })
    }

    /// C1-C3 are deleted and regenerated from their edge.
    #[must_use]
    pub fn regenerates(self) -> bool {
        matches!(self, Self::C1 | Self::C2 | Self::C3)
    }

    /// D2 is kept, re-keyed to the in-force edge of its slot.
    #[must_use]
    pub fn rekeys(self) -> bool {
        matches!(self, Self::D2)
    }

    fn action(self) -> &'static str {
        if self.regenerates() {
            "regenerate"
        } else if self.rekeys() {
            "rekey"
        } else {
            "delete"
        }
    }

    fn of_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == s)
    }
}

/// `--class` values, each possibly comma-separated; sorted, deduplicated.
///
/// # Errors
/// An unknown class, or none.
pub fn parse_classes(raw: &[String]) -> anyhow::Result<Vec<Class>> {
    let mut out = BTreeSet::new();
    for r in raw {
        for part in r.split(',').filter(|p| !p.trim().is_empty()) {
            out.insert(Class::parse(part)?);
        }
    }
    if out.is_empty() {
        bail!("name at least one --class");
    }
    Ok(out.into_iter().collect())
}

/// The classifier: every factor (or, with `restrict`, those whose id is in
/// `$1`) that is not `OK` and not an `X_decomposes_to` row the measurement
/// also put in X, with its class, the class the read-only measurement gave it
/// (`kit_class`), its parsed source edge, and its writer shape.
///
/// The two classes are computed independently over the same A-D arms:
/// `kit_class` puts first the measurement's X (the factor's key OR its
/// edge's relationship is `decomposes_to`) and has no E; `class` puts first
/// this verb's X (`NOT bp_readable_factor_sql()`), then E. So an
/// `X_decomposes_to` row is returned only when the measurement counted it in
/// another class (the `X-FROM` reconciliation), and never selected.
fn classify_sql(restrict: bool) -> String {
    format!(
        r#"-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         WITH f AS (
             SELECT f.id, f.factor_type, f.variable_ids, f.potential, f.description, f.properties,
                    f.frame_id,
                    CASE WHEN f.properties->>'source_edge_id'
                              ~* '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                         THEN (f.properties->>'source_edge_id')::uuid END AS seid,
                    f.properties ? 'source_edge_id' AS has_key,
                    NOT ({readable}) AS hidden
               FROM factors f
              {filter}
         ), j AS (
             SELECT f.*, e.id AS edge_id, e.relationship, e.source_type, e.target_type,
                    {in_force} AS edge_in_force,
                    CASE WHEN e.source_id < e.target_id THEN ARRAY[e.source_id, e.target_id]
                         ELSE ARRAY[e.target_id, e.source_id] END AS edge_pair,
                    m.ft AS map_ft,
                    {potential} AS map_pot,
                    CASE WHEN (NOT {in_force} OR NOT {mints}) AND m.ft = f.factor_type
                              AND cardinality(f.variable_ids) = 2
                         THEN {target} END AS live_edge
               FROM f
               LEFT JOIN edges e ON e.id = f.seid
               LEFT JOIN LATERAL {mapping} m ON e.id IS NOT NULL
         ), k AS (
             SELECT j.id, j.seid, j.description, j.frame_id, j.hidden, j.live_edge,
                    CASE WHEN NOT j.has_key THEN 'A_null_source_edge'
                         WHEN j.seid IS NULL THEN 'A2_unparseable_source_edge'
                         WHEN j.edge_id IS NULL THEN 'B_dangling_edge'
                         WHEN j.source_type <> 'claim' OR j.target_type <> 'claim'
                           OR cardinality(j.variable_ids) <> 2
                           OR j.variable_ids <> j.edge_pair THEN 'C1_pair_mismatch'
                         WHEN j.map_ft IS NULL OR j.factor_type <> j.map_ft
                           OR lower(j.relationship) = 'decomposes_to' THEN 'C2_type_mismatch'
                         WHEN j.potential <> j.map_pot THEN 'C3_potential_mismatch'
                         WHEN NOT j.edge_in_force THEN 'D_edge_retracted'
                         WHEN NOT {mints_j} THEN 'C2_type_mismatch'
                         ELSE 'OK' END AS base_cls,
                    lower(COALESCE(j.properties->>'relationship', '')) = 'decomposes_to'
                      OR lower(COALESCE(j.relationship, '')) = 'decomposes_to' AS kit_x,
                    EXISTS (SELECT 1 FROM unnest(j.variable_ids) v
                              LEFT JOIN claims c ON c.id = v
                             WHERE c.id IS NULL OR NOT COALESCE(c.is_current, true)) AS gone
               FROM j
         ), c AS (
             SELECT k.*,
                    CASE WHEN k.kit_x THEN 'X_decomposes_to' ELSE k.base_cls END AS kit_cls,
                    CASE WHEN k.hidden THEN 'X_decomposes_to'
                         WHEN k.gone THEN 'E_retired_or_missing_claim'
                         WHEN k.base_cls IN ('C2_type_mismatch', 'C3_potential_mismatch',
                                             'D_edge_retracted')
                          AND k.live_edge IS NOT NULL THEN 'D2_edge_retracted_pair_live'
                         ELSE k.base_cls END AS cls
               FROM k
         )
         SELECT id, cls, kit_cls, seid,
                CASE WHEN description LIKE 'Auto-generated from %' THEN 'trigger'
                     WHEN description LIKE 'Backfilled from %' THEN 'migration_011'
                     WHEN description IS NULL THEN 'none' ELSE 'other' END AS writer_shape,
                frame_id IS NOT NULL AS framed,
                CASE WHEN cls = 'D2_edge_retracted_pair_live' THEN live_edge END AS rekey_to
           FROM c
          WHERE cls NOT IN ('OK', 'X_decomposes_to')
             OR (cls = 'X_decomposes_to' AND kit_cls <> 'X_decomposes_to')
          ORDER BY id"#,
        filter = if restrict { "WHERE f.id = ANY($1)" } else { "" },
        in_force = epigraph_db::repos::edge::EDGE_IN_FORCE,
        readable = bp_readable_factor_sql(),
        potential = factor_rekey::EDGE_POTENTIAL_SQL,
        mapping = factor_rekey::EDGE_MAPPING_SQL,
        target = factor_rekey::target_edge_sql(),
        mints = mints_factor_sql("e"),
        mints_j = mints_factor_sql("j"),
    )
}

/// One classified factor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified {
    pub id: Uuid,
    /// The class name (never `OK`; `X_decomposes_to` only when `kit_class`
    /// is another class, and such a row is never selectable).
    pub class: String,
    /// The class the read-only measurement gave the row: its X first (the
    /// key or the edge's relationship is `decomposes_to`), then the same A-D
    /// arms, and no E. It differs from `class` for E rows, for a factor
    /// keyed to a `decomposes_to` edge whose own key names another
    /// relationship (measurement X, here C2 or D2), and for a legacy unkeyed
    /// row on a decomposition pair (measurement A, here X). A factor of a `refines`,
    /// `derived_from` or `derives_from` edge is C2 here, though the measurement,
    /// older than migrations 518 and 572, counted it `OK`.
    pub kit_class: String,
    pub source_edge_id: Option<Uuid>,
    /// `trigger`, `migration_011`, `other` or `none` (from `description`).
    pub writer_shape: String,
    /// The factor has a `frame_id` (a framed factor, e.g. a hypothesis
    /// assessment's, written without a source edge by design).
    pub framed: bool,
    /// D2 only: the in-force edge of the row's slot it is re-keyed to.
    pub rekey_to: Option<Uuid>,
}

async fn classify(
    conn: &mut PgConnection,
    ids: Option<&[Uuid]>,
) -> anyhow::Result<Vec<Classified>> {
    let sql = classify_sql(ids.is_some());
    let mut q = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<Uuid>,
            String,
            bool,
            Option<Uuid>,
        ),
    >(&sql);
    if let Some(ids) = ids {
        q = q.bind(ids.to_vec());
    }
    Ok(q.fetch_all(&mut *conn)
        .await
        .context("classifying factors")?
        .into_iter()
        .map(
            |(id, class, kit_class, source_edge_id, writer_shape, framed, rekey_to)| Classified {
                id,
                class,
                kit_class,
                source_edge_id,
                writer_shape,
                framed,
                rekey_to,
            },
        )
        .collect())
}

async fn require_bypass(conn: &mut PgConnection) -> anyhow::Result<()> {
    let bypass: Option<bool> = sqlx::query_scalar("SELECT public.epigraph_bypass()")
        .fetch_one(&mut *conn)
        .await?;
    if bypass != Some(true) {
        bail!(
            "the session does not bypass row security (epigraph_bypass() is false): edges and \
             claims it cannot see would look dangling or missing; refusing"
        );
    }
    Ok(())
}

async fn take_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(LOCK_NAME)
            .fetch_one(&mut *conn)
            .await?;
    if !locked {
        bail!("another factor-audit run holds the lock; nothing was written");
    }
    Ok(())
}

/// Bound each wait for a lock and each statement of the transaction. `SET
/// LOCAL`, not `set_config()`: a SELECT would take the snapshot.
async fn set_timeouts(conn: &mut PgConnection, lock: &str, statement: &str) -> anyhow::Result<()> {
    for (name, value) in [("lock_timeout", lock), ("statement_timeout", statement)] {
        sqlx::query(&format!(
            "SET LOCAL {name} = '{}'",
            value.replace('\'', "''")
        ))
        .execute(&mut *conn)
        .await
        .with_context(|| format!("setting {name} to {value:?}"))?;
    }
    Ok(())
}

/// Wait for every open edge write, then keep new ones out until the commit.
async fn lock_edges(conn: &mut PgConnection) -> anyhow::Result<()> {
    sqlx::query("LOCK TABLE public.edges IN SHARE MODE")
        .execute(&mut *conn)
        .await
        .context("locking edges against concurrent writes; nothing was written")?;
    Ok(())
}

/// Lock the claims the factors `ids` are over, before those factors: a claim
/// made current or committed by another transaction can turn an edge that
/// holds no factor into one that must, while the row about to be deleted
/// still holds its slot. Such a writer is waited for (and then refused as a
/// change since the snapshot), and a later one waits for this transaction.
async fn lock_claims(conn: &mut PgConnection, ids: &[Uuid]) -> anyhow::Result<()> {
    sqlx::query(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT c.id FROM claims c
          WHERE c.id IN (SELECT unnest(f.variable_ids) FROM factors f WHERE f.id = ANY($1))
          ORDER BY c.id FOR SHARE",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .context("locking the factors' claims; nothing was written")?;
    Ok(())
}

/// One selected factor as the manifest records it.
#[derive(Clone, Debug)]
struct Selected {
    c: Classified,
    bp_messages: i64,
    /// The edges its delete leaves with no factor, sorted.
    freed_slot_edges: Vec<Uuid>,
    /// Edges on its slot that could hold no factor anyway.
    ineligible_slot_edges: i64,
    /// `to_jsonb(f)::text`.
    row: String,
    /// D2 only: the re-key, with the whole row it leaves.
    rekey: Option<Rekey>,
}

/// The whole rows of `ids`, their `bp_messages`, and the in-force
/// claim-to-claim edges on each row's pair, of a relationship mapped to its
/// type, that no factor outside `ids` is keyed to and that this run does not
/// regenerate: the edges left factorless on the `(type, pair)` slot the
/// delete frees. That holds for a regenerated row too: a C1 row's forged pair
/// and a C2 row's forged type are slots its regeneration does not refill (it
/// mints its edge's own slot), while a C3 row's slot is its own edge's, which
/// is regenerated and so not counted. A re-keyed (D2) row frees nothing, and
/// the edge it is re-keyed to is not counted for any other row. An edge that
/// could hold no factor (`factor_rekey::COUPLES_SQL`) is counted apart.
async fn fetch_selected(
    conn: &mut PgConnection,
    sel: &[Classified],
) -> anyhow::Result<Vec<Selected>> {
    let ids: Vec<Uuid> = sel.iter().map(|c| c.id).collect();
    let coupled_after: Vec<Uuid> = sel
        .iter()
        .filter(|c| Class::of_name(&c.class).is_some_and(Class::regenerates))
        .filter_map(|c| c.source_edge_id)
        .chain(sel.iter().filter_map(|c| c.rekey_to))
        .collect();
    let removed: Vec<Uuid> = sel
        .iter()
        .filter(|c| c.rekey_to.is_none())
        .map(|c| c.id)
        .collect();
    let targets: Vec<(Uuid, Uuid)> = sel
        .iter()
        .filter_map(|c| c.rekey_to.map(|e| (c.id, e)))
        .collect();
    let mut rekeys = factor_rekey::plan(&mut *conn, &targets).await?;
    let rows: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT f.id, to_jsonb(f)::text,
                (SELECT count(*) FROM bp_messages m WHERE m.factor_id = f.id)
           FROM factors f WHERE f.id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .context("reading the selected factors")?;
    let freed: Vec<(Uuid, Uuid, bool)> = sqlx::query_as(&format!(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         WITH sel AS (
             SELECT id, factor_type, variable_ids FROM factors
              WHERE id = ANY($3) AND cardinality(variable_ids) = 2
         ), keyed AS MATERIALIZED (
             SELECT DISTINCT properties->>'source_edge_id' AS k FROM factors
              WHERE properties ? 'source_edge_id' AND NOT (id = ANY($1))
         )
         SELECT s.id, l.id, COALESCE({couples}, false)
           FROM sel s
           JOIN edges l
             ON (l.source_id = s.variable_ids[1] AND l.target_id = s.variable_ids[2])
             OR (l.source_id = s.variable_ids[2] AND l.target_id = s.variable_ids[1])
           LEFT JOIN claims ls ON ls.id = l.source_id
           LEFT JOIN claims lt ON lt.id = l.target_id
          CROSS JOIN LATERAL edge_to_factor_type(l.relationship) ft
          WHERE l.source_type = 'claim' AND l.target_type = 'claim'
            AND {mints}
            AND ft.factor_type = s.factor_type
            AND {in_force}
            AND NOT (l.id = ANY($2))
            AND NOT EXISTS (SELECT 1 FROM keyed WHERE keyed.k = l.id::text)
          ORDER BY s.id, l.id",
        couples = factor_rekey::COUPLES_SQL,
        in_force = epigraph_db::repos::edge::EDGE_IN_FORCE.replace("e.", "l."),
        mints = mints_factor_sql("l"),
    ))
    .bind(&ids)
    .bind(&coupled_after)
    .bind(&removed)
    .fetch_all(&mut *conn)
    .await
    .context("counting the edges a delete leaves factorless")?;
    let mut slots: BTreeMap<Uuid, (Vec<Uuid>, i64)> = BTreeMap::new();
    for (factor, edge, couples) in freed {
        let slot = slots.entry(factor).or_default();
        if couples {
            slot.0.push(edge);
        } else {
            slot.1 += 1;
        }
    }
    let by_id: BTreeMap<Uuid, (String, i64)> =
        rows.into_iter().map(|(id, r, n)| (id, (r, n))).collect();
    sel.iter()
        .map(|c| {
            let (row, bp_messages) = by_id
                .get(&c.id)
                .cloned()
                .ok_or_else(|| anyhow!("factor {} vanished while it was read", c.id))?;
            let (freed_slot_edges, ineligible_slot_edges) = slots.remove(&c.id).unwrap_or_default();
            let rekey = rekeys.remove(&c.id);
            // A row without its re-key would be deleted as any other class.
            if rekey.is_some() != c.rekey_to.is_some() {
                bail!("factor {} has no re-key plan; nothing was written", c.id);
            }
            Ok(Selected {
                c: c.clone(),
                bp_messages,
                freed_slot_edges,
                ineligible_slot_edges,
                row,
                rekey,
            })
        })
        .collect()
}

/// Everything `factor-audit` was told.
#[derive(Clone, Debug)]
pub struct Options {
    pub classes: Vec<Class>,
    /// Class A only: select the rows with no `frame_id`, leave the framed.
    pub unframed_only: bool,
    pub manifest_out: PathBuf,
    pub apply: bool,
    /// `--reviewed`: the dry run's manifest (apply only).
    pub reviewed: Option<PathBuf>,
    pub operator: Uuid,
    pub ruling: String,
    pub reason: String,
    /// How many ids per class the run prints.
    pub sample: usize,
    /// `lock_timeout` and `statement_timeout` of the run's transaction.
    pub lock_timeout: String,
    pub statement_timeout: String,
}

/// Refuse obviously bad options before connecting.
///
/// # Errors
/// Under `--apply`: no `--reviewed`, an empty ruling or reason;
/// `--unframed-only` with any class but A.
pub fn validate(opts: &Options) -> anyhow::Result<()> {
    if opts.classes.is_empty() {
        bail!("name at least one --class");
    }
    if opts.unframed_only && opts.classes != [Class::A] {
        bail!("--unframed-only narrows class A alone: pass exactly --class A with it");
    }
    if opts.apply {
        if opts.reviewed.is_none() {
            bail!(
                "--apply requires --reviewed <the dry run's manifest>: the apply deletes only the \
                 rows that dry run listed"
            );
        }
        if opts.ruling.trim().is_empty() {
            bail!("--apply requires a non-empty --ruling (recorded in the audit row)");
        }
        if opts.reason.trim().is_empty() {
            bail!("--apply requires a non-empty --reason (recorded in the audit row)");
        }
    } else if opts.reviewed.is_some() {
        bail!("--reviewed is for --apply only");
    }
    Ok(())
}

/// A manifest read back.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub header: Value,
    /// `record: deleted` lines.
    pub deleted: Vec<Value>,
    /// `record: minted` lines.
    pub minted: Vec<Value>,
}

/// Read a manifest this verb wrote.
///
/// # Errors
/// An unreadable file, a wrong `kind`, an unparsable line, or a row count
/// that does not match the header.
pub fn read_manifest(path: &Path) -> anyhow::Result<Manifest> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut lines = BufReader::new(f).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{}: empty manifest", path.display()))??,
    )
    .with_context(|| format!("{}: header", path.display()))?;
    if header.get("kind").and_then(Value::as_str) != Some(MANIFEST_KIND) {
        bail!("{}: not a factor-audit manifest", path.display());
    }
    let (mut deleted, mut minted) = (Vec::new(), Vec::new());
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value =
            serde_json::from_str(&line).with_context(|| format!("{}: a line", path.display()))?;
        match v.get("record").and_then(Value::as_str) {
            Some("deleted") => deleted.push(v),
            Some("minted") => minted.push(v),
            _ => bail!("{}: a line with no known record kind", path.display()),
        }
    }
    if header.get("rows").and_then(Value::as_u64) != Some(deleted.len() as u64) {
        bail!(
            "{}: the header's row count does not match the {} recorded rows",
            path.display(),
            deleted.len()
        );
    }
    Ok(Manifest {
        header,
        deleted,
        minted,
    })
}

fn uuid_of(v: &Value, key: &str) -> anyhow::Result<Uuid> {
    v.get(key)
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| anyhow!("a manifest line has no uuid {key}"))
}

fn str_of<'a>(v: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("a manifest line has no {key}"))
}

struct ManifestFile {
    file: File,
}

impl ManifestFile {
    fn create(path: &Path) -> anyhow::Result<Self> {
        let file = super::create_private(path).with_context(|| {
            format!(
                "creating manifest {} (it must not exist: a manifest is never overwritten)",
                path.display()
            )
        })?;
        Ok(Self { file })
    }

    fn line(&mut self, v: &Value) -> anyhow::Result<()> {
        serde_json::to_writer(&mut self.file, v)?;
        self.file.write_all(b"\n")?;
        Ok(())
    }

    fn sync(&mut self) -> anyhow::Result<()> {
        self.file.flush()?;
        self.file.sync_all()?;
        Ok(())
    }
}

fn sync_dir(path: &Path) -> anyhow::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

/// What a run selected, and (apply) did.
#[derive(Debug, Default)]
pub struct Report {
    pub selected: usize,
    pub by_class: BTreeMap<String, usize>,
    pub deleted: usize,
    pub minted: usize,
    /// D2 rows re-keyed to the in-force edge of their slot.
    pub rekeyed: usize,
    /// Regenerated edges that minted nothing.
    pub regenerated_none: Vec<Uuid>,
    pub bp_messages: i64,
    pub freed_slot_edges: usize,
    pub ineligible_slot_edges: i64,
    pub applied: bool,
}

fn deleted_line(s: &Selected) -> Value {
    let mut v = json!({
        "record": "deleted",
        "id": s.c.id,
        "class": s.c.class,
        "kit_class": s.c.kit_class,
        "action": Class::of_name(&s.c.class).map(Class::action),
        "source_edge_id": s.c.source_edge_id,
        "writer_shape": s.c.writer_shape,
        "framed": s.c.framed,
        "bp_messages": s.bp_messages,
        "freed_slot_edges": s.freed_slot_edges.len(),
        "freed_slot_edge_ids": s.freed_slot_edges,
        "ineligible_slot_edges": s.ineligible_slot_edges,
        "row": s.row,
    });
    if let Some(k) = &s.rekey {
        v["rekey_to"] = json!(k.to_edge);
        v["rekeyed_row"] = json!(k.after);
        v["readers"] = k.readers_json();
    }
    v
}

/// The `relationship` a factor's row text is keyed with, and its potential.
fn key_and_potential(row: &str) -> anyhow::Result<(String, Value)> {
    let v: Value = serde_json::from_str(row)?;
    Ok((
        v["properties"]["relationship"]
            .as_str()
            .unwrap_or("(none)")
            .to_string(),
        v["potential"].clone(),
    ))
}

fn print_selection(
    out: &mut dyn Write,
    sel: &[Selected],
    x_from: &BTreeMap<String, usize>,
    report: &mut Report,
    sample: usize,
) -> anyhow::Result<()> {
    let mut shapes: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut e_from: BTreeMap<String, usize> = BTreeMap::new();
    let mut measured_as: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut framed: BTreeMap<String, usize> = BTreeMap::new();
    let mut samples: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
    // (old relationship, new) -> (rows, of which the potential changes).
    let mut rekeys: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    let mut readers: BTreeMap<ReaderChange, Vec<&Rekey>> = BTreeMap::new();
    for s in sel {
        *report.by_class.entry(s.c.class.clone()).or_default() += 1;
        *shapes
            .entry((s.c.class.clone(), s.c.writer_shape.clone()))
            .or_default() += 1;
        if s.c.framed {
            *framed.entry(s.c.class.clone()).or_default() += 1;
        }
        if s.c.class == Class::E.name() {
            *e_from.entry(s.c.kit_class.clone()).or_default() += 1;
        } else if s.c.kit_class != s.c.class {
            *measured_as
                .entry((s.c.class.clone(), s.c.kit_class.clone()))
                .or_default() += 1;
        }
        let v = samples.entry(s.c.class.clone()).or_default();
        if v.len() < sample {
            v.push(s.c.id);
        }
        if let Some(k) = &s.rekey {
            let (old_rel, old_pot) = key_and_potential(&k.before)?;
            let (new_rel, new_pot) = key_and_potential(&k.after)?;
            let n = rekeys.entry((old_rel, new_rel)).or_default();
            n.0 += 1;
            n.1 += usize::from(old_pot != new_pot);
            readers.entry(k.reader_change()).or_default().push(k);
        } else {
            report.bp_messages += s.bp_messages;
        }
        report.freed_slot_edges += s.freed_slot_edges.len();
        report.ineligible_slot_edges += s.ineligible_slot_edges;
    }
    for (class, n) in &report.by_class {
        let action = match Class::of_name(class) {
            Some(c) if c.regenerates() => "delete and regenerate",
            Some(c) if c.rekeys() => "re-key to the pair's in-force edge",
            _ => "delete",
        };
        writeln!(out, "CLASS\t{class}\t{n}\t{action}")?;
    }
    for ((class, shape), n) in &shapes {
        writeln!(out, "WRITER-SHAPE\t{class}\t{shape}\t{n}")?;
    }
    for (class, n) in &framed {
        let note = if class == Class::D2.name() {
            "framed factors: kept, each in its frame, and re-keyed"
        } else {
            "framed factors: a framed writer may mint a factor with no source edge by design; \
             review these before deleting them"
        };
        writeln!(out, "WITH-FRAME\t{class}\t{n}\t({note})")?;
    }
    for (kit, n) in &e_from {
        writeln!(
            out,
            "E-FROM\t{kit}\t{n}\t(the measurement's class of these E rows: a factor on a missing \
             or retired claim is E here)"
        )?;
    }
    for ((class, kit), n) in &measured_as {
        let why = if class == Class::D2.name() {
            "keyed on an edge that is retracted or mints no factor, with an in-force edge on the \
             same slot"
        } else {
            "keyed to a decomposes_to edge, but BP reads them"
        };
        writeln!(
            out,
            "MEASURED-AS\t{class}\t{kit}\t{n}\t(rows of this class the measurement counted in \
             {kit}: {why})"
        )?;
    }
    for ((old, new), (n, changed)) in &rekeys {
        writeln!(
            out,
            "REKEY\t{old} -> {new}\t{n}\t{changed} with another potential (the new edge's own)"
        )?;
    }
    if !readers.is_empty() {
        // Every change, a zero too: "narrower 0" is what the reviewer needs.
        for change in ReaderChange::ALL {
            let ks = readers.get(&change).map_or(&[][..], Vec::as_slice);
            writeln!(
                out,
                "REKEY-READERS\t{}\t{}\t(who may read the factor after the re-key, against before)",
                change.label(),
                ks.len()
            )?;
            if change != ReaderChange::Same {
                for k in ks.iter().take(sample) {
                    writeln!(
                        out,
                        "REKEY-READERS-SAMPLE\t{}\t{}\tto edge {}",
                        change.label(),
                        k.factor,
                        k.to_edge
                    )?;
                }
            }
        }
    }
    for (kit, n) in x_from {
        writeln!(
            out,
            "X-FROM\t{kit}\t{n}\t(rows BP does not read, left to decomposes_to_factor_sweep, that \
             the measurement counted in {kit}; never selected here)"
        )?;
    }
    for (class, ids) in &samples {
        for id in ids {
            writeln!(out, "SAMPLE\t{class}\t{id}")?;
        }
    }
    writeln!(
        out,
        "BP-MESSAGES\t{}\t(removed with their factors)",
        report.bp_messages
    )?;
    writeln!(
        out,
        "FREED-SLOT-EDGES\t{}\t(in-force edges on a deleted row's pair left with no factor; not \
         minted by this verb)",
        report.freed_slot_edges
    )?;
    writeln!(
        out,
        "INELIGIBLE-SLOT-EDGES\t{}\t(in-force edges on a deleted row's pair that can hold no \
         factor: uncommitted, on an uncommitted or retired claim, or a dedup same_as; not in \
         FREED-SLOT-EDGES)",
        report.ineligible_slot_edges
    )?;
    writeln!(out, "SELECTED-FACTORS\t{}", sel.len())?;
    report.selected = sel.len();
    Ok(())
}

/// Print what a run's writes did to the uncoupled edges, and name each edge
/// it left with no factor. `known`: those uncoupled before an earlier run.
fn print_uncoupled_change(
    out: &mut dyn Write,
    before: &BTreeSet<Uuid>,
    after: &BTreeSet<Uuid>,
    known: &BTreeSet<Uuid>,
) -> anyhow::Result<()> {
    writeln!(
        out,
        "UNCOUPLED-EDGES-AFTER\t{}\t({} before)",
        after.len(),
        before.len()
    )?;
    for id in after.difference(before) {
        writeln!(
            out,
            "UNCOUPLED-NEW\t{id}\t{}",
            if known.contains(id) {
                "(left with no factor, as before the reversed run)"
            } else {
                "(left with no factor by these writes)"
            }
        )?;
    }
    Ok(())
}

/// One row of the reviewed dry run.
struct ReviewedRow {
    class: String,
    /// The whole row, `to_jsonb` text.
    row: String,
    /// D2: the whole row the re-key leaves.
    rekeyed_row: Option<String>,
    /// D2: both edges' visibility and groups ([`Rekey::readers_json`]).
    readers: Option<Value>,
    /// `freed_slot_edge_ids`.
    freed: Option<Value>,
}

/// Classify, and on `--apply` repair: see the module doc.
///
/// # Errors
/// A refusal (nothing written) or a failure; the transaction is rolled back.
#[allow(clippy::too_many_lines)]
pub async fn run(
    conn: &mut PgConnection,
    opts: &Options,
    out: &mut dyn Write,
) -> anyhow::Result<Report> {
    let mut report = Report::default();
    let names: Vec<&str> = opts.classes.iter().map(|c| c.name()).collect();
    // id -> what the dry run recorded of it.
    let reviewed: Option<BTreeMap<Uuid, ReviewedRow>> = match &opts.reviewed {
        None => None,
        Some(p) => {
            let m = read_manifest(p)?;
            if m.header.get("mode").and_then(Value::as_str) != Some("dry_run") {
                bail!("{}: --reviewed must be a dry run's manifest", p.display());
            }
            // Absent in a manifest written before the option: not narrowed.
            let was_unframed = m
                .header
                .get("unframed_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if was_unframed != opts.unframed_only {
                bail!(
                    "{}: the reviewed dry run had --unframed-only {was_unframed}, this apply {}; \
                     nothing was written: apply with the review's own options",
                    p.display(),
                    opts.unframed_only
                );
            }
            let mut ids = BTreeMap::new();
            for l in &m.deleted {
                ids.insert(
                    uuid_of(l, "id")?,
                    ReviewedRow {
                        class: str_of(l, "class")?.to_string(),
                        row: str_of(l, "row")?.to_string(),
                        rekeyed_row: l
                            .get("rekeyed_row")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        readers: l.get("readers").cloned(),
                        freed: l.get("freed_slot_edge_ids").cloned(),
                    },
                );
            }
            Some(ids)
        }
    };

    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    sqlx::query(if opts.apply {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
    } else {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
    })
    .execute(&mut *tx)
    .await?;
    set_timeouts(&mut tx, &opts.lock_timeout, &opts.statement_timeout).await?;
    if opts.apply && opts.classes.iter().any(|c| !c.rekeys()) {
        // Before the first SELECT, which takes the snapshot: an edge written
        // by a transaction still open would be in no count, its trigger
        // having minted nothing while the row to delete holds its slot. This
        // waits for such writers, then keeps new ones out until the commit.
        lock_edges(&mut tx).await?;
    }
    require_bypass(&mut tx).await?;
    if let Some(r) = &reviewed {
        take_lock(&mut tx).await?;
        let ids: Vec<Uuid> = r.keys().copied().collect();
        lock_claims(&mut tx, &ids).await?;
        sqlx::query("SELECT id FROM factors WHERE id = ANY($1) ORDER BY id FOR UPDATE")
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await
            .context("locking the reviewed factors")?;
    }
    let all = classify(&mut tx, None).await?;
    // Rows this verb leaves to the decomposition sweep that the measurement
    // counted in another class, by that class.
    let mut x_from: BTreeMap<String, usize> = BTreeMap::new();
    for c in all.iter().filter(|c| c.class == X_CLASS) {
        *x_from.entry(c.kit_class.clone()).or_default() += 1;
    }
    let (live, framed_kept): (Vec<Classified>, Vec<Classified>) = all
        .into_iter()
        .filter(|c| names.contains(&c.class.as_str()))
        .partition(|c| !(opts.unframed_only && c.framed));
    writeln!(
        out,
        "factor-audit: classes={}{} mode={}",
        names.join(","),
        if opts.unframed_only {
            " (unframed only)"
        } else {
            ""
        },
        if opts.apply { "APPLY" } else { "DRY-RUN" }
    )?;
    if let Some(r) = &reviewed {
        let now: BTreeMap<Uuid, String> = live.iter().map(|c| (c.id, c.class.clone())).collect();
        let was: BTreeMap<Uuid, String> = r.iter().map(|(k, v)| (*k, v.class.clone())).collect();
        if now != was {
            let added = now.keys().filter(|k| !was.contains_key(k)).count();
            let missing = was.keys().filter(|k| !now.contains_key(k)).count();
            let moved = now
                .iter()
                .filter(|(k, v)| was.get(k).is_some_and(|w| w != *v))
                .count();
            bail!(
                "the live selection is not the reviewed dry run's ({added} row(s) added, \
                 {missing} missing, {moved} in another class since); nothing was written: run a \
                 new dry run and review it"
            );
        }
        // The same ids in the same classes is not the same rows: a row the
        // operator reviewed may have changed since (another frame, another
        // potential) and still classify the same. Under the FOR UPDATE lock,
        // every reviewed row must still be exactly the row the review shows.
        let (ids, rows): (Vec<Uuid>, Vec<String>) =
            r.iter().map(|(k, v)| (*k, v.row.clone())).unzip();
        let exact = exact_rows(&mut tx, &ids, &rows).await?;
        if exact != ids.len() as i64 {
            bail!(
                "{} of the {} reviewed factor(s) changed since the review (whole-row comparison \
                 with the dry run's manifest); nothing was written: run a new dry run and \
                 review it",
                ids.len() as i64 - exact,
                ids.len()
            );
        }
    }
    if opts.apply {
        // A re-key's target edge must still be in force at the commit: a
        // concurrent change to one fails this lock (REPEATABLE READ) or waits.
        let targets: Vec<Uuid> = live
            .iter()
            .filter_map(|c| c.rekey_to)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let locked: Vec<Uuid> = sqlx::query_scalar(
            "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
             SELECT id FROM edges WHERE id = ANY($1) ORDER BY id FOR SHARE",
        )
        .bind(&targets)
        .fetch_all(&mut *tx)
        .await
        .context("locking the edges to re-key to")?;
        if locked.len() != targets.len() {
            bail!("an edge to re-key to is gone or cannot be locked; nothing was written");
        }
    }
    let sel = fetch_selected(&mut tx, &live).await?;
    if let Some(r) = &reviewed {
        // The row a re-key leaves is part of the review too: another in-force
        // edge may be the slot's target since, or the same one may carry
        // another score.
        let mut moved = 0;
        let mut other_readers = 0;
        let mut other_freed = 0;
        for s in &sel {
            other_freed += usize::from(
                r.get(&s.c.id).and_then(|v| v.freed.clone()) != Some(json!(s.freed_slot_edges)),
            );
            other_readers += usize::from(
                r.get(&s.c.id).and_then(|v| v.readers.clone())
                    != s.rekey.as_ref().map(Rekey::readers_json),
            );
            let was = r.get(&s.c.id).and_then(|v| v.rekeyed_row.as_deref());
            let now = s.rekey.as_ref().map(|k| k.after.as_str());
            let parse = |t: Option<&str>| t.map(serde_json::from_str::<Value>).transpose();
            moved += usize::from(parse(was)? != parse(now)?);
        }
        if moved != 0 {
            bail!(
                "{moved} reviewed factor(s) would be re-keyed to another edge or potential than \
                 the review shows; nothing was written: run a new dry run and review it"
            );
        }
        if other_readers != 0 {
            bail!(
                "the visibility or groups of an edge {other_readers} reviewed factor(s) are \
                 re-keyed from or to are not the review's; nothing was written: run a new dry \
                 run and review it"
            );
        }
        if other_freed != 0 {
            bail!(
                "the edges left with no factor by {other_freed} reviewed factor(s) are not the \
                 review's (freed_slot_edge_ids); nothing was written: run a new dry run and \
                 review it"
            );
        }
    }
    if opts.unframed_only {
        writeln!(
            out,
            "FRAMED-KEPT\t{}\t{}\t(framed rows of the class, not selected by --unframed-only)",
            Class::A.name(),
            framed_kept.len()
        )?;
    }
    print_selection(out, &sel, &x_from, &mut report, opts.sample)?;
    let uncoupled = factor_rekey::uncoupled_edges(&mut tx).await?;
    writeln!(
        out,
        "UNCOUPLED-EDGES\t{}\t(in-force edges that can hold a factor and whose type and pair have \
         none, now, in no class; the manifest's header names them)",
        uncoupled.len()
    )?;
    let entries = links_without_entry(&mut tx).await?;
    writeln!(
        out,
        "EDGE-ENTRIES-MISSING\t{}\t(live links that carry belief and have no belief entry of \
         their own; the manifest's header names them; {} more are due none: their source has no \
         belief, or too little to pass on; {} more repeat a link that has one)",
        entries.missing.len(),
        entries.not_due,
        entries.repeats
    )?;
    let header = json!({
        "kind": MANIFEST_KIND,
        "mode": if opts.apply { "apply" } else { "dry_run" },
        "classes": names,
        "unframed_only": opts.unframed_only,
        "operator": opts.operator,
        "ruling": opts.ruling,
        "reason": opts.reason,
        "rows": sel.len(),
        "by_class": report.by_class,
        "x_from": x_from,
        "uncoupled_edge_ids": uncoupled,
        "edge_entry_missing_ids": entries.missing,
        "created_at": chrono::Utc::now().to_rfc3339(),
    });
    // `ManifestFile::line` writes the header with `serde_json::to_writer`,
    // the same bytes as `to_string`.
    let header_sha256 = super::restrict::sha256_hex(serde_json::to_string(&header)?.as_bytes());
    let mut mf = ManifestFile::create(&opts.manifest_out)?;
    mf.line(&header)?;
    for s in &sel {
        mf.line(&deleted_line(s))?;
    }
    mf.sync()?;
    sync_dir(&opts.manifest_out)?;
    writeln!(
        out,
        "MANIFEST\t{}\t{}",
        opts.manifest_out.display(),
        if opts.apply {
            "the rows to delete or re-key, written and fsynced before the first write"
        } else {
            "(dry run: the review; pass it back as --reviewed with --apply)"
        }
    )?;
    if !opts.apply {
        tx.rollback().await?;
        return Ok(report);
    }

    // ---- delete ----
    let ids: Vec<Uuid> = sel
        .iter()
        .filter(|s| s.rekey.is_none())
        .map(|s| s.c.id)
        .collect();
    let mut deleted: Vec<Uuid> = sqlx::query_scalar(
        "-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         DELETE FROM factors WHERE id = ANY($1) RETURNING id",
    )
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await
    .context("deleting the selected factors")?;
    deleted.sort_unstable();
    let mut want = ids.clone();
    want.sort_unstable();
    if deleted != want {
        bail!(
            "the delete removed {} row(s), the manifest lists {}; rolled back, nothing was written",
            deleted.len(),
            want.len()
        );
    }
    report.deleted = deleted.len();

    // ---- re-key ----
    let rekeys: Vec<&Rekey> = sel.iter().filter_map(|s| s.rekey.as_ref()).collect();
    let (from, to): (Vec<String>, Vec<String>) = rekeys
        .iter()
        .map(|k| (k.before.clone(), k.after.clone()))
        .unzip();
    let rekeyed = factor_rekey::swap(&mut tx, &from, &to).await?;
    if rekeyed.len() != rekeys.len() {
        bail!(
            "{} of the {} factor(s) to re-key changed; rolled back, nothing was written",
            rekeys.len() - rekeyed.len(),
            rekeys.len()
        );
    }
    report.rekeyed = rekeyed.len();

    // ---- regenerate, in the trigger's order ----
    let regen_edges: Vec<Uuid> = sel
        .iter()
        .filter(|s| Class::of_name(&s.c.class).is_some_and(Class::regenerates))
        .filter_map(|s| s.c.source_edge_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let edges: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT id, source_id FROM edges WHERE id = ANY($1) ORDER BY created_at, id",
    )
    .bind(&regen_edges)
    .fetch_all(&mut *tx)
    .await?;
    let keys: Vec<String> = regen_edges.iter().map(Uuid::to_string).collect();
    let keyed_before: BTreeSet<Uuid> = sqlx::query_scalar(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT id FROM factors WHERE properties->>'source_edge_id' = ANY($1)",
    )
    .bind(&keys)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    for (edge, source) in &edges {
        let slots = epigraph_db::ClaimRepository::regenerate_superseded_edge_factors_conn(
            &mut tx,
            *source,
            std::slice::from_ref(edge),
        )
        .await?;
        if slots.is_empty() {
            report.regenerated_none.push(*edge);
        }
    }
    let minted: Vec<(Uuid, String, String)> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT id, properties->>'source_edge_id', to_jsonb(f)::text FROM factors f
          WHERE properties->>'source_edge_id' = ANY($1) ORDER BY id",
    )
    .bind(&keys)
    .fetch_all(&mut *tx)
    .await?;
    let minted: Vec<(Uuid, String, String)> = minted
        .into_iter()
        .filter(|(id, _, _)| !keyed_before.contains(id))
        .collect();
    report.minted = minted.len();

    // ---- checks ----
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM factors WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_one(&mut *tx)
        .await?;
    if left != 0 {
        bail!("{left} selected factor(s) remain after the delete; rolled back");
    }
    let written: Vec<Uuid> = minted.iter().map(|m| m.0).chain(rekeyed).collect();
    let not_ok: Vec<Classified> = classify(&mut tx, Some(&written))
        .await?
        .into_iter()
        .filter(|c| Class::of_name(&c.class).is_some())
        .collect();
    if let Some(c) = not_ok.first() {
        bail!(
            "a regenerated or re-keyed factor {} classifies {}, not OK: the mint and this classifier disagree \
             (a mapping changed in one of them); rolled back, nothing was written",
            c.id,
            c.class
        );
    }

    let uncoupled_after = factor_rekey::uncoupled_edges(&mut tx).await?;
    print_uncoupled_change(out, &uncoupled, &uncoupled_after, &BTreeSet::new())?;

    // A re-keyed row is recorded as deleted (before) and minted (after) under
    // one id, so the reversal puts the old row back the way it does any other.
    for k in &rekeys {
        mf.line(&json!({
            "record": "minted", "id": k.factor, "source_edge_id": k.to_edge, "row": k.after,
        }))?;
    }
    for (id, edge, row) in &minted {
        mf.line(&json!({"record": "minted", "id": id, "source_edge_id": edge, "row": row}))?;
    }
    mf.sync()?;
    for e in &report.regenerated_none {
        writeln!(
            out,
            "REGENERATED-NONE\t{e}\tits edge minted no factor (its slot is held, its relationship \
             maps to none, or an endpoint is not current)"
        )?;
    }
    let reviewed_sha256 = match &opts.reviewed {
        Some(p) => Some(super::restrict::sha256_file(p)?),
        None => None,
    };
    let who = super::restrict::operator_details(&mut tx).await?;
    super::restrict::write_audit(
        &mut tx,
        EVENT_APPLY,
        opts.operator,
        json!({
            "tool": "epigraph-operator",
            "command": "factor-audit",
            "classes": names,
            "unframed_only": opts.unframed_only,
            "ruling": opts.ruling,
            "reason": opts.reason,
            "operator_person": opts.operator,
            "operator": who,
            "manifest_path": opts.manifest_out.display().to_string(),
            "manifest_header_sha256": header_sha256,
            "reviewed_path": opts.reviewed.as_ref().map(|p| p.display().to_string()),
            "reviewed_sha256": reviewed_sha256,
            "by_class": report.by_class,
            "deleted": report.deleted,
            "minted": report.minted,
            "rekeyed": report.rekeyed,
            "regenerated_none": report.regenerated_none.len(),
            "bp_messages_removed": report.bp_messages,
            "freed_slot_edges": report.freed_slot_edges,
            "ineligible_slot_edges": report.ineligible_slot_edges,
            "uncoupled_edges_before": uncoupled.len(),
            "uncoupled_edges_after": uncoupled_after.len(),
        }),
    )
    .await?;
    tx.commit()
        .await
        .context("COMMIT failed: whether the repair landed is unknown; keep the manifest")?;
    report.applied = true;
    writeln!(
        out,
        "RESULT\n  deleted: {}\n  re-keyed: {}\n  regenerated (minted): {}\n  regenerated edges that minted \
         nothing: {}\n  audit row: {EVENT_APPLY}",
        report.deleted,
        report.rekeyed,
        report.minted,
        report.regenerated_none.len()
    )?;
    Ok(report)
}

/// Everything `factor-audit-reverse` was told.
#[derive(Clone, Debug)]
pub struct ReverseOptions {
    pub manifest: PathBuf,
    pub apply: bool,
    pub operator: Uuid,
    pub reason: String,
    /// `lock_timeout` and `statement_timeout` of the reversal's transaction.
    pub lock_timeout: String,
    pub statement_timeout: String,
}

/// What a reversal restored (or, on a dry run, would).
#[derive(Debug, Default)]
pub struct ReverseReport {
    pub restored: usize,
    pub removed_minted: usize,
    pub applied: bool,
}

/// Count of `(id, row)` pairs whose live row is exactly the recorded one.
async fn exact_rows(conn: &mut PgConnection, ids: &[Uuid], rows: &[String]) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT count(*) FROM factors f
           JOIN unnest($1::uuid[], $2::text[]) AS m(id, row_text) ON m.id = f.id
          WHERE to_jsonb(f) = m.row_text::jsonb",
    )
    .bind(ids)
    .bind(rows)
    .fetch_one(&mut *conn)
    .await?)
}

/// Reverse one applied manifest, exactly or not at all: see the module doc.
///
/// # Errors
/// A refusal (nothing written) or a failure; the transaction is rolled back.
pub async fn reverse(
    conn: &mut PgConnection,
    opts: &ReverseOptions,
    out: &mut dyn Write,
) -> anyhow::Result<ReverseReport> {
    if opts.apply && opts.reason.trim().is_empty() {
        bail!("--apply requires a non-empty --reason (recorded in the audit row)");
    }
    let m = read_manifest(&opts.manifest)?;
    if m.header.get("mode").and_then(Value::as_str) != Some("apply") {
        bail!(
            "{}: a dry run's manifest changed nothing; there is nothing to reverse",
            opts.manifest.display()
        );
    }
    let (mut del_ids, mut del_rows) = (Vec::new(), Vec::new());
    for l in &m.deleted {
        del_ids.push(uuid_of(l, "id")?);
        del_rows.push(str_of(l, "row")?.to_string());
    }
    let (mut new_ids, mut new_rows) = (Vec::new(), Vec::new());
    for l in &m.minted {
        new_ids.push(uuid_of(l, "id")?);
        new_rows.push(str_of(l, "row")?.to_string());
    }
    let mut report = ReverseReport::default();
    // Uncoupled before the run: the reversal leaves them so again.
    let known: BTreeSet<Uuid> = m
        .header
        .get("uncoupled_edge_ids")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str()?.parse().ok())
        .collect();
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    set_timeouts(&mut tx, &opts.lock_timeout, &opts.statement_timeout).await?;
    if opts.apply {
        // As in an apply: removing a minted factor frees its slot.
        lock_edges(&mut tx).await?;
    }
    require_bypass(&mut tx).await?;
    take_lock(&mut tx).await?;
    lock_claims(&mut tx, &new_ids).await?;
    sqlx::query("SELECT id FROM factors WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&new_ids)
        .fetch_all(&mut *tx)
        .await
        .context("locking the factors the run minted; nothing was written")?;
    let exact = exact_rows(&mut tx, &new_ids, &new_rows).await?;
    if exact != new_ids.len() as i64 {
        bail!(
            "{} of the {} factor(s) the run minted are no longer exactly as recorded (changed or \
             gone since); the whole manifest is refused, nothing was written",
            new_ids.len() as i64 - exact,
            new_ids.len()
        );
    }
    let uncoupled = factor_rekey::uncoupled_edges(&mut tx).await?;
    report.removed_minted = sqlx::query(
        "-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         DELETE FROM factors WHERE id = ANY($1)",
    )
    .bind(&new_ids)
    .execute(&mut *tx)
    .await?
    .rows_affected() as usize;
    let restored: Vec<Uuid> = sqlx::query_scalar(
        "-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         INSERT INTO factors
         SELECT r.* FROM unnest($1::text[]) AS t(row_text)
          CROSS JOIN LATERAL jsonb_populate_record(NULL::public.factors, t.row_text::jsonb) r
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(&del_rows)
    .fetch_all(&mut *tx)
    .await
    .context("re-inserting the deleted factors")?;
    if restored.len() != del_ids.len() {
        bail!(
            "{} of the {} deleted factor(s) collide with an id or a (type, pair, frame) slot held \
             since; the whole manifest is refused, nothing was written",
            del_ids.len() - restored.len(),
            del_ids.len()
        );
    }
    let exact = exact_rows(&mut tx, &del_ids, &del_rows).await?;
    if exact != del_ids.len() as i64 {
        bail!("a restored factor differs from its recorded row; rolled back, nothing was written");
    }
    report.restored = restored.len();
    writeln!(
        out,
        "FACTOR-AUDIT-REVERSE\t{}\trestored {} deleted factor(s), removed {} minted\t{}",
        opts.manifest.display(),
        report.restored,
        report.removed_minted,
        if opts.apply {
            "APPLY"
        } else {
            "DRY-RUN (rolled back)"
        }
    )?;
    let uncoupled_after = factor_rekey::uncoupled_edges(&mut tx).await?;
    print_uncoupled_change(out, &uncoupled, &uncoupled_after, &known)?;
    if !opts.apply {
        tx.rollback().await?;
        return Ok(report);
    }
    let who = super::restrict::operator_details(&mut tx).await?;
    super::restrict::write_audit(
        &mut tx,
        EVENT_REVERSE,
        opts.operator,
        json!({
            "tool": "epigraph-operator",
            "command": "factor-audit-reverse",
            "reason": opts.reason,
            "ruling": m.header.get("ruling"),
            "operator_person": opts.operator,
            "operator": who,
            "manifest_path": opts.manifest.display().to_string(),
            "manifest_sha256": super::restrict::sha256_file(&opts.manifest).unwrap_or_default(),
            "restored": report.restored,
            "removed_minted": report.removed_minted,
            "uncoupled_edges_before": uncoupled.len(),
            "uncoupled_edges_after": uncoupled_after.len(),
        }),
    )
    .await?;
    tx.commit()
        .await
        .context("COMMIT failed: whether the reversal landed is unknown")?;
    report.applied = true;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Owner-only whatever the umask: the file names rows of every group.
    #[test]
    fn the_manifest_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("op-factor-audit-{}.jsonl", Uuid::new_v4()));
        ManifestFile::create(&path).expect("create");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn classes_parse_by_letter_or_name_and_never_x_or_ok() {
        let got = parse_classes(&["b,D".into(), "E".into(), "C3_potential_mismatch".into()])
            .expect("parse");
        assert_eq!(got, vec![Class::E, Class::B, Class::C3, Class::D]);
        for bad in ["X", "X_decomposes_to", "OK", "C4", ""] {
            assert!(
                parse_classes(&[bad.into()]).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert!(Class::C1.regenerates() && Class::C2.regenerates() && Class::C3.regenerates());
        assert!(!Class::A.regenerates() && !Class::B.regenerates() && !Class::E.regenerates());
    }

    #[test]
    fn an_apply_needs_the_reviewed_dry_run_a_ruling_and_a_reason() {
        let base = Options {
            classes: vec![Class::B],
            unframed_only: false,
            manifest_out: PathBuf::from("m"),
            apply: true,
            reviewed: Some(PathBuf::from("dry")),
            operator: Uuid::nil(),
            ruling: "r".into(),
            reason: "why".into(),
            sample: 3,
            lock_timeout: "5s".into(),
            statement_timeout: "10min".into(),
        };
        assert!(validate(&base).is_ok());
        for o in [
            Options {
                reviewed: None,
                ..base.clone()
            },
            Options {
                ruling: " ".into(),
                ..base.clone()
            },
            Options {
                reason: String::new(),
                ..base.clone()
            },
            Options {
                apply: false,
                ..base.clone()
            },
            Options {
                unframed_only: true,
                ..base.clone()
            },
            Options {
                classes: vec![Class::A, Class::A2],
                unframed_only: true,
                ..base.clone()
            },
        ] {
            assert!(validate(&o).is_err(), "{o:?}");
        }
        assert!(validate(&Options {
            classes: vec![Class::A],
            unframed_only: true,
            ..base
        })
        .is_ok());
    }

    /// A selected D2 row the re-key plan leaves out (its key names no edge)
    /// is refused: without its re-key it would be deleted like any other row.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_d2_row_with_no_rekey_plan_is_refused(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.unwrap();
        // The rows only have to satisfy the reads, not the triggers and keys.
        for sql in [
            "SET session_replication_role = replica",
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, owner_group_id, visibility) \
             SELECT md5('live')::uuid, md5('a')::uuid, 'claim', md5('b')::uuid, 'claim', \
                    'corroborates', md5('group')::uuid, 'public'",
            "INSERT INTO factors (id, factor_type, variable_ids, potential, properties) \
             SELECT md5('factor')::uuid, 'evidential_support', \
                    ARRAY[md5('a')::uuid, md5('b')::uuid], '{}', \
                    jsonb_build_object('source_edge_id', 'no uuid')",
            "SET session_replication_role = DEFAULT",
        ] {
            sqlx::query(sql)
                .execute(&mut *conn)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        let (id, live): (Uuid, Uuid) =
            sqlx::query_as("SELECT md5('factor')::uuid, md5('live')::uuid")
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        let row = Classified {
            id,
            class: "D2_edge_retracted_pair_live".into(),
            kit_class: "D_edge_retracted".into(),
            source_edge_id: None,
            writer_shape: "other".into(),
            framed: false,
            rekey_to: Some(live),
        };
        let Err(e) = fetch_selected(&mut conn, &[row]).await else {
            panic!("a D2 row with no re-key plan is refused");
        };
        assert!(e.to_string().contains("has no re-key plan"), "{e:#}");
    }
}
