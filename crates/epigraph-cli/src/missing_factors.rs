//! `backfill_factors --phase missing-factors`: give the links on a list the
//! factor and the belief entry they miss, and nothing else.
//!
//! The other phases select for themselves: `edges` takes every link into a
//! claim that holds no belief entry at all, and `rewire-edges` the links that
//! already hold one. A link that misses its own beside a claim that has others
//! is in neither. `epigraph-operator factor-audit` names such links in its
//! manifest's header: `uncoupled_edge_ids` (no factor on the link's type and
//! pair) and `edge_entry_missing_ids` (no belief entry of its own).
//!
//! For each link the two halves are decided apart, each by the code that
//! writes it for a new link:
//!
//! * the **factor** (a `factors` row):
//!   `ClaimRepository::regenerate_superseded_edge_factors_conn`, the edge
//!   INSERT trigger's body. A link whose type and pair hold a factor in any
//!   frame is left alone, as `uncoupled_edge_ids` counts it;
//! * the **belief entry** (`mass_functions`, the link's edge slot):
//!   `epigraph_engine::edge_factor::auto_wire_ds_for_edge`, under the source
//!   claim's author, as the `edges` phase does. It refolds the target's cached
//!   belief. A link that holds an entry, a withdrawn one included, is left
//!   alone, and so is one marked `"moves_belief": false`. So is one that
//!   repeats another link in force which holds the fact's entry
//!   (`epigraph_db::repos::link_repeat`): the report names that link.
//!
//! A seal of a claim or of the link takes neither half away, and a normal
//! write gives both, so a sealed link is repaired like any other. The report
//! marks and counts those links.
//!
//! # A dry run is the run, rolled back
//!
//! Both modes do the same work in ONE transaction, in the same order (by
//! target claim, then by age), and print the same report; only `--apply`
//! commits. So the report shows what the run does, including a second link on
//! one pair that finds the first one's factor there. It holds while the graph
//! does not change between the two. The transaction locks the targets and the
//! links until it ends, in a dry run too, and gives up after
//! [`LOCK_TIMEOUT`] on a lock another writer holds: keep a list to a few
//! hundred links. Any failure rolls the whole list back.
//!
//! An applying run writes an undo record first, to a file that must not exist:
//! see [`crate::missing_factors_undo`], which also takes the run back.
//!
//! A link reads its source's belief as it is at its turn. When a list holds
//! two links in a row (A to B, B to C) and C comes first, C is folded from B's
//! older belief: `--phase rewire-edges` refreshes it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use anyhow::{anyhow, bail, Context};
use epigraph_db::repos::factor::mints_factor_sql;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, EdgeRepository, MassFunctionRepository};
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, EdgeFactorOutcome};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::belief_cache::CacheColumns;
use crate::missing_factors_undo::{
    read_stored_beliefs, write_record, Listed, Snapshot, StoredBelief, Wrote,
};

/// How long the run waits for a row another writer holds.
pub const LOCK_TIMEOUT: &str = "10s";

/// What was done for one half of a link, or why nothing was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Half {
    /// Written (a dry run: written and rolled back).
    Written(String),
    /// Already there: not touched.
    Present,
    /// Nothing to write, and why.
    NotDue(&'static str),
    /// Nothing to write: this other link states the same and holds the entry.
    Repeats(Uuid),
}

/// What happened to one link of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkOutcome {
    /// Neither half was looked at, and why.
    Skipped(&'static str),
    Checked {
        factor: Half,
        entry: Half,
        /// The link, or a claim at one of its ends, is sealed.
        sealed: bool,
    },
}

impl LinkOutcome {
    fn factor(&self) -> Option<&Half> {
        match self {
            Self::Checked { factor, .. } => Some(factor),
            Self::Skipped(_) => None,
        }
    }

    fn entry(&self) -> Option<&Half> {
        match self {
            Self::Checked { entry, .. } => Some(entry),
            Self::Skipped(_) => None,
        }
    }
}

/// The result of a run, in the order the links were taken.
#[derive(Debug, Default)]
pub struct Report {
    pub links: Vec<(Uuid, LinkOutcome)>,
    /// The targets whose stored belief changed: before and after.
    pub beliefs: BTreeMap<Uuid, (StoredBelief, StoredBelief)>,
    pub applied: bool,
}

impl Report {
    fn written(&self, half: impl Fn(&LinkOutcome) -> Option<&Half>) -> usize {
        self.count(|o| matches!(half(o), Some(Half::Written(_))))
    }

    /// How many factors were minted.
    #[must_use]
    pub fn factors(&self) -> usize {
        self.written(LinkOutcome::factor)
    }

    /// How many belief entries were stored.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.written(LinkOutcome::entry)
    }

    /// The links each half was written for, and the beliefs that moved.
    fn wrote(&self) -> Wrote {
        let links = |half: fn(&LinkOutcome) -> Option<&Half>| {
            self.links
                .iter()
                .filter(|(_, o)| matches!(half(o), Some(Half::Written(_))))
                .map(|(link, _)| *link)
                .collect()
        };
        Wrote {
            factors: links(LinkOutcome::factor),
            entries: links(LinkOutcome::entry),
            beliefs: self
                .beliefs
                .iter()
                .map(|(claim, (before, after))| (*claim, before.clone(), after.clone()))
                .collect(),
        }
    }

    /// How many links repeat one that holds the entry.
    #[must_use]
    pub fn repeats(&self) -> usize {
        self.count(|o| {
            matches!(
                o,
                LinkOutcome::Checked {
                    entry: Half::Repeats(_),
                    ..
                }
            )
        })
    }

    /// How many of the links looked at are sealed, or have a sealed end.
    #[must_use]
    pub fn sealed(&self) -> usize {
        self.count(|o| matches!(o, LinkOutcome::Checked { sealed: true, .. }))
    }

    fn count(&self, is: impl Fn(&LinkOutcome) -> bool) -> usize {
        self.links.iter().filter(|(_, o)| is(o)).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verb = if self.applied { "wrote" } else { "would write" };
        let half = |h: &Half| match h {
            Half::Written(what) => format!("{verb} {what}"),
            Half::Present => "present".to_string(),
            Half::NotDue(why) => format!("none due ({why})"),
            Half::Repeats(link) => format!("none due (repeats link {link}, which has one)"),
        };
        for (link, outcome) in &self.links {
            match outcome {
                LinkOutcome::Skipped(why) => writeln!(f, "link={link} skipped: {why}")?,
                LinkOutcome::Checked {
                    factor,
                    entry,
                    sealed,
                } => writeln!(
                    f,
                    "link={link} factor: {}; belief entry: {}{}",
                    half(factor),
                    half(entry),
                    if *sealed { "; sealed" } else { "" }
                )?,
            }
        }
        for (claim, (before, after)) in &self.beliefs {
            writeln!(
                f,
                "claim={claim} belief {} -> {}",
                interval(&before.cache),
                interval(&after.cache)
            )?;
        }
        write!(
            f,
            "missing-factors phase{}: links={} factors={} belief_entries={} \
             beliefs_changed={} repeats={} sealed={}",
            if self.applied {
                ""
            } else {
                " (DRY RUN, nothing written; --apply writes)"
            },
            self.links.len(),
            self.factors(),
            self.entries(),
            self.beliefs.len(),
            self.repeats(),
            self.sealed()
        )
    }
}

/// `[Bel, Pl]`, or `none`.
fn interval(c: &CacheColumns) -> String {
    match (c.belief, c.plausibility) {
        (Some(bel), Some(pl)) => format!("[{bel:.4}, {pl:.4}]"),
        _ => "none".to_string(),
    }
}

/// One link as it is at its turn.
#[derive(sqlx::FromRow)]
struct Link {
    source_id: Uuid,
    target_id: Uuid,
    /// The source claim's author, under whom the entry is stored.
    author: Uuid,
    relationship: String,
    committed: bool,
    current: bool,
    moves_belief: bool,
    /// The factor type the link mints, `None` for one that mints none.
    factor_type: Option<String>,
    /// A factor holds the link's type and pair, in any frame.
    factor_held: bool,
    /// The link or one of its claims is sealed.
    sealed: bool,
}

async fn read_link(conn: &mut PgConnection, link: Uuid) -> anyhow::Result<Option<Link>> {
    Ok(sqlx::query_as(&format!(
        "-- VISIBILITY-EXEMPT: maintenance read of the links an operator listed.
         SELECT e.source_id, e.target_id, s.agent_id AS author,
                e.relationship::text AS relationship,
                (e.candidate_state = 'committed' AND s.candidate_state = 'committed'
                 AND t.candidate_state = 'committed') AS committed,
                (COALESCE(s.is_current, true) AND COALESCE(t.is_current, true)) AS current,
                {moves_belief} AS moves_belief,
                m.factor_type,
                EXISTS (SELECT 1 FROM factors k
                         WHERE k.factor_type = m.factor_type
                           AND k.variable_ids = ARRAY[LEAST(e.source_id, e.target_id),
                                                      GREATEST(e.source_id, e.target_id)])
                  AS factor_held,
                (EXISTS (SELECT 1 FROM edge_encryption ee WHERE ee.edge_id = e.id)
                 OR EXISTS (SELECT 1 FROM claim_encryption ce
                             WHERE ce.claim_id IN (e.source_id, e.target_id))) AS sealed
           FROM edges e
           JOIN claims s ON s.id = e.source_id
           JOIN claims t ON t.id = e.target_id
           LEFT JOIN LATERAL (
                SELECT ft.factor_type FROM edge_to_factor_type(e.relationship) ft
                 WHERE {mints} AND NOT (e.relationship = 'same_as' AND e.properties ? 'dedup')
                ) m ON true
          WHERE e.id = $1 AND e.source_type = 'claim' AND e.target_type = 'claim'",
        moves_belief = epigraph_db::EDGE_MOVES_BELIEF_SQL,
        mints = mints_factor_sql("e"),
    ))
    .bind(link)
    .fetch_optional(&mut *conn)
    .await?)
}

/// The listed links between claims, by target and then by age, and those that
/// are none (no such link, or an end that is no claim).
async fn in_order(
    conn: &mut PgConnection,
    listed: &BTreeSet<Uuid>,
) -> anyhow::Result<(Vec<Listed>, Vec<Uuid>)> {
    let ids: Vec<Uuid> = listed.iter().copied().collect();
    let found: Vec<Listed> = sqlx::query_as(
        "SELECT e.id, e.source_id, e.target_id, e.relationship::text FROM edges e \
          WHERE e.id = ANY($1) AND e.source_type = 'claim' AND e.target_type = 'claim' \
          ORDER BY e.target_id, e.created_at, e.id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let known: BTreeSet<Uuid> = found.iter().map(|(link, ..)| *link).collect();
    Ok((found, listed.difference(&known).copied().collect()))
}

/// Repair the links in `listed` on one transaction, committed only when
/// `apply` names the file for its undo record. See the module documentation.
///
/// # Errors
/// Any failure, named with the link it was at; nothing is written then.
pub async fn run_missing_factors(
    pool: &PgPool,
    viewer: &Viewer,
    listed: &BTreeSet<Uuid>,
    apply: Option<&Path>,
) -> anyhow::Result<Report> {
    if let Some(path) = apply.filter(|p| p.symlink_metadata().is_ok()) {
        bail!(
            "the undo record {} exists; an earlier run's record is never overwritten",
            path.display()
        );
    }
    let mut tx = pool.begin().await.context("begin")?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    let (links, unknown) = in_order(&mut tx, listed).await?;
    let targets: Vec<Uuid> = links
        .iter()
        .map(|(_, _, target, _)| *target)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // The locks a symmetric repeat is decided under, before any claim's row:
    // another run or a normal write that would store the fact's entry waits.
    let ends: Vec<(Uuid, Uuid, &str)> = links
        .iter()
        .map(|(_, source, target, relationship)| (*source, *target, relationship.as_str()))
        .collect();
    EdgeRepository::lock_symmetric_pairs_conn(&mut tx, &ends)
        .await
        .context("locking the pairs of the symmetric links")?;
    // The targets first, in id order, then each link's row: the wire's order.
    for target in &targets {
        MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, *target)
            .await
            .with_context(|| format!("locking claim {target}"))?;
    }
    let before = read_stored_beliefs(&mut tx, &targets).await?;
    let rows_before = match apply {
        Some(_) => Snapshot::read(&mut tx, &links).await?,
        None => Snapshot::default(),
    };
    let mut report = Report {
        applied: apply.is_some(),
        links: unknown
            .into_iter()
            .map(|id| {
                (
                    id,
                    LinkOutcome::Skipped("no link between two claims has this id"),
                )
            })
            .collect(),
        ..Report::default()
    };
    for &(link, ..) in &links {
        let outcome = repair(&mut tx, viewer, link)
            .await
            .with_context(|| format!("link {link}; nothing was written"))?;
        report.links.push((link, outcome));
    }
    let mut after = read_stored_beliefs(&mut tx, &targets).await?;
    for (claim, old) in before {
        if let Some(new) = after.remove(&claim) {
            if new != old {
                report.beliefs.insert(claim, (old, new));
            }
        }
    }
    if let Some(path) = apply {
        write_record(&mut tx, path, &links, &rows_before, report.wrote())
            .await
            .context("the undo record; nothing was written to the graph")?;
        tx.commit().await.with_context(|| {
            format!(
                "commit: whether the list was repaired is unknown; a dry run of \
                 --phase undo-missing-factors --undo-record {} tells",
                path.display()
            )
        })?;
    } else {
        tx.rollback().await.context("rollback")?;
    }
    Ok(report)
}

async fn repair(conn: &mut PgConnection, viewer: &Viewer, id: Uuid) -> anyhow::Result<LinkOutcome> {
    if !EdgeRepository::lock_in_force(&mut *conn, id).await? {
        return Ok(LinkOutcome::Skipped("not in force"));
    }
    let Some(link) = read_link(conn, id).await? else {
        return Ok(LinkOutcome::Skipped("gone since the list was read"));
    };
    if !link.committed {
        return Ok(LinkOutcome::Skipped(
            "the link or one of its claims is not committed",
        ));
    }
    if !link.current {
        return Ok(LinkOutcome::Skipped("one of its claims is not current"));
    }
    let factor = if link.factor_type.is_none() {
        Half::NotDue("its relationship has none")
    } else if link.factor_held {
        Half::Present
    } else {
        let minted = ClaimRepository::regenerate_superseded_edge_factors_conn(
            &mut *conn,
            link.target_id,
            &[id],
        )
        .await?;
        match minted.into_iter().next() {
            Some(slot) => Half::Written(slot),
            // Another writer's factor took the slot since the read.
            None => Half::Present,
        }
    };
    let entry = if MassFunctionRepository::exists_for_edge(&mut *conn, viewer, id).await? {
        Half::Present
    } else if !link.moves_belief {
        Half::NotDue("the link is marked as moving no belief")
    } else if let Some(counted) =
        EdgeRepository::counted_repeat_locked_conn(&mut *conn, viewer, id).await?
    {
        Half::Repeats(counted)
    } else {
        let wired = auto_wire_ds_for_edge(
            &mut *conn,
            viewer,
            id,
            link.author,
            link.source_id,
            link.target_id,
            &link.relationship,
        )
        .await
        .map_err(|e| anyhow!(e))?;
        match wired {
            EdgeFactorOutcome::Wired => Half::Written(format!("{} entry", link.relationship)),
            EdgeFactorOutcome::NonEpistemic => Half::NotDue("its relationship carries no belief"),
            EdgeFactorOutcome::SourceFactorless => Half::NotDue("its source has no belief"),
            EdgeFactorOutcome::Vacuous => {
                Half::NotDue("its source has too little belief to pass on")
            }
            EdgeFactorOutcome::Candidate => Half::NotDue("its source is not committed"),
            EdgeFactorOutcome::NotInForce => Half::NotDue("not in force"),
        }
    };
    Ok(LinkOutcome::Checked {
        factor,
        entry,
        sealed: link.sealed,
    })
}
