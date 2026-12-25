//! `retire-repeated-edges`: retire every in-force edge that REPEATS another
//! in-force edge of the same `(source, target, relationship)`, keeping one;
//! and `reverse-repeated-edges`, its exact reversal from the run's manifest
//! (backlog 54ae8f50, the data half of c7b9d39f).
//!
//! # What is a repeat
//!
//! Edges are grouped by source, target and relationship, the relationship
//! matched as `link_epistemic` matches it (`relationship_spellings`: the
//! case-folded relationships in either spelling, every other byte-exact, so
//! `AUTHORED` and `authored` are two relationships). Being in one group is not
//! enough: a row that says something the kept row does not is left in force and
//! LISTED with what differs. A repeat always has the kept row's visibility,
//! owner, co-owner and declared owners (so its readers read the kept row), the
//! same candidate state, validity window (open-ended), labels, `prov_type` and
//! `dimension_score`, and no signer the kept row lacks. A sealed row
//! (`edge_encryption`) never repeats another. On the properties the
//! rule is per relationship ([`Rule`]):
//!
//! | relationship | a repeat's properties | why |
//! |---|---|---|
//! | `authored`, `AUTHORED` | equal | position, role, ORCID record, countersign state; for `AUTHORED`, whether the row is the creation or a later re-assertion. A row WITHOUT a key says something other than a row with it |
//! | `asserts`, `ingested_claim` | equal | the ingest writes one row per ingest principal on purpose, and an unmarked row is not a marked one |
//! | `processed_by` | the same `pipeline`; equal when neither has one | the stamp's writer deduplicates on `pipeline`; another pipeline is another ingest |
//! | `cites`, `qualifies`, `supports`, `decomposes_to` | each key of the repeat is on the kept row with an equal value | a link says what its keys say, so nothing it states is lost |
//!
//! Any other relationship is refused (`executes` above all: a plan's
//! membership has its own verbs).
//!
//! # Which row is kept
//!
//! Of the rows that state one fact: a committed one, then the one with the
//! most properties (only `processed_by` and the last line of the table can
//! differ), then one that keys a live BBA, then a signed one, then the oldest,
//! then the smaller id ([`Row::preference`]).
//!
//! # Belief and factors
//!
//! A repeat that keys a live BBA (`mass_functions.slot_kind = 'edge'`) is HELD
//! and listed. The kept row keys one too, or states more, so the two BBAs may
//! differ; which one is the evidence is a reviewer's call, and a run must not
//! drop one unread. Withdraw the repeat's BBA with `retract_bba` (audited,
//! undone by `unretract_bba`), then run this verb again: the row then has no
//! live BBA and is retired. So no run loses evidence, and a fact counted twice
//! stays visible in the list until it is counted once.
//!
//! A pair of claims holds one factor per type, keyed on one edge. A factor
//! keyed on a retired row is re-keyed to an in-force edge with the same readers
//! ([`super::factor_rekey`]), recorded whole in the manifest, and put back by
//! the reversal.
//!
//! # A retired repeat is not a withdrawn fact
//!
//! The document ingest does not write a fact again once a row of it is
//! retracted. A retired row with an identical copy in force does not count
//! (`earlier_row_stops_ingest_sql`, epigraph-db), so this verb withholds no
//! later ingest's row.
//!
//! **Before the first `--apply`, every binary that writes edges (API, MCP,
//! ingest) must run a build with that rule.** An older one counts the retired
//! row and does not record the fact for a later ingest.
//!
//! # Run shape
//!
//! Maintenance DSN only. The dry run (default) is read-only: it prints each
//! repeat with its kept row, each row left in force with the reason, the holds
//! and the counts; `--list-out <file>` writes the repeats' ids. `--apply` takes
//! that (reviewed, possibly shortened) file as `--list`, its number of ids as
//! `--confirm-count`, `--manifest-out` (a new file) and `--reason`. An id the
//! census does not find to be a repeat refuses the run. Batches of
//! `--batch-size` edges, each in its own transaction: the rows are locked and
//! compared with the census again (a changed one is skipped and counted),
//! retired through `EdgeRepository::retract_by_id` (never deleted), the
//! manifest lines are `fsync`ed before the commit, and each batch writes one
//! `security_events` row. The list, the manifest and the claims file are
//! created owner-only. An edge the database refuses to update (an endpoint
//! is gone) is counted and left. The claims at the ends of retired
//! claim-to-claim edges go to `<manifest>.claims` for `recompute_claim_belief`.
//!
//! The reversal is `reverse-reciprocal-edges`'s
//! ([`super::reciprocal_edges::reverse_with`]): exactly the manifest's edges,
//! each only while it carries the `valid_to` the run left. A repeat whose kept
//! edge was withdrawn or deleted since is HELD (restoring it would state the
//! withdrawn fact again), and one restored on a claim that is no longer current
//! is listed with where its kept edge is now. When a later run retired the kept
//! edge as a repeat itself, reverse that run first.

use super::reciprocal_edges::{
    claims_path, rekey_factors, reverse_with, try_lock, unlock, write_claims, EdgeTenancy,
    ManifestWriter, ReverseReport, Spec, MAX_BATCH,
};
use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, SecondsFormat, Utc};
use epigraph_core::edge::relationships::{canonical_relationship, relationship_spellings};
use epigraph_db::repos::ingest_written::INGEST_WRITTEN_PROPERTY;
use epigraph_db::{DbError, EdgeRepository};
use serde_json::{json, Map, Value};
use sqlx::{Connection, PgConnection, Row as _};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "retire-repeated-edges";
/// `security_events.event_type` of each applied batch.
pub const EVENT_APPLY: &str = "edge.repeated_retire";
/// `security_events.event_type` of each applied reversal batch.
pub const EVENT_REVERSE: &str = "edge.repeated_retire_reverse";
/// The session advisory lock an applied run or reversal holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:retire-repeated-edges";

const SPEC: Spec = Spec {
    operation: OPERATION,
    reverse_verb: "reverse-repeated-edges",
    version: 1,
    lock_name: LOCK_NAME,
    event_reverse: EVENT_REVERSE,
    audit_each_batch: true,
    names_kept_edge: true,
};

/// When a row's properties add nothing to the kept row's (see the module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Equal properties.
    Equal,
    /// The same `pipeline`; equal properties when a row has none.
    Pipeline,
    /// Every key of the repeat is on the kept row with an equal value.
    Contained,
}

/// The relationships the verb takes, in their canonical spelling.
pub const RULES: [(&str, Rule); 9] = [
    ("authored", Rule::Equal),
    ("AUTHORED", Rule::Equal),
    ("asserts", Rule::Equal),
    ("ingested_claim", Rule::Equal),
    ("processed_by", Rule::Pipeline),
    ("cites", Rule::Contained),
    ("qualifies", Rule::Contained),
    ("supports", Rule::Contained),
    ("decomposes_to", Rule::Contained),
];

/// The rule of `relationship`; `None` when the verb does not take it.
#[must_use]
pub fn rule_of(relationship: &str) -> Option<Rule> {
    let canonical = canonical_relationship(relationship);
    RULES
        .iter()
        .find(|(name, _)| *name == canonical)
        .map(|(_, rule)| *rule)
}

/// One in-force edge.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub id: Uuid,
    pub source: Uuid,
    pub source_type: String,
    pub target: Uuid,
    pub target_type: String,
    /// As stored.
    pub relationship: String,
    pub valid_from: Option<DateTime<Utc>>,
    pub valid_to: Option<DateTime<Utc>>,
    pub tenancy: EdgeTenancy,
    pub declared: (Option<Uuid>, Option<Uuid>),
    pub candidate_state: String,
    pub properties: Value,
    /// Sorted.
    pub labels: Vec<String>,
    pub prov_type: Option<String>,
    pub dimension_score: Option<f64>,
    pub signer: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    /// It keys a live BBA.
    pub bba: bool,
    /// It has an `edge_encryption` row: its columns do not show what it says.
    pub sealed: bool,
}

const ROW_COLUMNS: &str = "e.id, e.source_id, e.source_type::text AS source_type, e.target_id, \
     e.target_type::text AS target_type, e.relationship::text AS relationship, e.valid_from, \
     e.valid_to, e.visibility::text AS visibility, e.owner_group_id, e.co_owner_group_id, \
     e.declared_owner_group_id, e.declared_co_owner_group_id, \
     e.candidate_state::text AS candidate_state, e.properties, \
     ARRAY(SELECT l FROM unnest(e.labels) l ORDER BY l) AS labels, \
     e.prov_type::text AS prov_type, e.dimension_score, e.signer_id, e.created_at, \
     EXISTS (SELECT 1 FROM public.mass_functions mf \
              WHERE mf.slot_kind = 'edge' AND mf.slot_id = e.id \
                AND mf.retracted_at IS NULL) AS bba, \
     EXISTS (SELECT 1 FROM public.edge_encryption ee WHERE ee.edge_id = e.id) AS sealed";

const IN_FORCE: &str = "(e.valid_to IS NULL OR e.valid_to > now())";

fn row_of(r: &sqlx::postgres::PgRow) -> Row {
    Row {
        id: r.get("id"),
        source: r.get("source_id"),
        source_type: r.get("source_type"),
        target: r.get("target_id"),
        target_type: r.get("target_type"),
        relationship: r.get("relationship"),
        valid_from: r.get("valid_from"),
        valid_to: r.get("valid_to"),
        tenancy: EdgeTenancy {
            visibility: r.get("visibility"),
            owner_group_id: r.get("owner_group_id"),
            co_owner_group_id: r.get("co_owner_group_id"),
        },
        declared: (
            r.get("declared_owner_group_id"),
            r.get("declared_co_owner_group_id"),
        ),
        candidate_state: r.get("candidate_state"),
        properties: r.get("properties"),
        labels: r.get("labels"),
        prov_type: r.get("prov_type"),
        dimension_score: r.get("dimension_score"),
        signer: r.get("signer_id"),
        created_at: r.get("created_at"),
        bba: r.get("bba"),
        sealed: r.get("sealed"),
    }
}

impl Row {
    /// Ascending: the row to keep sorts first (see the module doc).
    #[allow(clippy::type_complexity)]
    fn preference(
        &self,
    ) -> (
        bool,
        std::cmp::Reverse<usize>,
        bool,
        bool,
        DateTime<Utc>,
        Uuid,
    ) {
        (
            self.candidate_state != "committed",
            std::cmp::Reverse(self.properties.as_object().map_or(0, Map::len)),
            !self.bba,
            self.signer.is_none(),
            self.created_at,
            self.id,
        )
    }

    fn describe(&self) -> String {
        format!("{} -{}-> {}", self.source, self.relationship, self.target)
    }
}

/// The property keys whose value differs between `a` and `b`, or that only one
/// has.
fn differing_keys(a: &Value, b: &Value) -> Vec<String> {
    let empty = Map::new();
    let (a, b) = (
        a.as_object().unwrap_or(&empty),
        b.as_object().unwrap_or(&empty),
    );
    a.keys()
        .chain(b.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect()
}

/// What `row` states that `kept` does not, or `None` when `row` repeats it.
#[must_use]
pub fn difference(kept: &Row, row: &Row, rule: Rule) -> Option<String> {
    if row.sealed || kept.sealed {
        return Some("a sealed row (edge_encryption)".into());
    }
    if row.tenancy != kept.tenancy || row.declared != kept.declared {
        return Some("another owner or other readers".into());
    }
    if row.candidate_state != kept.candidate_state {
        return Some("another candidate state".into());
    }
    if row.valid_to.is_some() || kept.valid_to.is_some() || row.valid_from != kept.valid_from {
        return Some("another validity window, or a scheduled close".into());
    }
    if row.labels != kept.labels {
        return Some("other labels".into());
    }
    if row.prov_type != kept.prov_type || row.dimension_score != kept.dimension_score {
        return Some("another prov_type or dimension_score".into());
    }
    let by = |r: &Row| r.properties.get(INGEST_WRITTEN_PROPERTY).cloned();
    if rule == Rule::Equal && by(row) != by(kept) {
        return Some("another ingest's row (one per ingest principal)".into());
    }
    let pipeline = |r: &Row| r.properties.get("pipeline").cloned();
    let keys = differing_keys(&kept.properties, &row.properties);
    let same = match rule {
        Rule::Equal => keys.is_empty(),
        Rule::Pipeline => {
            keys.is_empty() || (pipeline(row).is_some() && pipeline(row) == pipeline(kept))
        }
        Rule::Contained => keys.iter().all(|k| row.properties.get(k).is_none()),
    };
    if !same {
        return Some(format!("other properties ({})", keys.join(", ")));
    }
    if row.signer.is_some() && row.signer != kept.signer {
        return Some("another signer".into());
    }
    None
}

/// A repeat, and the row that states its fact.
#[derive(Debug, Clone)]
pub struct Repeat {
    pub row: Row,
    pub kept: Row,
}

/// The census.
#[derive(Debug, Clone, Default)]
pub struct Census {
    /// Groups of more than one in-force row.
    pub groups: u64,
    pub repeats: Vec<Repeat>,
    /// Repeats that key a live BBA.
    pub held: Vec<Repeat>,
    /// Rows left in force beside a row of their group, with what differs.
    pub left: Vec<(Row, Uuid, String)>,
}

/// Decide one group (rows of one fact key, any order) into `c`.
fn decide(mut rows: Vec<Row>, rule: Rule, c: &mut Census) {
    rows.sort_by_key(Row::preference);
    c.groups += 1;
    let mut kept: Vec<Row> = Vec::new();
    for row in rows {
        if let Some(k) = kept.iter().find(|k| difference(k, &row, rule).is_none()) {
            let repeat = Repeat {
                kept: k.clone(),
                row,
            };
            if repeat.row.bba {
                c.held.push(repeat);
            } else {
                c.repeats.push(repeat);
            }
            continue;
        }
        if let Some(first) = kept.first() {
            let why = difference(first, &row, rule).unwrap_or_default();
            c.left.push((row.clone(), first.id, why));
        }
        kept.push(row);
    }
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    /// Each one of [`RULES`].
    pub relationships: Vec<String>,
    pub list_out: Option<PathBuf>,
    pub list: Option<PathBuf>,
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub batch_size: usize,
    pub lock_timeout: String,
    pub statement_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// No relationship, or one the verb does not take; `--batch-size` out of
/// range; `--list-out` with `--apply` or naming an existing file; under
/// `--apply`, a missing `--list`, `--confirm-count`, `--manifest-out` or
/// `--reason`, or a manifest path (or its `.claims` sibling) that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.relationships.is_empty() {
        bail!("name at least one --relationship");
    }
    for r in &o.relationships {
        if rule_of(r).is_none() {
            bail!(
                "--relationship {r:?} is not supported; this verb takes: {}",
                RULES.map(|(name, _)| name).join(", ")
            );
        }
    }
    if o.batch_size == 0 || o.batch_size > MAX_BATCH {
        bail!("--batch-size must be 1..={MAX_BATCH}");
    }
    let absent = |p: &Path| {
        if p.exists() {
            bail!("{} exists; it is never overwritten", p.display());
        }
        Ok(())
    };
    if !o.apply {
        if o.list.is_some() {
            bail!("--list is read under --apply only; a dry run writes one with --list-out");
        }
        return o.list_out.as_deref().map_or(Ok(()), absent);
    }
    if o.list_out.is_some() {
        bail!("--list-out belongs to the dry run; --apply reads --list");
    }
    if o.list.is_none() {
        bail!("--apply needs --list <the reviewed file a dry run's --list-out wrote>");
    }
    if o.confirm_count.is_none() {
        bail!("--apply needs --confirm-count <the number of ids in --list>");
    }
    let Some(manifest) = &o.manifest_out else {
        bail!("--apply needs --manifest-out <a new file>");
    };
    absent(manifest)?;
    absent(&claims_path(manifest))?;
    if o.reason.trim().is_empty() {
        bail!("--apply needs --reason <text>");
    }
    Ok(())
}

/// The read-only census, on one snapshot.
///
/// # Errors
/// A statement fails (including `statement_timeout`).
pub async fn census(conn: &mut PgConnection, o: &Options) -> anyhow::Result<Census> {
    let spellings: Vec<String> = o
        .relationships
        .iter()
        .flat_map(|r| relationship_spellings(r))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let folded: Vec<String> = epigraph_core::edge::relationships::CASE_FOLDED_RELATIONSHIPS
        .iter()
        .map(|r| (*r).to_string())
        .collect();
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(&o.statement_timeout)
        .execute(&mut *tx)
        .await?;
    let fold = "CASE WHEN lower(e.relationship) = ANY($2) THEN lower(e.relationship) \
                     ELSE e.relationship::text END";
    let rows = sqlx::query(&format!(
        "WITH g AS (SELECT e.source_id, e.target_id, {fold} AS rel \
                      FROM public.edges e \
                     WHERE e.relationship = ANY($1) AND {IN_FORCE} \
                     GROUP BY 1, 2, 3 HAVING count(*) > 1) \
         SELECT {ROW_COLUMNS} FROM g \
           JOIN public.edges e ON e.source_id = g.source_id AND e.target_id = g.target_id \
            AND e.relationship = ANY($1) AND {fold} = g.rel \
          WHERE {IN_FORCE} ORDER BY e.id"
    ))
    .bind(&spellings)
    .bind(&folded)
    .fetch_all(&mut *tx)
    .await?;
    tx.rollback().await?;

    let mut groups: BTreeMap<(String, Uuid, Uuid), Vec<Row>> = BTreeMap::new();
    for r in rows.iter().map(row_of) {
        let rel = canonical_relationship(&r.relationship).to_string();
        groups.entry((rel, r.source, r.target)).or_default().push(r);
    }
    let mut c = Census::default();
    for ((rel, ..), rows) in groups {
        let rule = rule_of(&rel).ok_or_else(|| anyhow!("no rule for relationship {rel}"))?;
        decide(rows, rule, &mut c);
    }
    Ok(c)
}

/// The census as printed lines.
#[must_use]
pub fn describe(c: &Census) -> Vec<String> {
    let mut out = Vec::new();
    // Per relationship: repeats, held, left.
    let mut counts: BTreeMap<String, [u64; 3]> = BTreeMap::new();
    let mut count = |r: &Row, i: usize| {
        counts
            .entry(canonical_relationship(&r.relationship).to_string())
            .or_default()[i] += 1;
    };
    for r in &c.repeats {
        out.push(format!(
            "retire {} keep {}: {}",
            r.row.id,
            r.kept.id,
            r.row.describe()
        ));
        count(&r.row, 0);
    }
    for r in &c.held {
        out.push(format!(
            "HELD {} repeats {}: {}: it keys a live BBA; withdraw that BBA with retract_bba \
             after reading both, then run again",
            r.row.id,
            r.kept.id,
            r.row.describe()
        ));
        count(&r.row, 1);
    }
    for (row, first, why) in &c.left {
        out.push(format!(
            "left in force {} beside {first}: {}: {why}",
            row.id,
            row.describe()
        ));
        count(row, 2);
    }
    out.push(format!(
        "facts with more than one row in force: {}",
        c.groups
    ));
    for (rel, [repeats, held, left]) in counts {
        out.push(format!(
            "  {rel}: {repeats} to retire, {held} held, {left} left in force"
        ));
    }
    out.push(format!("to_retire: {} edge(s)", c.repeats.len()));
    out
}

/// What a run did.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub census: Census,
    pub batches_committed: usize,
    pub retired: u64,
    pub factors_rekeyed: u64,
    /// Factors on a retired edge with no in-force edge to go to: left.
    pub factors_left: u64,
    /// The repeat or its kept row changed since the census: left alone.
    pub changed_since_census: u64,
    /// The database refused the update (an endpoint no longer exists).
    pub refused: u64,
    pub touched_claims: BTreeSet<Uuid>,
    /// A batch that failed (the run stops there; earlier batches stand).
    pub batch_failure: Option<String>,
}

impl Report {
    /// 2 when a batch failed, 3 when a listed edge was not retired, else 0.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        if self.batch_failure.is_some() {
            2
        } else if self.changed_since_census + self.refused > 0 {
            3
        } else {
            0
        }
    }
}

fn read_list(path: &Path) -> anyhow::Result<BTreeSet<Uuid>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut ids = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let id: Uuid = line
            .parse()
            .with_context(|| format!("{line:?} in {} is no edge id", path.display()))?;
        if !ids.insert(id) {
            bail!("{} names {id} twice", path.display());
        }
    }
    Ok(ids)
}

/// The census, then (under `--apply`) the batches over the listed repeats.
///
/// # Errors
/// The census fails; under `--apply`, the lock is held by another run, the
/// list names an edge that is no repeat, `--confirm-count` is not its length,
/// or the manifest cannot be created. A failed BATCH is reported in
/// [`Report::batch_failure`].
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    if o.apply {
        try_lock(conn, &SPEC).await?;
        let result = apply(conn, o, session_user, out).await;
        unlock(conn, &SPEC).await;
        return result;
    }
    let c = census(conn, o).await?;
    for line in describe(&c) {
        writeln!(out, "{line}")?;
    }
    if let Some(path) = &o.list_out {
        let mut f =
            super::create_private(path).with_context(|| format!("creating {}", path.display()))?;
        for r in &c.repeats {
            writeln!(f, "{}", r.row.id)?;
        }
        f.sync_all()?;
        writeln!(out, "list: {}", path.display())?;
    }
    writeln!(
        out,
        "DRY RUN: read-only; nothing was written. Review the list, then --apply --list <file> \
         --confirm-count <its ids> --manifest-out <new file> --reason <text>."
    )?;
    Ok(Report {
        census: c,
        ..Report::default()
    })
}

async fn apply(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let (Some(list), Some(path)) = (&o.list, &o.manifest_out) else {
        bail!("--apply needs --list and --manifest-out");
    };
    let mut listed = read_list(list)?;
    if o.confirm_count != Some(listed.len() as u64) {
        bail!(
            "refusing --apply: --confirm-count is not the {} id(s) of {}; nothing was written",
            listed.len(),
            list.display()
        );
    }
    let c = census(conn, o).await?;
    let count = listed.len();
    let todo: Vec<Repeat> = c
        .repeats
        .iter()
        .filter(|r| listed.remove(&r.row.id))
        .cloned()
        .collect();
    if let Some(id) = listed.first() {
        bail!(
            "refusing --apply: {} listed edge(s) are no repeat to retire now (the first: {id}); \
             run the dry run again. Nothing was written",
            listed.len()
        );
    }
    let mut manifest = ManifestWriter::create_new(
        path,
        &json!({
            "manifest": OPERATION,
            "version": SPEC.version,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "relationships": o.relationships,
            "listed": count,
        }),
    )?;
    let mut report = Report {
        census: c,
        ..Report::default()
    };
    for (n, chunk) in todo.chunks(o.batch_size).enumerate() {
        let batch = n + 1;
        let b = match apply_batch(conn, o, batch, chunk, session_user).await {
            Ok(b) => b,
            Err(e) => {
                report.batch_failure = Some(format!("batch {batch} (rolled back): {e:#}"));
                break;
            }
        };
        // Durable BEFORE the commit; a failure here drops `tx`, a rollback.
        if let Err(e) = manifest.append(&b.lines) {
            report.batch_failure = Some(format!(
                "batch {batch} (rolled back): writing its manifest lines: {e:#}"
            ));
            break;
        }
        report.touched_claims.extend(b.touched);
        if let Err(e) = b.tx.commit().await {
            report.batch_failure = Some(format!(
                "batch {batch}: the commit failed, so whether it stands is unknown (its \
                 manifest lines are written; a reversal restores only an edge still carrying \
                 the recorded stamp): {e:#}"
            ));
            break;
        }
        report.batches_committed += 1;
        report.retired += b.lines.len() as u64;
        report.changed_since_census += b.changed;
        report.refused += b.refused;
        report.factors_rekeyed += b.factors_rekeyed;
        report.factors_left += b.factors_left;
        if let Err(e) = manifest.append(&[json!({ "committed_batch": batch })]) {
            report.batch_failure = Some(format!(
                "after batch {batch} committed: writing its committed_batch line: {e:#}"
            ));
            break;
        }
    }
    let claims_file = claims_path(path);
    write_claims(&claims_file, &report.touched_claims)?;
    writeln!(
        out,
        "APPLIED: {} edge(s) retired in {} committed batch(es); {} changed since the census \
         (left alone); {} refused by the database (left alone); manifest {}",
        report.retired,
        report.batches_committed,
        report.changed_since_census,
        report.refused,
        path.display()
    )?;
    writeln!(
        out,
        "factors re-keyed to an edge in force: {}; left (no edge of the pair couples): {}",
        report.factors_rekeyed, report.factors_left
    )?;
    writeln!(
        out,
        "touched claims: {} written to {}; recompute their beliefs with the \
         recompute_claim_belief binary (--input that file, with its disk gate and --snapshot)",
        report.touched_claims.len(),
        claims_file.display()
    )?;
    if let Some(f) = &report.batch_failure {
        writeln!(
            out,
            "STOPPED on a failed batch (earlier batches stand): {f}"
        )?;
    }
    Ok(report)
}

struct PendingBatch<'c> {
    tx: sqlx::Transaction<'c, sqlx::Postgres>,
    lines: Vec<Value>,
    changed: u64,
    refused: u64,
    touched: Vec<Uuid>,
    factors_rekeyed: u64,
    factors_left: u64,
}

async fn apply_batch<'c>(
    conn: &'c mut PgConnection,
    o: &Options,
    batch: usize,
    repeats: &[Repeat],
    session_user: &str,
) -> anyhow::Result<PendingBatch<'c>> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    // Every row of the batch, locked in one order, then read by a second
    // statement: a BBA committed while the locks were waited for is seen.
    let ids: Vec<Uuid> = repeats
        .iter()
        .flat_map(|r| [r.row.id, r.kept.id])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sqlx::query("SELECT 1 FROM public.edges e WHERE e.id = ANY($1) ORDER BY e.id FOR UPDATE")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    let fresh: HashMap<Uuid, Row> = sqlx::query(&format!(
        "SELECT {ROW_COLUMNS} FROM public.edges e WHERE e.id = ANY($1) AND {IN_FORCE}"
    ))
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        let r = row_of(r);
        (r.id, r)
    })
    .collect();

    let (mut lines, mut touched) = (Vec::new(), Vec::new());
    let (mut changed, mut refused) = (0u64, 0u64);
    for r in repeats {
        // The kept row may have gained or lost a BBA; nothing else may differ.
        let kept_stands = fresh.get(&r.kept.id).is_some_and(|k| {
            let mut k = k.clone();
            k.bba = r.kept.bba;
            k == r.kept
        });
        if fresh.get(&r.row.id) != Some(&r.row) || !kept_stands {
            changed += 1;
            continue;
        }
        let mut sp = tx.begin().await?;
        match EdgeRepository::retract_by_id(&mut sp, r.row.id).await {
            Ok(true) => sp.commit().await?,
            Ok(false) => bail!(
                "edge {} was in force under lock but did not retire",
                r.row.id
            ),
            Err(DbError::ForeignKeyViolation { .. }) => {
                sp.rollback().await?;
                refused += 1;
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("retiring edge {}", r.row.id)),
        }
        let at: DateTime<Utc> =
            sqlx::query_scalar("SELECT valid_to FROM public.edges WHERE id = $1")
                .bind(r.row.id)
                .fetch_one(&mut *tx)
                .await?;
        lines.push(json!({
            "batch": batch,
            "edge_id": r.row.id,
            "source_id": r.row.source,
            "target_id": r.row.target,
            "relationship": r.row.relationship,
            "retracted_at": at.to_rfc3339_opts(SecondsFormat::Micros, true),
            "kept_edge_id": r.kept.id,
        }));
        if r.row.source_type == "claim" && r.row.target_type == "claim" {
            touched.extend([r.row.source, r.row.target]);
        }
    }
    let retired: Vec<Uuid> = lines
        .iter()
        .filter_map(|l| l["edge_id"].as_str()?.parse().ok())
        .collect();
    let (rekeys, factors_left) = rekey_factors(&mut tx, &retired).await?;
    let factors_rekeyed = rekeys.len() as u64;
    for (from_edge, k) in rekeys {
        let line = lines
            .iter_mut()
            .find(|l| l["edge_id"] == json!(from_edge))
            .ok_or_else(|| anyhow!("no manifest line for edge {from_edge}"))?;
        if line.get("rekeyed_factors").is_none() {
            line["rekeyed_factors"] = json!([]);
        }
        if let Some(a) = line["rekeyed_factors"].as_array_mut() {
            a.push(json!({
                "factor_id": k.factor,
                "to_edge_id": k.to_edge,
                "row": k.before,
                "rekeyed_row": k.after,
                "readers": k.readers_json(),
            }));
        }
    }
    if !lines.is_empty() {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_APPLY)
        .bind(json!({
            "reason": o.reason,
            "session_user": session_user,
            "batch": batch,
            "retired": lines.len(),
            "relationships": o.relationships,
            "confirm_count": o.confirm_count,
            "manifest": o.manifest_out.as_ref().map(|p| p.display().to_string()),
        }))
        .execute(&mut *tx)
        .await?;
    }
    Ok(PendingBatch {
        tx,
        lines,
        changed,
        refused,
        touched,
        factors_rekeyed,
        factors_left,
    })
}

/// Put back exactly the edges a run's manifest names.
///
/// # Errors
/// The manifest cannot be read or is not this operation's; the lock is held
/// by another run; a statement fails.
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    reverse_with(
        conn,
        &SPEC,
        manifest,
        apply,
        lock_timeout,
        session_user,
        out,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u128, properties: Value) -> Row {
        Row {
            id: Uuid::from_u128(id),
            source: Uuid::from_u128(1000),
            source_type: "claim".into(),
            target: Uuid::from_u128(1001),
            target_type: "claim".into(),
            relationship: "cites".into(),
            valid_from: None,
            valid_to: None,
            tenancy: EdgeTenancy {
                visibility: "public".into(),
                owner_group_id: Uuid::nil(),
                co_owner_group_id: None,
            },
            declared: (None, None),
            candidate_state: "committed".into(),
            properties,
            labels: Vec::new(),
            prov_type: None,
            dimension_score: None,
            signer: None,
            created_at: DateTime::UNIX_EPOCH,
            bba: false,
            sealed: false,
        }
    }

    fn decided(rows: Vec<Row>, rule: Rule) -> (Vec<(u128, u128)>, Vec<u128>, Vec<u128>) {
        let mut c = Census::default();
        decide(rows, rule, &mut c);
        let pairs = |v: &[Repeat]| {
            v.iter()
                .map(|r| (r.row.id.as_u128(), r.kept.id.as_u128()))
                .collect::<Vec<_>>()
        };
        (
            pairs(&c.repeats),
            pairs(&c.held).iter().map(|p| p.0).collect(),
            c.left.iter().map(|l| l.0.id.as_u128()).collect(),
        )
    }

    #[test]
    fn each_rule_reads_properties_its_own_way() {
        let (bare, rich) = (row(1, json!({})), row(2, json!({"rationale": "x"})));
        let other = row(3, json!({"rationale": "y"}));
        let all = || vec![bare.clone(), rich.clone(), other.clone()];
        // A link: the bare row adds nothing; the two rationales both stand.
        assert_eq!(
            decided(all(), Rule::Contained),
            (vec![(1, 2)], vec![], vec![3])
        );
        // Authorship and ingest rows: an absent key is a statement of its own.
        assert_eq!(decided(all(), Rule::Equal).0, vec![]);
        assert_eq!(
            decided(vec![bare.clone(), row(4, json!({}))], Rule::Equal).0,
            vec![(4, 1)],
            "the smaller id is kept when nothing else tells them apart"
        );
        // A stamp: its pipeline decides, and two rows without one must be equal.
        let stamp = |id, p: &str, tool: &str| row(id, json!({"pipeline": p, "tool": tool}));
        assert_eq!(
            decided(
                vec![
                    stamp(1, "v1:ch1", "a"),
                    stamp(2, "v1:ch1", "b"),
                    stamp(3, "v1:ch2", "a")
                ],
                Rule::Pipeline
            ),
            (vec![(2, 1)], vec![], vec![3])
        );
        assert_eq!(
            decided(
                vec![row(1, json!({"tool": "a"})), row(2, json!({"tool": "b"}))],
                Rule::Pipeline
            )
            .0,
            vec![]
        );
    }

    #[test]
    fn a_row_with_other_readers_state_window_labels_or_signer_is_left() {
        let kept = row(1, json!({}));
        type Change = (&'static str, fn(&mut Row));
        let change: [Change; 10] = [
            ("owner", |r| r.tenancy.owner_group_id = Uuid::from_u128(7)),
            ("visibility", |r| r.tenancy.visibility = "group".into()),
            ("co-owner", |r| {
                r.tenancy.co_owner_group_id = Some(Uuid::from_u128(7));
            }),
            ("declared", |r| r.declared.0 = Some(Uuid::from_u128(7))),
            ("state", |r| r.candidate_state = "candidate".into()),
            ("schedule", |r| r.valid_to = Some(Utc::now())),
            ("start", |r| r.valid_from = Some(Utc::now())),
            ("labels", |r| r.labels = vec!["x".into()]),
            ("score", |r| r.dimension_score = Some(0.5)),
            ("sealed", |r| r.sealed = true),
        ];
        for (what, f) in change {
            let mut other = row(2, json!({}));
            f(&mut other);
            for rule in [Rule::Equal, Rule::Pipeline, Rule::Contained] {
                assert!(difference(&kept, &other, rule).is_some(), "{what}");
                assert!(difference(&other, &kept, rule).is_some(), "{what}");
            }
        }
        // An unsigned row repeats a signed one; a second signer is a second
        // attestation.
        let (mut a, mut b) = (row(3, json!({})), row(4, json!({})));
        a.signer = Some(Uuid::from_u128(8));
        b.signer = Some(Uuid::from_u128(9));
        assert_eq!(
            decided(vec![kept, a, b], Rule::Contained),
            (vec![(1, 3)], vec![], vec![4])
        );
    }

    #[test]
    fn the_row_keying_a_bba_is_kept_and_a_second_one_is_held() {
        let (plain, mut one, mut two) = (row(1, json!({})), row(2, json!({})), row(3, json!({})));
        one.bba = true;
        two.bba = true;
        assert_eq!(
            decided(vec![plain, one, two], Rule::Contained),
            (vec![(1, 2)], vec![3], vec![])
        );
    }

    #[test]
    fn relationships_and_options() {
        assert_eq!(rule_of("SUPPORTS"), Some(Rule::Contained));
        assert_eq!(rule_of("CITES"), None, "not a case-folded relationship");
        assert_eq!(rule_of("executes"), None);
        let ok = Options {
            relationships: vec!["cites".into()],
            list_out: None,
            list: Some(PathBuf::from("/nonexistent-dir-for-test/l")),
            apply: true,
            confirm_count: Some(1),
            manifest_out: Some(PathBuf::from("/nonexistent-dir-for-test/m")),
            reason: "r".into(),
            batch_size: 10,
            lock_timeout: "5s".into(),
            statement_timeout: "10min".into(),
        };
        assert!(validate(&ok).is_ok());
        let broken: [fn(&mut Options); 7] = [
            |o| o.relationships = vec!["executes".into()],
            |o| o.relationships.clear(),
            |o| o.list = None,
            |o| o.confirm_count = None,
            |o| o.manifest_out = None,
            |o| o.reason = " ".into(),
            |o| o.batch_size = 0,
        ];
        for f in broken {
            let mut o = ok.clone();
            f(&mut o);
            assert!(validate(&o).is_err(), "{o:?}");
        }
    }
}
