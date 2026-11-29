//! `retract-reciprocal-edges`: retract ONE direction of every reciprocal
//! claim-to-claim edge pair of a symmetric-in-meaning relationship (today only
//! `corroborates`), keeping the edge from the LATER claim; and
//! `reverse-reciprocal-edges`, its exact reversal from the run's manifest
//! (backlog 9f9c96a2).
//!
//! # Why
//!
//! A pair `A -corroborates-> B` and `B -corroborates-> A`, both in force,
//! counts one corroboration twice. The operator ruled that a later paper
//! corroborates an earlier one, so the edge whose SOURCE is the later claim is
//! kept and the reverse edge (earlier corroborating later) is retracted.
//!
//! # Which claim is later (the rule, in order)
//!
//! 1. `paper_date`: the publication date of the paper each claim was ingested
//!    from. The paper is the one the claim's in-force `paper -ingested_claim->
//!    claim` record names, the creating ingest's record first
//!    (`created_claim: true`), else the oldest record, else (a claim ingested
//!    before that record existed) the oldest in-force `paper -asserts-> claim`
//!    edge. `papers` has no date column; the date is read from
//!    `papers.properties` under the first of [`PUBLICATION_DATE_KEYS`] that
//!    parses ([`PubDate::parse`]: a year, `YYYY-MM` or `YYYY-MM-DD`). Two
//!    dates are compared at their COMMON precision (2020 against 2020-06-01
//!    is equal, not earlier), so a year-only date never decides against a
//!    full date of the same year.
//! 2. `created_at`: when a date is missing on either side, or the two are
//!    equal, the claims' `created_at`.
//! 3. `tie_larger_id`: when those are equal too, the claim with the
//!    lexically larger id is taken as the later one, so the choice is
//!    deterministic; the step is recorded as a tie in the output and the
//!    manifest.
//!
//! # What is a pair
//!
//! Two claims with at least one in-force edge of the relationship each way,
//! claim to claim, the relationship compared case-folded (a legacy
//! `CORROBORATES` row and a `corroborates` row are the same relationship).
//! When one direction holds several in-force edges, EVERY edge from the
//! earlier claim to the later one is retracted and every edge the other way
//! is kept.
//!
//! A pair is HELD (nothing retracted, reported) while an edge it would retract
//! keys a live BBA (`mass_functions.slot_kind = 'edge'`): retracting it
//! would need the BBA withdrawn too, which the reversal could not put back
//! exactly. Prod had none when this was ruled; a held pair is the operator's
//! to look at.
//!
//! # Run shape
//!
//! Maintenance DSN only (`operator::connect`). A dry run (the default) is
//! READ-ONLY: per pair it prints the kept edges, the retracted edges and the
//! rule step that decided it, then the counts by step. `--apply` needs
//! `--confirm-count` (the dry run's `to_retract`, repeated back),
//! `--manifest-out` (a new file) and `--reason`. It retracts in batches of
//! `--batch-size` pairs, each in its own transaction under `lock_timeout`,
//! through [`EdgeRepository::retract_by_id`] (the edge writer's retraction:
//! `valid_to` is set, nothing is deleted). Each retracted edge's manifest
//! line, with the `valid_to` read back from the row, is appended and `fsync`ed
//! BEFORE its batch commits, and a `committed_batch` line follows after. One
//! `security_events` row per applied run, in its first batch. The applied
//! run holds the session advisory lock [`LOCK_NAME`] from before its census
//! to its end. Before retracting, each pair is checked again inside its
//! batch: an edge out of force since the census, a pair whose kept direction
//! is no longer in force, or an edge keying a live BBA since, is skipped and
//! counted.
//!
//! # Belief
//!
//! The applied run writes the claims its retractions touched (both ends of
//! each retracted edge) to `<manifest>.claims`, one id per line, the input
//! format of the `recompute_claim_belief` binary, and prints the count. The
//! recompute runs there, under that binary's own disk gate and `--snapshot`
//! rollback, rather than inside this verb, so a recompute can be undone
//! separately from the retraction.
//!
//! # Reversal
//!
//! `reverse-reciprocal-edges --manifest <file>` puts back in force exactly
//! the edges the manifest names, and only while each still runs between the
//! recorded endpoints with the recorded relationship AND still carries the
//! exact `valid_to` the run left
//! ([`EdgeRepository::unretract_at_stamp_conn`]): an edge retracted again or
//! restored since is left alone and counted. An edge whose return would
//! collide with a unique index (another in-force row of the same matcher
//! pair written since) is held and counted, under a savepoint. A dry run
//! rolls each batch back. A second reversal restores nothing.

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use epigraph_db::EdgeRepository;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, Row};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "retract-reciprocal-edges";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "edge.reciprocal_retract";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "edge.reciprocal_retract_reverse";
/// The relationships this verb accepts (case-folded). A relationship is added
/// here only with a ruling that its pairs mean one fact twice.
pub const SUPPORTED_RELATIONSHIPS: [&str; 1] = ["corroborates"];
/// The keys of `papers.properties` read as a publication date, in order.
pub const PUBLICATION_DATE_KEYS: [&str; 4] = ["publication_date", "published", "date", "year"];
/// The largest batch (pairs per transaction) a run takes.
pub const MAX_BATCH: usize = 10_000;
/// The session advisory lock an applied run or reversal holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:retract-reciprocal-edges";

/// A publication date at the precision the paper records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PubDate {
    pub year: i32,
    pub month: Option<u32>,
    pub day: Option<u32>,
}

impl PubDate {
    /// A year (number or string), `YYYY-MM`, or `YYYY-MM-DD` (anything after
    /// the date, such as a time, is ignored). `None` for anything else.
    #[must_use]
    pub fn parse(v: &Value) -> Option<Self> {
        let year_ok = |y: i64| (1000..=9999).contains(&y);
        match v {
            Value::Number(n) => {
                let y = n.as_i64()?;
                if !year_ok(y) {
                    return None;
                }
                Some(Self {
                    year: i32::try_from(y).ok()?,
                    month: None,
                    day: None,
                })
            }
            Value::String(s) => {
                let s = s.trim();
                let date = s.split(['T', ' ']).next().unwrap_or("");
                let mut parts = date.split('-');
                let y_s = parts.next()?;
                if y_s.len() != 4 {
                    return None;
                }
                let year: i32 = y_s.parse().ok()?;
                if !year_ok(i64::from(year)) {
                    return None;
                }
                let month = match parts.next() {
                    None => None,
                    Some(m) => {
                        let m: u32 = m.parse().ok()?;
                        if !(1..=12).contains(&m) {
                            return None;
                        }
                        Some(m)
                    }
                };
                let day = match parts.next() {
                    None => None,
                    Some(d) => {
                        let d: u32 = d.parse().ok()?;
                        NaiveDate::from_ymd_opt(year, month?, d)?;
                        Some(d)
                    }
                };
                if parts.next().is_some() {
                    return None;
                }
                Some(Self { year, month, day })
            }
            _ => None,
        }
    }

    /// The date `papers.properties` records, under the first of
    /// [`PUBLICATION_DATE_KEYS`] that parses.
    #[must_use]
    pub fn from_properties(properties: &Value) -> Option<Self> {
        PUBLICATION_DATE_KEYS
            .iter()
            .find_map(|k| properties.get(*k).and_then(Self::parse))
    }

    /// Compare at the precision both dates have: a year-only date equals
    /// every date of its year.
    #[must_use]
    pub fn compare(self, other: Self) -> Ordering {
        self.year
            .cmp(&other.year)
            .then_with(|| match (self.month, other.month) {
                (Some(a), Some(b)) => a.cmp(&b).then_with(|| match (self.day, other.day) {
                    (Some(a), Some(b)) => a.cmp(&b),
                    _ => Ordering::Equal,
                }),
                _ => Ordering::Equal,
            })
    }
}

/// The rule step that decided which claim of a pair is the later one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    PaperDate,
    CreatedAt,
    TieLargerId,
}

impl Step {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PaperDate => "paper_date",
            Self::CreatedAt => "created_at",
            Self::TieLargerId => "tie_larger_id",
        }
    }
}

/// What the rule reads of one claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimFacts {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub published: Option<PubDate>,
}

/// The later claim of `a` and `b`, and the step that decided it (see the
/// module doc).
#[must_use]
pub fn later_claim(a: &ClaimFacts, b: &ClaimFacts) -> (Uuid, Step) {
    if let (Some(da), Some(db)) = (a.published, b.published) {
        match da.compare(db) {
            Ordering::Greater => return (a.id, Step::PaperDate),
            Ordering::Less => return (b.id, Step::PaperDate),
            Ordering::Equal => {}
        }
    }
    match a.created_at.cmp(&b.created_at) {
        Ordering::Greater => return (a.id, Step::CreatedAt),
        Ordering::Less => return (b.id, Step::CreatedAt),
        Ordering::Equal => {}
    }
    // Lexical order of the canonical (lower-case, hyphenated) spelling.
    if a.id.to_string() > b.id.to_string() {
        (a.id, Step::TieLargerId)
    } else {
        (b.id, Step::TieLargerId)
    }
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    /// Case-folded; one of [`SUPPORTED_RELATIONSHIPS`].
    pub relationship: String,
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
/// An unsupported `--relationship`; `--batch-size` out of range; under
/// `--apply`, a missing `--confirm-count`, `--manifest-out` or `--reason`, or
/// a manifest path (or its `.claims` sibling) that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if !SUPPORTED_RELATIONSHIPS.contains(&o.relationship.as_str()) {
        bail!(
            "--relationship {:?} is not supported; this verb retracts reciprocal pairs of: {}",
            o.relationship,
            SUPPORTED_RELATIONSHIPS.join(", ")
        );
    }
    if o.batch_size == 0 || o.batch_size > MAX_BATCH {
        bail!("--batch-size must be 1..={MAX_BATCH}");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's to_retract>");
        }
        let Some(path) = &o.manifest_out else {
            bail!("--apply needs --manifest-out <a new file>");
        };
        for p in [path.clone(), claims_path(path)] {
            if p.exists() {
                bail!(
                    "{} exists; a manifest (and its .claims list) is never overwritten",
                    p.display()
                );
            }
        }
        if o.reason.trim().is_empty() {
            bail!("--apply needs --reason <text>");
        }
    }
    Ok(())
}

/// `<manifest>.claims`: the claims an applied run touched.
#[must_use]
pub fn claims_path(manifest: &Path) -> PathBuf {
    let mut s = manifest.as_os_str().to_owned();
    s.push(".claims");
    PathBuf::from(s)
}

async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!(
            "refusing: another applied retract-reciprocal-edges or reverse-reciprocal-edges \
             holds the advisory lock `{LOCK_NAME}`; nothing was written"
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

/// One in-force edge of a pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairEdge {
    pub id: Uuid,
    pub source: Uuid,
    pub target: Uuid,
    /// As stored (a legacy row keeps its upper-case spelling).
    pub relationship: String,
}

/// One reciprocal pair and the census's decision on it.
#[derive(Debug, Clone)]
pub struct Decision {
    pub later: Uuid,
    pub earlier: Uuid,
    pub step: Step,
    /// The edges `later -> earlier`.
    pub keep: Vec<PairEdge>,
    /// The edges `earlier -> later`.
    pub retract: Vec<PairEdge>,
    /// Why nothing of this pair is retracted, when something stops it.
    pub held: Option<&'static str>,
}

/// The census.
#[derive(Debug, Default, Clone)]
pub struct Census {
    pub pairs: Vec<Decision>,
    /// Edges `--apply` retracts (the pairs not held).
    pub to_retract: u64,
    pub by_step: BTreeMap<&'static str, u64>,
    pub held: u64,
}

const IN_FORCE: &str = "(e.valid_to IS NULL OR e.valid_to > now())";

/// Every in-force claim-to-claim edge of `rel` whose reverse is in force too.
async fn reciprocal_edges(conn: &mut PgConnection, rel: &str) -> anyhow::Result<Vec<PairEdge>> {
    let rows = sqlx::query(&format!(
        "SELECT e.id, e.source_id, e.target_id, e.relationship::text \
           FROM public.edges e \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
            AND lower(e.relationship::text) = $1 AND {IN_FORCE} \
            AND EXISTS (SELECT 1 FROM public.edges r \
                         WHERE r.source_type = 'claim' AND r.target_type = 'claim' \
                           AND r.source_id = e.target_id AND r.target_id = e.source_id \
                           AND lower(r.relationship::text) = $1 \
                           AND (r.valid_to IS NULL OR r.valid_to > now())) \
          ORDER BY e.id"
    ))
    .bind(rel)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| PairEdge {
            id: r.get(0),
            source: r.get(1),
            target: r.get(2),
            relationship: r.get(3),
        })
        .collect())
}

/// What the rule reads of each claim: `created_at`, and the publication date
/// of the paper it was ingested from (see the module doc for which paper).
async fn claim_facts(
    conn: &mut PgConnection,
    claims: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, ClaimFacts>> {
    let mut out = HashMap::with_capacity(claims.len());
    for chunk in claims.chunks(MAX_BATCH) {
        let created: Vec<(Uuid, DateTime<Utc>)> =
            sqlx::query_as("SELECT c.id, c.created_at FROM public.claims c WHERE c.id = ANY($1)")
                .bind(chunk)
                .fetch_all(&mut *conn)
                .await?;
        let papers: Vec<(Uuid, Value)> = sqlx::query_as(&format!(
            "SELECT DISTINCT ON (e.target_id) e.target_id, p.properties \
               FROM public.edges e JOIN public.papers p ON p.id = e.source_id \
              WHERE e.source_type = 'paper' AND e.target_type = 'claim' \
                AND e.target_id = ANY($1) \
                AND e.relationship IN ('ingested_claim', 'asserts') AND {IN_FORCE} \
              ORDER BY e.target_id, \
                       (e.relationship = 'ingested_claim' \
                        AND e.properties->>'created_claim' = 'true') DESC, \
                       (e.relationship = 'ingested_claim') DESC, \
                       e.created_at, e.id"
        ))
        .bind(chunk)
        .fetch_all(&mut *conn)
        .await?;
        let dates: HashMap<Uuid, Option<PubDate>> = papers
            .into_iter()
            .map(|(c, props)| (c, PubDate::from_properties(&props)))
            .collect();
        for (id, created_at) in created {
            out.insert(
                id,
                ClaimFacts {
                    id,
                    created_at,
                    published: dates.get(&id).copied().flatten(),
                },
            );
        }
    }
    Ok(out)
}

/// The edges of `ids` that key a live BBA.
async fn bba_keyed(conn: &mut PgConnection, ids: &[Uuid]) -> anyhow::Result<HashSet<Uuid>> {
    let mut out = HashSet::new();
    for chunk in ids.chunks(MAX_BATCH) {
        let keyed: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT mf.slot_id FROM public.mass_functions mf \
              WHERE mf.slot_kind = 'edge' AND mf.slot_id = ANY($1) \
                AND mf.retracted_at IS NULL",
        )
        .bind(chunk)
        .fetch_all(&mut *conn)
        .await?;
        out.extend(keyed);
    }
    Ok(out)
}

/// Group the reciprocal edges into pairs and decide each one.
async fn decide_pairs(conn: &mut PgConnection, rel: &str) -> anyhow::Result<Vec<Decision>> {
    let edges = reciprocal_edges(conn, rel).await?;
    let mut by_pair: BTreeMap<(Uuid, Uuid), Vec<PairEdge>> = BTreeMap::new();
    for e in edges {
        let key = if e.source < e.target {
            (e.source, e.target)
        } else {
            (e.target, e.source)
        };
        by_pair.entry(key).or_default().push(e);
    }
    let claims: Vec<Uuid> = by_pair
        .keys()
        .flat_map(|(a, b)| [*a, *b])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let facts = claim_facts(conn, &claims).await?;
    let mut decisions = Vec::with_capacity(by_pair.len());
    for ((lo, hi), edges) in by_pair {
        let (Some(a), Some(b)) = (facts.get(&lo), facts.get(&hi)) else {
            // An endpoint that is no claim row: the edge-ref trigger forbids it,
            // so this is never expected; never guess.
            decisions.push(Decision {
                later: hi,
                earlier: lo,
                step: Step::TieLargerId,
                keep: Vec::new(),
                retract: Vec::new(),
                held: Some("an endpoint has no claims row"),
            });
            continue;
        };
        let (later, step) = later_claim(a, b);
        let earlier = if later == lo { hi } else { lo };
        let (keep, retract): (Vec<_>, Vec<_>) = edges.into_iter().partition(|e| e.source == later);
        decisions.push(Decision {
            later,
            earlier,
            step,
            keep,
            retract,
            held: None,
        });
    }
    let retract_ids: Vec<Uuid> = decisions
        .iter()
        .flat_map(|d| d.retract.iter().map(|e| e.id))
        .collect();
    let keyed = bba_keyed(conn, &retract_ids).await?;
    for d in &mut decisions {
        if d.held.is_none() && d.retract.iter().any(|e| keyed.contains(&e.id)) {
            d.held = Some("an edge to retract keys a live BBA");
        }
    }
    Ok(decisions)
}

/// The read-only census, on one snapshot.
///
/// # Errors
/// A statement fails (including `statement_timeout`).
pub async fn census(conn: &mut PgConnection, o: &Options) -> anyhow::Result<Census> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(&o.statement_timeout)
        .execute(&mut *tx)
        .await?;
    let pairs = decide_pairs(&mut tx, &o.relationship).await?;
    tx.rollback().await?;
    let mut c = Census::default();
    for d in &pairs {
        if d.held.is_some() {
            c.held += 1;
            continue;
        }
        *c.by_step.entry(d.step.label()).or_default() += 1;
        c.to_retract += d.retract.len() as u64;
    }
    c.pairs = pairs;
    Ok(c)
}

fn ids(edges: &[PairEdge]) -> String {
    edges
        .iter()
        .map(|e| e.id.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// The census as printed lines: one per pair, then the counts.
#[must_use]
pub fn describe(c: &Census, rel: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(c.pairs.len() + 8);
    for d in &c.pairs {
        let line = format!(
            "pair {later} -> {earlier}: keep [{keep}] (later -> earlier), retract [{retract}] \
             (earlier -> later), decided by {step}",
            later = d.later,
            earlier = d.earlier,
            keep = ids(&d.keep),
            retract = ids(&d.retract),
            step = d.step.label(),
        );
        out.push(match d.held {
            Some(why) => format!("HELD {line}: {why}"),
            None => line,
        });
    }
    out.push(format!(
        "reciprocal {rel} pairs: {} ({} held)",
        c.pairs.len(),
        c.held
    ));
    out.push("pairs decided, by rule step:".to_string());
    for step in [Step::PaperDate, Step::CreatedAt, Step::TieLargerId] {
        out.push(format!(
            "  {}: {}",
            step.label(),
            c.by_step.get(step.label()).copied().unwrap_or(0)
        ));
    }
    out.push(format!("to_retract: {} edge(s)", c.to_retract));
    out
}

/// What an applied (or dry) run did.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub census: Census,
    pub batches_committed: usize,
    pub retracted: u64,
    /// Pairs skipped in their batch: an edge out of force or keying a BBA
    /// since the census, or the kept direction no longer in force.
    pub changed_since_census: u64,
    /// Every claim at either end of a retracted edge.
    pub touched_claims: BTreeSet<Uuid>,
    /// A batch that failed (the run stops there; earlier batches stand).
    pub batch_failure: Option<String>,
}

struct ManifestWriter {
    file: File,
    path: PathBuf,
}

impl ManifestWriter {
    fn create_new(path: &Path, header: &Value) -> anyhow::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!(
                    "creating manifest {} (it must not exist: a manifest is never overwritten)",
                    path.display()
                )
            })?;
        let mut w = Self {
            file,
            path: path.to_path_buf(),
        };
        w.append(std::slice::from_ref(header))?;
        sync_dir(path)?;
        Ok(w)
    }

    fn append(&mut self, lines: &[Value]) -> anyhow::Result<()> {
        for v in lines {
            let mut line = serde_json::to_string(v)?;
            line.push('\n');
            self.file.write_all(line.as_bytes())?;
        }
        self.file.flush()?;
        self.file
            .sync_all()
            .with_context(|| format!("fsync of {}", self.path.display()))
    }
}

fn sync_dir(path: &Path) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("fsync of {}", dir.display()))?;
    }
    Ok(())
}

/// The census, then (under `--apply`) the batches.
///
/// # Errors
/// The census fails; under `--apply`, the lock is held by another run,
/// `--confirm-count` differs from the census, or the manifest cannot be
/// written. A failed BATCH is not an error: it is reported in
/// [`Report::batch_failure`] and stops the run.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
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
    let c = census(conn, o).await?;
    for line in describe(&c, &o.relationship) {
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
             --manifest-out <new file> --reason <text> retracts the edges above.",
            c.to_retract
        )?;
        return Ok(report);
    }
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != c.to_retract {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not the census's to_retract {}; \
             re-run the dry run and repeat its count. Nothing was written",
            c.to_retract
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
            "relationship": o.relationship,
            "census_to_retract": c.to_retract,
        }),
    )?;
    let todo: Vec<&Decision> = c.pairs.iter().filter(|d| d.held.is_none()).collect();
    let mut audited = false;
    for (n, chunk) in todo.chunks(o.batch_size).enumerate() {
        let batch = n + 1;
        match apply_batch(conn, o, batch, chunk, !audited, session_user).await {
            Ok(b) => {
                let PendingBatch {
                    tx,
                    lines,
                    skipped,
                    touched,
                } = b;
                // The batch's edge lines are durable BEFORE its commit.
                manifest.append(&lines)?;
                tx.commit().await?;
                manifest.append(&[json!({ "committed_batch": batch })])?;
                audited = true;
                report.batches_committed += 1;
                report.retracted += lines.len() as u64;
                report.changed_since_census += skipped;
                report.touched_claims.extend(touched);
            }
            Err(e) => {
                report.batch_failure = Some(format!("batch {batch}: {e:#}"));
                break;
            }
        }
    }
    let claims_file = claims_path(path);
    write_claims(&claims_file, &report.touched_claims)?;
    writeln!(
        out,
        "APPLIED: {} edge(s) retracted in {} committed batch(es); {} pair(s) changed since \
         the census (skipped); manifest {}",
        report.retracted,
        report.batches_committed,
        report.changed_since_census,
        path.display()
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
            "STOPPED on a failed batch (rolled back; earlier batches stand): {f}"
        )?;
    }
    Ok(report)
}

fn write_claims(path: &Path, claims: &BTreeSet<Uuid>) -> anyhow::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    for c in claims {
        writeln!(f, "{c}")?;
    }
    f.sync_all()?;
    sync_dir(path)
}

struct PendingBatch<'c> {
    tx: sqlx::Transaction<'c, sqlx::Postgres>,
    lines: Vec<Value>,
    skipped: u64,
    touched: Vec<Uuid>,
}

async fn apply_batch<'c>(
    conn: &'c mut PgConnection,
    o: &Options,
    batch: usize,
    pairs: &[&Decision],
    audit: bool,
    session_user: &str,
) -> anyhow::Result<PendingBatch<'c>> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    if audit {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_APPLY)
        .bind(json!({
            "reason": o.reason,
            "session_user": session_user,
            "relationship": o.relationship,
            "confirm_count": o.confirm_count,
            "manifest": o.manifest_out.as_ref().map(|p| p.display().to_string()),
        }))
        .execute(&mut *tx)
        .await?;
    }
    let mut lines = Vec::new();
    let mut skipped = 0u64;
    let mut touched = Vec::new();
    for d in pairs {
        // Checked again inside the batch, with the rows locked: the census
        // snapshot is older than this transaction.
        let all: Vec<Uuid> = d.keep.iter().chain(&d.retract).map(|e| e.id).collect();
        let in_force: Vec<Uuid> = sqlx::query_scalar(&format!(
            "SELECT e.id FROM public.edges e WHERE e.id = ANY($1) AND {IN_FORCE} FOR UPDATE"
        ))
        .bind(&all)
        .fetch_all(&mut *tx)
        .await?;
        let in_force: HashSet<Uuid> = in_force.into_iter().collect();
        let retract_ids: Vec<Uuid> = d.retract.iter().map(|e| e.id).collect();
        let unchanged = d.retract.iter().all(|e| in_force.contains(&e.id))
            && d.keep.iter().any(|e| in_force.contains(&e.id))
            && bba_keyed(&mut tx, &retract_ids).await?.is_empty();
        if !unchanged {
            skipped += 1;
            continue;
        }
        for e in &d.retract {
            if !EdgeRepository::retract_by_id(&mut *tx, e.id)
                .await
                .with_context(|| format!("retracting edge {}", e.id))?
            {
                bail!("edge {} was in force under lock but did not retract", e.id);
            }
            let at: DateTime<Utc> =
                sqlx::query_scalar("SELECT valid_to FROM public.edges WHERE id = $1")
                    .bind(e.id)
                    .fetch_one(&mut *tx)
                    .await?;
            lines.push(json!({
                "batch": batch,
                "edge_id": e.id,
                "source_id": e.source,
                "target_id": e.target,
                "relationship": e.relationship,
                "retracted_at": at.to_rfc3339_opts(SecondsFormat::Micros, true),
                "kept_edge_ids": d.keep.iter().map(|k| k.id).collect::<Vec<_>>(),
                "step": d.step.label(),
            }));
        }
        touched.push(d.later);
        touched.push(d.earlier);
    }
    Ok(PendingBatch {
        tx,
        lines,
        skipped,
        touched,
    })
}

/// One manifest edge line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EdgeLine {
    edge: Uuid,
    source: Uuid,
    target: Uuid,
    relationship: String,
    retracted_at: DateTime<Utc>,
}

fn read_manifest(path: &Path) -> anyhow::Result<Vec<EdgeLine>> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    if header.get("manifest").and_then(Value::as_str) != Some(OPERATION) {
        bail!(
            "{} is not a {OPERATION} manifest; nothing was done",
            path.display()
        );
    }
    if header.get("version").and_then(Value::as_i64) != Some(VERSION) {
        bail!(
            "{} is not a version {VERSION} manifest; nothing was done",
            path.display()
        );
    }
    let mut out = Vec::new();
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line)?;
        if v.get("committed_batch").is_some() {
            continue;
        }
        let s = |k: &str| -> anyhow::Result<&str> {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("manifest line without {k}: {line}"))
        };
        let id = |k: &str| -> anyhow::Result<Uuid> {
            s(k)?.parse().with_context(|| format!("{k} in {line}"))
        };
        out.push(EdgeLine {
            edge: id("edge_id")?,
            source: id("source_id")?,
            target: id("target_id")?,
            relationship: s("relationship")?.to_string(),
            retracted_at: DateTime::parse_from_rfc3339(s("retracted_at")?)
                .with_context(|| format!("retracted_at in {line}"))?
                .with_timezone(&Utc),
        });
    }
    Ok(out)
}

/// What a reversal did.
#[derive(Debug, Default, Clone)]
pub struct ReverseReport {
    pub recorded: u64,
    pub restored: u64,
    /// Recorded edges gone, or no longer between the recorded endpoints with
    /// the recorded relationship: left alone.
    pub not_matched: u64,
    /// Recorded edges whose `valid_to` is no longer the one the run left
    /// (restored, or retracted again, since): left alone.
    pub changed_since: u64,
    /// Recorded edges whose return would duplicate an in-force row under a
    /// unique index: left retracted.
    pub held_duplicate: u64,
    pub touched_claims: BTreeSet<Uuid>,
}

/// Put back exactly the edges a run's manifest names (see the module doc).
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
    if !apply {
        return reverse_locked(conn, manifest, apply, lock_timeout, session_user, out).await;
    }
    try_lock(conn).await?;
    let result = reverse_locked(conn, manifest, apply, lock_timeout, session_user, out).await;
    unlock(conn).await;
    result
}

/// A 23505: `DbError`'s conversion classifies every unique violation on
/// `edges` as `DuplicateKey` (the one constraint it names otherwise is the
/// `shifted_to` pair index, which no relationship this verb takes can hit).
const fn is_unique_violation(e: &epigraph_db::DbError) -> bool {
    matches!(e, epigraph_db::DbError::DuplicateKey { .. })
}

async fn reverse_locked(
    conn: &mut PgConnection,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let lines = read_manifest(manifest)?;
    let mut r = ReverseReport {
        recorded: lines.len() as u64,
        ..ReverseReport::default()
    };
    let mut audited = false;
    for chunk in lines.chunks(1000) {
        let mut tx = conn.begin().await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(lock_timeout)
            .execute(&mut *tx)
            .await?;
        let mut restored_here = 0u64;
        for l in chunk {
            let row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
                "SELECT source_id, target_id, relationship::text FROM public.edges \
                  WHERE id = $1 AND source_type = 'claim' AND target_type = 'claim' \
                  FOR UPDATE",
            )
            .bind(l.edge)
            .fetch_optional(&mut *tx)
            .await?;
            if row != Some((l.source, l.target, l.relationship.clone())) {
                r.not_matched += 1;
                continue;
            }
            let mut sp = tx.begin().await?;
            match EdgeRepository::unretract_at_stamp_conn(&mut sp, l.edge, l.retracted_at).await {
                Ok(true) => {
                    sp.commit().await?;
                    restored_here += 1;
                    r.touched_claims.insert(l.source);
                    r.touched_claims.insert(l.target);
                }
                Ok(false) => {
                    sp.commit().await?;
                    r.changed_since += 1;
                }
                Err(e) if is_unique_violation(&e) => {
                    sp.rollback().await?;
                    r.held_duplicate += 1;
                }
                Err(e) => return Err(e).with_context(|| format!("restoring edge {}", l.edge)),
            }
        }
        r.restored += restored_here;
        if apply {
            if !audited && restored_here > 0 {
                sqlx::query(
                    "INSERT INTO public.security_events (event_type, agent_id, success, details) \
                     VALUES ($1, NULL, true, $2)",
                )
                .bind(EVENT_REVERSE)
                .bind(json!({
                    "manifest": manifest.display().to_string(),
                    "session_user": session_user,
                }))
                .execute(&mut *tx)
                .await?;
                audited = true;
            }
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
    }
    writeln!(
        out,
        "{}: {} recorded edge(s); {} restored; {} gone or changed endpoints (left alone); {} \
         retracted again or restored since (left alone); {} held (would duplicate an in-force \
         row); {} claim(s) touched, recompute their beliefs as after the run",
        if apply {
            "REVERSED"
        } else {
            "DRY RUN (rolled back)"
        },
        r.recorded,
        r.restored,
        r.not_matched,
        r.changed_since,
        r.held_duplicate,
        r.touched_claims.len()
    )?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn facts(id: u128, created_secs: i64, published: Option<&str>) -> ClaimFacts {
        ClaimFacts {
            id: Uuid::from_u128(id),
            created_at: Utc.timestamp_opt(created_secs, 0).unwrap(),
            published: published.and_then(|s| PubDate::parse(&json!(s))),
        }
    }

    #[test]
    fn step_one_the_later_paper_wins_against_created_at_and_id() {
        // The later paper's claim is the OLDER row with the SMALLER id: steps
        // two and three would both pick the other claim.
        let a = facts(1, 100, Some("2021-03-04"));
        let b = facts(2, 200, Some("2019"));
        assert_eq!(later_claim(&a, &b), (a.id, Step::PaperDate));
        assert_eq!(later_claim(&b, &a), (a.id, Step::PaperDate));
    }

    #[test]
    fn step_two_decides_when_a_date_is_missing_or_equal_at_common_precision() {
        // b has a date, a none: no paper step; a is the later row.
        let a = facts(1, 300, None);
        let b = facts(2, 200, Some("2024-01-01"));
        assert_eq!(later_claim(&a, &b), (a.id, Step::CreatedAt));
        // A year against a full date of that year is EQUAL, not earlier.
        let a = facts(1, 300, Some("2020"));
        let b = facts(2, 200, Some("2020-12-31"));
        assert_eq!(later_claim(&a, &b), (a.id, Step::CreatedAt));
        assert_eq!(later_claim(&b, &a), (a.id, Step::CreatedAt));
    }

    #[test]
    fn step_three_takes_the_lexically_larger_id_as_a_tie() {
        let a = facts(0xff, 100, None);
        let b = facts(0x1_0000_0000_0000_0000_0000_0000_0000, 100, None);
        assert!(b.id.to_string() > a.id.to_string());
        assert_eq!(later_claim(&a, &b), (b.id, Step::TieLargerId));
        assert_eq!(later_claim(&b, &a), (b.id, Step::TieLargerId));
    }

    #[test]
    fn publication_dates_parse_only_real_dates() {
        let d = |v: Value| PubDate::parse(&v);
        assert_eq!(
            d(json!(2020)),
            Some(PubDate {
                year: 2020,
                month: None,
                day: None
            })
        );
        assert_eq!(
            d(json!("2020-06-15T00:00:00Z")),
            Some(PubDate {
                year: 2020,
                month: Some(6),
                day: Some(15)
            })
        );
        assert_eq!(d(json!("2020-06")).and_then(|p| p.month), Some(6));
        for bad in [
            json!("2020-13"),
            json!("2021-02-30"),
            json!("20"),
            json!("unknown"),
            json!(true),
            json!(12),
        ] {
            assert_eq!(d(bad.clone()), None, "{bad}");
        }
        assert_eq!(
            PubDate::from_properties(&json!({"title": "x", "year": "1999"})).map(|p| p.year),
            Some(1999)
        );
        assert_eq!(
            PubDate::from_properties(&json!({"publication_date": "bad", "year": 2001}))
                .map(|p| p.year),
            Some(2001),
            "an unparseable key falls through to the next"
        );
    }

    #[test]
    fn options_refuse_other_relationships_and_an_unconfirmed_apply() {
        let base = Options {
            relationship: "corroborates".into(),
            apply: true,
            confirm_count: Some(1),
            manifest_out: Some(PathBuf::from("/nonexistent-dir-for-test/m.jsonl")),
            reason: "r".into(),
            batch_size: 10,
            lock_timeout: "5s".into(),
            statement_timeout: "10min".into(),
        };
        assert!(validate(&base).is_ok());
        for broken in [
            Options {
                relationship: "supports".into(),
                ..base.clone()
            },
            Options {
                confirm_count: None,
                ..base.clone()
            },
            Options {
                manifest_out: None,
                ..base.clone()
            },
            Options {
                reason: " ".into(),
                ..base.clone()
            },
            Options {
                batch_size: 0,
                ..base.clone()
            },
        ] {
            assert!(validate(&broken).is_err(), "{broken:?}");
        }
    }
}
