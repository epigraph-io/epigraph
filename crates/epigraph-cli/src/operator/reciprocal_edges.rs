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
//! A pair is HELD (nothing retracted, reported, counted by reason) while
//! ([`hold_reason`], then the BBA check):
//!
//! * an edge it would retract carries a SCHEDULED `valid_to` (in force now,
//!   closing later): [`EdgeRepository::retract_by_id`] closes only open-ended
//!   rows, and the reversal could not put the scheduled value back;
//! * no kept edge is committed (`candidate_state`): a candidate may still be
//!   rejected, and until it is committed it couples nothing, so the pair would
//!   lose its only standing corroboration;
//! * no committed kept edge is open-ended: once the kept edge's scheduled
//!   `valid_to` passes, the pair would hold no corroboration at all;
//! * an edge it would retract has no committed, open-ended kept edge with the
//!   SAME readers ([`EdgeTenancy::readers`]: both `public`, or both `group` with
//!   the same owner and co-owner groups): a reader who can see the retracted
//!   edge but not the kept one would go from one visible corroboration to
//!   none, not from two to one;
//! * an edge it would retract keys a live BBA (`mass_functions.slot_kind =
//!   'edge'`): retracting it would need the BBA withdrawn too, which the
//!   reversal could not put back exactly.
//!
//! A held pair is the operator's to look at.
//!
//! # The BP factor graph
//!
//! The edge trigger mints one factor per `(factor_type, sorted pair, frame)`
//! (`idx_factors_type_vars_frame`, `ON CONFLICT DO NOTHING`), and
//! `corroborates` maps to the symmetric `evidential_support`, so a reciprocal
//! pair already holds ONE factor, keyed (`properties.source_edge_id`) on the
//! edge inserted first. When that edge is the one retracted, the factor is
//! re-keyed, in the batch that retracts it, to an in-force edge of the pair
//! with the retracted edge's readers, a kept edge (backlog fc6578c3;
//! [`super::factor_rekey`]): it stays the pair's one coupling, and
//! `factor-audit` does not see a factor on a retracted edge. Its whole row
//! before and after is in the retracted edge's manifest line
//! (`rekeyed_factors`), and the reversal puts the old row back with the edge.
//! A factor with no edge to go to (an endpoint claim is not committed or not
//! current, so no edge of the pair couples) is left and counted. Factors keyed on such an edge but on another pair or type
//! are `factor-audit`'s, not this verb's. The
//! census prints, read-only, how many factors are keyed on an edge to retract
//! and how many pairs hold more than one `evidential_support` factor (a pair
//! that would still count twice in belief propagation).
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
//! batch, on the rows locked: an edge out of force since the census, or a
//! pair any hold above now applies to, is skipped and counted.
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
//! rolls each batch back. A second reversal restores nothing. A factor the run
//! re-keyed goes back only with its edge, and only while its row is exactly
//! the one the run left; a factor changed since stays where it is and is
//! counted. A factor DELETED since (retiring a match deletes the factors keyed
//! on its edges, and this one was moved to the kept edge) is inserted again as
//! it was before the run, unless another factor holds its slot or an endpoint
//! was retired; each case has its own count.

use super::factor_rekey;
use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use epigraph_db::EdgeRepository;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, Row};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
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

/// What tells one edge-retiring verb and its reversal from another: the
/// manifest, lock and audit names. The reversal itself ([`reverse_with`]) is
/// one, shared with `retire-repeated-edges`.
pub(super) struct Spec {
    /// The verb, and the manifest's `manifest` key.
    pub operation: &'static str,
    pub reverse_verb: &'static str,
    pub version: i64,
    pub lock_name: &'static str,
    /// `security_events.event_type` of an applied reversal.
    pub event_reverse: &'static str,
    /// One audit row per reversal batch that restored something, else one per
    /// reversal.
    pub audit_each_batch: bool,
    /// Each manifest line names the edge that states the retired one's fact
    /// (`kept_edge_id`). The reversal then holds an edge whose kept edge is no
    /// longer in force, and lists one it restores on a claim that is not
    /// current.
    pub names_kept_edge: bool,
}

const SPEC: Spec = Spec {
    operation: OPERATION,
    reverse_verb: "reverse-reciprocal-edges",
    version: VERSION,
    lock_name: LOCK_NAME,
    event_reverse: EVENT_REVERSE,
    audit_each_batch: false,
    names_kept_edge: false,
};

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

pub(super) async fn try_lock(conn: &mut PgConnection, spec: &Spec) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(spec.lock_name)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!(
            "refusing: another applied {} or {} holds the advisory lock `{}`; nothing was written",
            spec.operation,
            spec.reverse_verb,
            spec.lock_name
        );
    }
    Ok(())
}

pub(super) async fn unlock(conn: &mut PgConnection, spec: &Spec) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(spec.lock_name)
        .execute(&mut *conn)
        .await;
}

/// An edge's tenancy columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeTenancy {
    pub visibility: String,
    pub owner_group_id: Uuid,
    pub co_owner_group_id: Option<Uuid>,
}

impl EdgeTenancy {
    /// Who may read the edge: every reader when it is `public` (its owner
    /// group then decides who may change it, not who may read it), else the
    /// live members of its owner group and of its co-owner group.
    #[must_use]
    pub fn readers(&self) -> Option<BTreeSet<Uuid>> {
        if self.visibility == "public" {
            return None;
        }
        Some(
            std::iter::once(self.owner_group_id)
                .chain(self.co_owner_group_id)
                .collect(),
        )
    }
}

/// One in-force edge of a pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairEdge {
    pub id: Uuid,
    pub source: Uuid,
    pub target: Uuid,
    /// As stored (a legacy row keeps its upper-case spelling).
    pub relationship: String,
    /// `None` open-ended; `Some` a scheduled close (still in force now).
    pub valid_to: Option<DateTime<Utc>>,
    pub tenancy: EdgeTenancy,
    /// `candidate_state = 'committed'`: a candidate or rejected edge couples
    /// nothing and most readers do not serve it.
    pub committed: bool,
}

/// Held: an edge to retract carries a scheduled `valid_to`.
pub const HOLD_SCHEDULED_RETRACT: &str = "an edge to retract has a scheduled valid_to";
/// Held: no kept edge is committed.
pub const HOLD_KEPT_NOT_COMMITTED: &str =
    "no kept edge is committed (each is a candidate or rejected)";
/// Held: every committed kept edge carries a scheduled `valid_to`.
pub const HOLD_KEPT_NOT_OPEN: &str =
    "no committed kept edge is open-ended (each has a scheduled valid_to)";
/// Held: an edge to retract has no committed, open-ended kept edge its
/// readers read.
pub const HOLD_TENANCY: &str =
    "an edge to retract has no committed, open-ended kept edge with the same readers (public, or \
     the same owner and co-owner groups)";
/// Held: an edge to retract keys a live BBA.
pub const HOLD_BBA: &str = "an edge to retract keys a live BBA";
/// Held: an endpoint has no claims row.
pub const HOLD_NO_CLAIM: &str = "an endpoint has no claims row";

/// Why the pair (`keep` the in-force edges later -> earlier, `retract` the
/// in-force edges earlier -> later) must not be touched, before the BBA
/// check; `None` when nothing in the edges themselves stops it (see the
/// module doc).
#[must_use]
pub fn hold_reason(keep: &[PairEdge], retract: &[PairEdge]) -> Option<&'static str> {
    if retract.iter().any(|e| e.valid_to.is_some()) {
        return Some(HOLD_SCHEDULED_RETRACT);
    }
    if !keep.iter().any(|k| k.committed) {
        return Some(HOLD_KEPT_NOT_COMMITTED);
    }
    if !keep.iter().any(|k| k.committed && k.valid_to.is_none()) {
        return Some(HOLD_KEPT_NOT_OPEN);
    }
    if retract.iter().any(|r| {
        !keep.iter().any(|k| {
            k.committed && k.valid_to.is_none() && k.tenancy.readers() == r.tenancy.readers()
        })
    }) {
        return Some(HOLD_TENANCY);
    }
    None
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
    /// Held pairs, by reason.
    pub held_by_reason: BTreeMap<&'static str, u64>,
    /// Factors keyed (`properties.source_edge_id`) on an edge `--apply`
    /// retracts: `--apply` re-keys them to a kept edge (module doc).
    pub factors_keyed_to_retract: u64,
    /// Pairs holding more than one `evidential_support` factor (any frame).
    pub pairs_with_several_factors: u64,
}

const IN_FORCE: &str = "(e.valid_to IS NULL OR e.valid_to > now())";

fn pair_edge(r: &sqlx::postgres::PgRow) -> PairEdge {
    PairEdge {
        id: r.get(0),
        source: r.get(1),
        target: r.get(2),
        relationship: r.get(3),
        valid_to: r.get(4),
        tenancy: EdgeTenancy {
            visibility: r.get(5),
            owner_group_id: r.get(6),
            co_owner_group_id: r.get(7),
        },
        committed: r.get(8),
    }
}

/// The columns [`pair_edge`] reads, in its order.
const PAIR_EDGE_COLUMNS: &str = "e.id, e.source_id, e.target_id, e.relationship::text, \
     e.valid_to, e.visibility::text, e.owner_group_id, e.co_owner_group_id, \
     e.candidate_state = 'committed'";

/// Every in-force claim-to-claim edge of `rel` whose reverse is in force too.
async fn reciprocal_edges(conn: &mut PgConnection, rel: &str) -> anyhow::Result<Vec<PairEdge>> {
    let rows = sqlx::query(&format!(
        "SELECT {PAIR_EDGE_COLUMNS} \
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
    Ok(rows.iter().map(pair_edge).collect())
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
                held: Some(HOLD_NO_CLAIM),
            });
            continue;
        };
        let (later, step) = later_claim(a, b);
        let earlier = if later == lo { hi } else { lo };
        let (keep, retract): (Vec<_>, Vec<_>) = edges.into_iter().partition(|e| e.source == later);
        let held = hold_reason(&keep, &retract);
        decisions.push(Decision {
            later,
            earlier,
            step,
            keep,
            retract,
            held,
        });
    }
    let retract_ids: Vec<Uuid> = decisions
        .iter()
        .flat_map(|d| d.retract.iter().map(|e| e.id))
        .collect();
    let keyed = bba_keyed(conn, &retract_ids).await?;
    for d in &mut decisions {
        if d.held.is_none() && d.retract.iter().any(|e| keyed.contains(&e.id)) {
            d.held = Some(HOLD_BBA);
        }
    }
    Ok(decisions)
}

/// The two read-only factor counts of the census (module doc): factors keyed
/// on an edge the run retracts, and pairs holding more than one
/// `evidential_support` factor.
async fn factor_counts(conn: &mut PgConnection, pairs: &[Decision]) -> anyhow::Result<(u64, u64)> {
    let mut keyed = 0i64;
    let mut several = 0i64;
    let todo: Vec<&Decision> = pairs.iter().filter(|d| d.held.is_none()).collect();
    for chunk in todo.chunks(MAX_BATCH) {
        // `properties->>'source_edge_id'` is text (the trigger builds it with
        // `jsonb_build_object`), so compare against the ids' text form.
        let ids: Vec<String> = chunk
            .iter()
            .flat_map(|d| d.retract.iter().map(|e| e.id.to_string()))
            .collect();
        keyed += sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM public.factors f \
              WHERE f.properties->>'source_edge_id' = ANY($1)",
        )
        .bind(&ids)
        .fetch_one(&mut *conn)
        .await?;
    }
    for chunk in pairs.chunks(MAX_BATCH) {
        let a: Vec<Uuid> = chunk.iter().map(|d| d.later).collect();
        let b: Vec<Uuid> = chunk.iter().map(|d| d.earlier).collect();
        several += sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM ( \
               SELECT 1 FROM unnest($1::uuid[], $2::uuid[]) AS p(a, b) \
                 JOIN public.factors f ON f.factor_type = 'evidential_support' \
                  AND (f.variable_ids = ARRAY[p.a, p.b] OR f.variable_ids = ARRAY[p.b, p.a]) \
                GROUP BY p.a, p.b HAVING count(*) > 1) x",
        )
        .bind(&a)
        .bind(&b)
        .fetch_one(&mut *conn)
        .await?;
    }
    Ok((
        u64::try_from(keyed).unwrap_or(0),
        u64::try_from(several).unwrap_or(0),
    ))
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
    let (factors_keyed_to_retract, pairs_with_several_factors) =
        factor_counts(&mut tx, &pairs).await?;
    tx.rollback().await?;
    let mut c = Census {
        factors_keyed_to_retract,
        pairs_with_several_factors,
        ..Census::default()
    };
    for d in &pairs {
        if let Some(why) = d.held {
            c.held += 1;
            *c.held_by_reason.entry(why).or_default() += 1;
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
    for (why, n) in &c.held_by_reason {
        out.push(format!("  held: {n}: {why}"));
    }
    out.push(format!(
        "factors keyed on an edge to retract: {} (--apply re-keys each to a kept edge: the \
         pair's one coupling)",
        c.factors_keyed_to_retract
    ));
    out.push(format!(
        "pairs with more than one evidential_support factor: {}",
        c.pairs_with_several_factors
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
    /// Factors re-keyed from a retracted edge to a kept one.
    pub factors_rekeyed: u64,
    /// Factors on a retracted edge with no edge to re-key them to: left.
    pub factors_left: u64,
    /// Pairs skipped in their batch: an edge out of force or keying a BBA
    /// since the census, or the kept direction no longer in force.
    pub changed_since_census: u64,
    /// Every claim at either end of a retracted edge.
    pub touched_claims: BTreeSet<Uuid>,
    /// A batch that failed (the run stops there; earlier batches stand).
    pub batch_failure: Option<String>,
}

pub(super) struct ManifestWriter {
    file: File,
    path: PathBuf,
}

impl ManifestWriter {
    pub(super) fn create_new(path: &Path, header: &Value) -> anyhow::Result<Self> {
        let file = super::create_private(path).with_context(|| {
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

    pub(super) fn append(&mut self, lines: &[Value]) -> anyhow::Result<()> {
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
/// created. A failed BATCH is not an error: it is reported in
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
    try_lock(conn, &SPEC).await?;
    let result = run_locked(conn, o, session_user, out).await;
    unlock(conn, &SPEC).await;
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
    if !o.apply {
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --confirm-count {} \
             --manifest-out <new file> --reason <text> retracts the edges above.",
            c.to_retract
        )?;
        return Ok(Report {
            census: c,
            ..Report::default()
        });
    }
    apply_census(conn, o, &c, session_user, out).await
}

/// Retract the edges census `c` decided (`o.apply` set, `o` validated). Each
/// pair is checked again in its batch, so a census older than the database
/// retracts only what still holds. Takes the advisory lock [`LOCK_NAME`]
/// itself (session advisory locks nest, so under [`run`], which holds it
/// from before the census, this only deepens it).
///
/// # Errors
/// The lock is held by another session; `--confirm-count` differs from
/// `c.to_retract`; the manifest cannot be created. A failed batch is
/// reported in [`Report::batch_failure`].
pub async fn apply_census(
    conn: &mut PgConnection,
    o: &Options,
    c: &Census,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    try_lock(conn, &SPEC).await?;
    let result = apply_census_locked(conn, o, c, session_user, out).await;
    unlock(conn, &SPEC).await;
    result
}

async fn apply_census_locked(
    conn: &mut PgConnection,
    o: &Options,
    c: &Census,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut report = Report {
        census: c.clone(),
        ..Report::default()
    };
    let confirm = o
        .confirm_count
        .ok_or_else(|| anyhow!("--apply needs --confirm-count"))?;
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
        .ok_or_else(|| anyhow!("--apply needs --manifest-out"))?;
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
        let PendingBatch {
            tx,
            lines,
            skipped,
            touched,
            factors_rekeyed,
            factors_left,
        } = match apply_batch(conn, o, batch, chunk, !audited, session_user).await {
            Ok(b) => b,
            Err(e) => {
                report.batch_failure = Some(format!("batch {batch} (rolled back): {e:#}"));
                break;
            }
        };
        // The batch's edge lines are durable BEFORE its commit. A failure
        // here drops `tx`, which rolls the batch back.
        if let Err(e) = manifest.append(&lines) {
            report.batch_failure = Some(format!(
                "batch {batch} (rolled back): writing its manifest lines: {e:#}"
            ));
            break;
        }
        // From the commit on, the batch may stand: its claims are touched
        // whatever the commit's answer, so the recompute list never misses
        // one (an extra id only costs a recompute).
        report.touched_claims.extend(touched);
        if let Err(e) = tx.commit().await {
            report.batch_failure = Some(format!(
                "batch {batch}: the commit failed, so whether it stands is unknown (its \
                 manifest lines are written; a reversal restores only an edge still carrying \
                 the recorded stamp): {e:#}"
            ));
            break;
        }
        audited = true;
        report.batches_committed += 1;
        report.retracted += lines.len() as u64;
        report.changed_since_census += skipped;
        report.factors_rekeyed += factors_rekeyed;
        report.factors_left += factors_left;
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
        "APPLIED: {} edge(s) retracted in {} committed batch(es); {} pair(s) changed since \
         the census (skipped); manifest {}",
        report.retracted,
        report.batches_committed,
        report.changed_since_census,
        path.display()
    )?;
    writeln!(
        out,
        "factors re-keyed to a kept edge: {}; left on a retracted edge (no edge of the pair \
         couples): {}",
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

pub(super) fn write_claims(path: &Path, claims: &BTreeSet<Uuid>) -> anyhow::Result<()> {
    let mut f =
        super::create_private(path).with_context(|| format!("creating {}", path.display()))?;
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
    factors_rekeyed: u64,
    factors_left: u64,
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
    let (mut factors_rekeyed, mut factors_left) = (0u64, 0u64);
    for d in pairs {
        // Checked again inside the batch, on the rows locked: the census
        // snapshot is older than this transaction. An edge counts only while
        // it is in force and still runs between the census's endpoints with
        // the census's relationship; the holds are re-read on the fresh rows.
        let all: Vec<Uuid> = d.keep.iter().chain(&d.retract).map(|e| e.id).collect();
        let fresh: HashMap<Uuid, PairEdge> = sqlx::query(&format!(
            "SELECT {PAIR_EDGE_COLUMNS} FROM public.edges e \
              WHERE e.id = ANY($1) AND {IN_FORCE} FOR UPDATE"
        ))
        .bind(&all)
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| {
            let e = pair_edge(r);
            (e.id, e)
        })
        .collect();
        let still = |e: &PairEdge| -> Option<PairEdge> {
            fresh
                .get(&e.id)
                .filter(|f| {
                    f.source == e.source && f.target == e.target && f.relationship == e.relationship
                })
                .cloned()
        };
        let fresh_retract: Vec<PairEdge> = d.retract.iter().filter_map(still).collect();
        let fresh_keep: Vec<PairEdge> = d.keep.iter().filter_map(still).collect();
        let retract_ids: Vec<Uuid> = d.retract.iter().map(|e| e.id).collect();
        let unchanged = fresh_retract.len() == d.retract.len()
            && hold_reason(&fresh_keep, &fresh_retract).is_none()
            && bba_keyed(&mut tx, &retract_ids).await?.is_empty();
        if !unchanged {
            skipped += 1;
            continue;
        }
        let first_line = lines.len();
        for e in &d.retract {
            if !EdgeRepository::retract_by_id(&mut tx, e.id)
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
        // Every edge of the pair to retract is out of force now, so a factor
        // keyed on one can only go to an edge that stays.
        let (rekeys, left) = rekey_factors(&mut tx, &retract_ids).await?;
        factors_left += left;
        for (from_edge, k) in rekeys {
            let line = lines[first_line..]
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
            factors_rekeyed += 1;
        }
        touched.push(d.later);
        touched.push(d.earlier);
    }
    Ok(PendingBatch {
        tx,
        lines,
        skipped,
        touched,
        factors_rekeyed,
        factors_left,
    })
}

/// Re-key the factors keyed on the edges `retracted` (out of force already)
/// to an in-force edge of their slot: `(old edge, re-key)` each, and how many
/// had none to go to.
pub(super) async fn rekey_factors(
    conn: &mut PgConnection,
    retracted: &[Uuid],
) -> anyhow::Result<(Vec<(Uuid, factor_rekey::Rekey)>, u64)> {
    let stranded = factor_rekey::stranded_by(&mut *conn, retracted).await?;
    let targets: Vec<(Uuid, Uuid)> = stranded
        .iter()
        .filter_map(|(f, _, to)| to.map(|to| (*f, to)))
        .collect();
    let mut plan = factor_rekey::plan(&mut *conn, &targets).await?;
    let (from, to): (Vec<String>, Vec<String>) = plan
        .values()
        .map(|k| (k.before.clone(), k.after.clone()))
        .unzip();
    let done = factor_rekey::swap(&mut *conn, &from, &to).await?;
    if done.len() != plan.len() {
        bail!(
            "{} of {} locked factor(s) did not re-key",
            plan.len() - done.len(),
            plan.len()
        );
    }
    let left = (stranded.len() - done.len()) as u64;
    let rekeys = stranded
        .into_iter()
        .filter_map(|(f, from_edge, _)| plan.remove(&f).map(|k| (from_edge, k)))
        .collect();
    Ok((rekeys, left))
}

/// One manifest edge line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EdgeLine {
    edge: Uuid,
    source: Uuid,
    target: Uuid,
    relationship: String,
    retracted_at: DateTime<Utc>,
    /// Read under [`Spec::names_kept_edge`].
    kept: Option<Uuid>,
    /// `(row before, row after)` of each factor re-keyed off this edge; empty
    /// in a manifest written before the re-key.
    rekeyed: Vec<(String, String)>,
}

fn read_manifest(path: &Path, spec: &Spec) -> anyhow::Result<Vec<EdgeLine>> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    if header.get("manifest").and_then(Value::as_str) != Some(spec.operation) {
        bail!(
            "{} is not a {} manifest; nothing was done",
            path.display(),
            spec.operation
        );
    }
    if header.get("version").and_then(Value::as_i64) != Some(spec.version) {
        bail!(
            "{} is not a version {} manifest; nothing was done",
            path.display(),
            spec.version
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
            kept: spec
                .names_kept_edge
                .then(|| id("kept_edge_id"))
                .transpose()?,
            rekeyed: v
                .get("rekeyed_factors")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|f| {
                    let row = |k: &str| {
                        f.get(k)
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .ok_or_else(|| anyhow!("a rekeyed factor without {k}: {line}"))
                    };
                    Ok((row("row")?, row("rekeyed_row")?))
                })
                .collect::<anyhow::Result<_>>()?,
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
    /// Recorded edges whose kept edge was withdrawn or deleted since the run:
    /// left retracted, so the reversal does not state a withdrawn fact again.
    pub held_kept_withdrawn: u64,
    /// Restored edges with an end on a claim that is no longer current.
    pub on_retired_claim: u64,
    /// Factors put back on the restored edge they were keyed on.
    pub factors_restored: u64,
    /// Factors of a restored edge deleted since the run: inserted again.
    pub factors_reinserted: u64,
    /// Factors of a restored edge deleted since the run and not inserted
    /// again: their slot is held, their frame is deleted, or the edge couples
    /// nothing now.
    pub factors_gone: u64,
    /// Factors of a restored edge whose row changed since the run: left.
    pub factors_changed: u64,
    pub touched_claims: BTreeSet<Uuid>,
}

impl ReverseReport {
    /// 3 when a recorded edge, or a factor of a restored one, was not put back,
    /// else 0.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.not_matched
            + self.changed_since
            + self.held_duplicate
            + self.held_kept_withdrawn
            + self.factors_gone
            + self.factors_changed
            > 0
        {
            3
        } else {
            0
        }
    }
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

/// [`reverse`] for the verb `spec` names.
///
/// # Errors
/// As [`reverse`].
pub(super) async fn reverse_with(
    conn: &mut PgConnection,
    spec: &Spec,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    if !apply {
        return reverse_locked(conn, spec, manifest, apply, lock_timeout, session_user, out).await;
    }
    try_lock(conn, spec).await?;
    let result = reverse_locked(conn, spec, manifest, apply, lock_timeout, session_user, out).await;
    unlock(conn, spec).await;
    result
}

/// A 23505: `DbError`'s conversion classifies every unique violation on
/// `edges` as `DuplicateKey` (the constraints it names otherwise are the
/// `shifted_to` and `alternative_of` pair indexes, which no relationship this
/// verb takes can hit).
const fn is_unique_violation(e: &epigraph_db::DbError) -> bool {
    matches!(e, epigraph_db::DbError::DuplicateKey { .. })
}

/// Whether edge `id` is in force, its row locked against a retirement.
async fn in_force_locked(conn: &mut PgConnection, id: Uuid) -> anyhow::Result<bool> {
    let live: Option<bool> = sqlx::query_scalar(
        "SELECT valid_to IS NULL OR valid_to > now() FROM public.edges WHERE id = $1 FOR SHARE",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(live.unwrap_or(false))
}

/// The printed line for a restored `edge` with an end on a claim that is no
/// longer current, naming where its `kept` edge is now; `None` for any other.
async fn on_retired_claim(
    conn: &mut PgConnection,
    edge: Uuid,
    kept: Uuid,
) -> anyhow::Result<Option<String>> {
    let retired: Vec<Uuid> = sqlx::query_scalar(
        "SELECT c.id FROM public.edges e JOIN public.claims c \
             ON (e.source_type = 'claim' AND c.id = e.source_id) \
             OR (e.target_type = 'claim' AND c.id = e.target_id) \
          WHERE e.id = $1 AND NOT COALESCE(c.is_current, true) ORDER BY c.id",
    )
    .bind(edge)
    .fetch_all(&mut *conn)
    .await?;
    if retired.is_empty() {
        return Ok(None);
    }
    let (source, target): (Uuid, Uuid) =
        sqlx::query_as("SELECT source_id, target_id FROM public.edges WHERE id = $1")
            .bind(kept)
            .fetch_one(&mut *conn)
            .await?;
    let ids: Vec<String> = retired.iter().map(Uuid::to_string).collect();
    Ok(Some(format!(
        "restored {edge} on a claim that is no longer current ({}); its kept edge {kept} is now \
         {source} -> {target}",
        ids.join(", ")
    )))
}

async fn reverse_locked(
    conn: &mut PgConnection,
    spec: &Spec,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let lines = read_manifest(manifest, spec)?;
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
            let row: Option<(Uuid, Uuid, String, bool, bool)> = sqlx::query_as(
                "SELECT source_id, target_id, relationship::text, \
                        source_type = 'claim' AND target_type = 'claim', \
                        COALESCE(valid_to = $2, false) \
                   FROM public.edges WHERE id = $1 FOR UPDATE",
            )
            .bind(l.edge)
            .bind(l.retracted_at)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((claims, stamped)) = row.and_then(|(source, target, rel, claims, stamped)| {
                ((source, target) == (l.source, l.target) && rel == l.relationship)
                    .then_some((claims, stamped))
            }) else {
                r.not_matched += 1;
                continue;
            };
            if let Some(kept) = l.kept.filter(|_| stamped) {
                if !in_force_locked(&mut tx, kept).await? {
                    writeln!(
                        out,
                        "HELD {}: its kept edge {kept} was withdrawn or deleted since the run; \
                         restoring it would state that fact again",
                        l.edge
                    )?;
                    r.held_kept_withdrawn += 1;
                    continue;
                }
            }
            let mut sp = tx.begin().await?;
            match EdgeRepository::unretract_at_stamp_conn(&mut sp, l.edge, l.retracted_at).await {
                Ok(true) => {
                    let back = factor_rekey::put_back(&mut sp, l.edge, &l.rekeyed).await?;
                    sp.commit().await?;
                    r.factors_restored += back.restored;
                    r.factors_reinserted += back.reinserted;
                    r.factors_gone += back.gone;
                    r.factors_changed += back.changed;
                    restored_here += 1;
                    if let Some(kept) = l.kept {
                        if let Some(line) = on_retired_claim(&mut tx, l.edge, kept).await? {
                            writeln!(out, "{line}")?;
                            r.on_retired_claim += 1;
                        }
                    }
                    if claims {
                        r.touched_claims.insert(l.source);
                        r.touched_claims.insert(l.target);
                    }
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
            if (spec.audit_each_batch || !audited) && restored_here > 0 {
                sqlx::query(
                    "INSERT INTO public.security_events (event_type, agent_id, success, details) \
                     VALUES ($1, NULL, true, $2)",
                )
                .bind(spec.event_reverse)
                .bind(json!({
                    "manifest": manifest.display().to_string(),
                    "session_user": session_user,
                    "restored": restored_here,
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
    if spec.names_kept_edge {
        writeln!(
            out,
            "held (the kept edge was withdrawn since the run): {}; restored on a claim that is \
             no longer current: {}",
            r.held_kept_withdrawn, r.on_retired_claim
        )?;
    }
    writeln!(
        out,
        "factors put back on their restored edge: {}; deleted since the run and inserted again: \
         {}; deleted since the run, not inserted (slot held, frame deleted, or an endpoint no longer \
         couples): \
         {}; changed since the run (left alone): {}",
        r.factors_restored, r.factors_reinserted, r.factors_gone, r.factors_changed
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

    fn edge(id: u128, valid_to: Option<i64>, visibility: &str, group: u128) -> PairEdge {
        PairEdge {
            id: Uuid::from_u128(id),
            source: Uuid::from_u128(1000),
            target: Uuid::from_u128(1001),
            relationship: "corroborates".into(),
            valid_to: valid_to.map(|s| Utc.timestamp_opt(s, 0).unwrap()),
            tenancy: EdgeTenancy {
                visibility: visibility.into(),
                owner_group_id: Uuid::from_u128(group),
                co_owner_group_id: None,
            },
            committed: true,
        }
    }

    #[test]
    fn a_pair_is_held_for_a_scheduled_close_or_a_tenancy_the_kept_edge_lacks() {
        let open_pub = edge(1, None, "public", 0);
        assert_eq!(
            hold_reason(
                std::slice::from_ref(&open_pub),
                &[edge(2, None, "public", 0)]
            ),
            None
        );
        assert_eq!(
            hold_reason(
                std::slice::from_ref(&open_pub),
                &[edge(2, Some(4_000_000_000), "public", 0)]
            ),
            Some(HOLD_SCHEDULED_RETRACT)
        );
        assert_eq!(
            hold_reason(
                &[edge(1, Some(4_000_000_000), "public", 0)],
                &[edge(2, None, "public", 0)]
            ),
            Some(HOLD_KEPT_NOT_OPEN)
        );
        // The kept edge is private to a group, the retracted one public.
        assert_eq!(
            hold_reason(&[edge(1, None, "group", 7)], &[edge(2, None, "public", 0)]),
            Some(HOLD_TENANCY)
        );
        // Two public edges of different owner groups have the same readers.
        assert_eq!(
            hold_reason(&[edge(1, None, "public", 5)], &[edge(2, None, "public", 6)]),
            None
        );
        // A co-owner on one side only is a different readership.
        let mut co = edge(2, None, "group", 7);
        co.tenancy.co_owner_group_id = Some(Uuid::from_u128(9));
        assert_eq!(
            hold_reason(&[edge(1, None, "group", 7)], &[co.clone()]),
            Some(HOLD_TENANCY)
        );
        let mut co_kept = edge(1, None, "group", 9);
        co_kept.tenancy.co_owner_group_id = Some(Uuid::from_u128(7));
        assert_eq!(hold_reason(&[co_kept], &[co]), None, "the same two groups");
        // Nor does a kept edge that is not committed, alone or beside a
        // committed one with other readers.
        let mut candidate = open_pub.clone();
        candidate.committed = false;
        assert_eq!(
            hold_reason(
                std::slice::from_ref(&candidate),
                &[edge(2, None, "public", 0)]
            ),
            Some(HOLD_KEPT_NOT_COMMITTED)
        );
        assert_eq!(
            hold_reason(
                &[candidate.clone(), edge(3, None, "group", 7)],
                &[edge(2, None, "public", 0)]
            ),
            Some(HOLD_TENANCY)
        );
        assert_eq!(
            hold_reason(
                &[candidate, edge(3, Some(4_000_000_000), "public", 0)],
                &[edge(2, None, "public", 0)]
            ),
            Some(HOLD_KEPT_NOT_OPEN)
        );
        // A matching kept edge that closes later does not count.
        assert_eq!(
            hold_reason(
                &[
                    edge(1, None, "group", 7),
                    edge(3, Some(4_000_000_000), "public", 0)
                ],
                &[edge(2, None, "public", 0)]
            ),
            Some(HOLD_TENANCY)
        );
        assert_eq!(
            hold_reason(
                &[edge(1, None, "group", 7), open_pub],
                &[edge(2, None, "public", 0), edge(4, None, "group", 7)]
            ),
            None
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
