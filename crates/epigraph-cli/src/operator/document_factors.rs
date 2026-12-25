//! `wire-document-factors`: find the claim-to-claim belief edges a document
//! ingest wrote but gave no edge factor, say what giving each one its factor
//! would do, and (with `--apply`, [`super::document_factors_apply`]) do it.
//!
//! # Why
//!
//! An ingest used to wire a paper's claim-to-claim edges before all of the
//! paper's atoms held a belief, so an edge out of a claim with no belief yet
//! stored nothing. A first ingest now wires every edge, and a re-ingest adds
//! the factors an older one missed (`epigraph_service::ingest`'s document
//! walk). This verb does for papers nobody will ingest again what that
//! re-ingest would, except for an atom without its own belief row, which it
//! leaves (below).
//!
//! # What is selected
//!
//! An edge between two claims, of a relationship that carries belief
//! (`restriction_kind_with_profile`, the wire's own test), both of whose ends
//! ONE paper asserts, with no `mass_functions` row on its slot (a retracted
//! row counts as one: an edge whose factor was withdrawn is not wired again).
//! Unlike a census in plain SQL, an edge whose source has no belief YET is
//! selected too, because an earlier edge of the run may give it one.
//!
//! # Order
//!
//! The order is the ingest's own [`factor_order`] over all belief edges of the
//! selected papers: every edge into a claim before any edge out of it, a cycle
//! as one step whose still-unfed edges are tried again while the step wires
//! something. Within a step the edges go by (paper, `created_at`, edge id).
//! The document's own order inside a cycle is not stored, so a cycle's factors
//! can differ from a fresh ingest's; edges on a cycle are counted.
//!
//! # Whose factor it is
//!
//! A factor is signed by the agent that ingested the document, never by the
//! operator. (`edges.signer_id` is no help: it names the key of the server
//! that ran the ingest.) The agent is PROVEN per edge, from what the ingest
//! writes in the edge's own transaction ([`Traces::ingester`]):
//!
//! * an ingest from before edges were attested gave all its rows one
//!   `created_at`, so a marker, a `paper_ingest_records` row or a stamp of
//!   exactly the edge's instant names the agent;
//! * a later ingest writes its edges in the order `paper -asserts-> claim`, the
//!   document's relationships, `paper -processed_by-> agent`. An edge written
//!   after both its ends were asserted by an agent's ingest (the ingest
//!   marker's `by`), and no later than that agent's first stamp after that,
//!   was written while the ingest was open. That alone does not say who wrote
//!   it, so the edge's recorded writer (`edges.writer_group_id`, which the
//!   database sets from the writing session) must also be the agent's own
//!   personal group, and one no other agent's writes are recorded under. An
//!   operator's group is recorded for every agent of that operator, and for the
//!   operator itself, so it says whose agent wrote the edge but not which one
//!   (`ingest_writer_shared`). The maintenance step
//!   `epigraph_reown_legacy_edges_to_signer` rewrites that column from the
//!   edge's signing key, so on an edge older than its last run the column
//!   cannot be that second proof. It can still speak against an agent the
//!   edge's instant names. The plan counts its factors by what it says.
//!
//! An edge whose recorded writer is not the agent's is never the agent's,
//! whatever its time. An edge neither rule gives an agent, or that two agents
//! fit, is held. So is one of a second ingest at a pipeline version already
//! stamped: it writes no new stamp, and nothing tells its edges from ones
//! linked by hand. The report names the one agent every trace of the paper
//! names (`likely_agent`), if there is one, for a decision by hand.
//!
//! # What is held
//!
//! See [`Hold`]. An edge behind one that is held for a reason a later decision
//! could lift is held too (`behind_held`): a factor is a snapshot of its
//! source's belief and is never taken again, so wiring it now would freeze a
//! belief that lacks the held edge.
//!
//! An ingest gives each atom a belief row of its own before it wires an edge,
//! and a re-ingest adds the row where it is missing. The row is made from the
//! document's extraction (its evidence type and labeled axis are stored
//! nowhere else), so this verb cannot store the same one. It leaves every edge
//! into or out of such an atom (`atom_without_own_row`), and those behind it:
//! so each belief it moves is the one a fresh ingest gives. Ingesting the
//! document again, as the atom's author, stores the row and then those factors.
//! Which claims are atoms is read from the level an ingest records on a claim.
//! A claim without a row of its own whose level is missing or is none an ingest
//! writes is left in the same way (`claim_level_unknown`).
//!
//! # The prediction is exact, or absent
//!
//! The dry run computes each factor with the functions the wire uses
//! ([`build_edge_bba`]) and folds it with the target's stored rows through the
//! recompute's own fold ([`preview_claim_belief_with_prospective`]), carrying
//! each predicted belief on to the edges behind it. Where a wire would do
//! something this cannot state (a hypothesis target, whose evidence is filed
//! on another frame; a target assigned another hypothesis; no `binary_truth`
//! frame) the edge is held as `not_predicted`, so no figure is an estimate.
//! Values agree with the applied run's to [`TOLERANCE`] (rows stored at one
//! instant have no defined fold order).
//!
//! # Read-only
//!
//! The dry run is one `REPEATABLE READ, READ ONLY` transaction that is rolled
//! back; it takes no lock and creates no temporary table, so it runs in a
//! session with `default_transaction_read_only = on`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use epigraph_db::repos::derivation_scope::DerivationScopeRepository;
use epigraph_db::repos::ingest_written::{ingest_written_by_sql, ingest_written_edge_sql};
use epigraph_db::repos::mass_function::IS_COMPOUND_DEFINER_CALL;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, FrameRepository, MassFunctionRow};
use epigraph_engine::belief_modes::{self, BeliefModes};
use epigraph_engine::belief_profile::BeliefProfile;
use epigraph_engine::calibration::{CalibrationConfig, CalibrationSource};
use epigraph_engine::edge_factor::{
    build_edge_bba, edge_intra_locality_factor, edge_source_is_intra, find_binary_frame,
    preview_claim_belief_with_prospective, EdgeBbaBuild,
};
use epigraph_engine::sheaf::{restriction_kind_with_profile, RestrictionKind, RestrictionProfile};
use epigraph_service::ingest::factor_order;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::belief_mode_check::{check_build_writes_fold, fetch_server_modes, resolve_api_base};

/// The report's and the manifest's `operation`.
pub const OPERATION: &str = "wire-document-factors";
/// The report and manifest format version.
pub const VERSION: i64 = 1;
/// How far a predicted and a written belief may differ and still be the same
/// number (see the module doc).
pub const TOLERANCE: f64 = 1e-9;
/// How many of the largest belief changes the summary prints.
const LARGEST_PRINTED: usize = 20;
/// Upper bounds of the change buckets, by the largest change of belief,
/// plausibility or pignistic probability.
const BUCKETS: [f64; 5] = [0.001, 0.01, 0.05, 0.1, 0.25];

/// Why an edge without a factor is left without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Hold {
    /// The edge has ended (`valid_to`).
    EndedEdge,
    /// The edge or its source is a candidate or was rejected.
    Candidate,
    /// The edge is marked `moves_belief: false`.
    BeliefNeutral,
    /// One of its claims is no longer current.
    RetiredEnd,
    /// No single ingesting agent is proven for the edge, so nobody can sign
    /// its factor.
    IngestAgentUnproven,
    /// Written while one agent's ingest was open, by a writer that is recorded
    /// as another.
    IngestWriterDiffers,
    /// Written while one agent's ingest was open; the edge records no writer,
    /// or one a later maintenance step may have written.
    IngestWriterUnrecorded,
    /// Written while one agent's ingest was open; the edge records a group that
    /// several agents write under (an operator's), so not which of them.
    IngestWriterShared,
    /// Written before one agent's stamp, after `asserts` rows that name no
    /// ingest.
    IngestUnmarked,
    /// The ingesting agent may not read the source claim today.
    SourceNotReadable,
    /// The ingesting agent may not write in the target claim's group today.
    TargetNotWritable,
    /// One of its claims is an atom without a belief row of its own, which an
    /// ingest stores first and only an ingest can (module doc).
    AtomWithoutOwnRow,
    /// One of its claims has no belief row of its own and records no level an
    /// ingest writes, so nothing says whether it is such an atom.
    ClaimLevelUnknown,
    /// Its exact effect cannot be computed without writing it (module doc).
    NotPredicted,
    /// Its source waits for an edge held for a reason a later decision could
    /// lift ([`Hold::holds_downstream`]).
    BehindHeld,
    /// The source holds no belief, and nothing in this run gives it one.
    SourceWithoutBelief,
    /// The source's belief says nothing through this relationship: a wire
    /// stores nothing.
    Vacuous,
}

impl Hold {
    /// Whether the edges out of this edge's target wait with it.
    const fn holds_downstream(self) -> bool {
        matches!(
            self,
            Self::IngestAgentUnproven
                | Self::IngestWriterDiffers
                | Self::IngestWriterUnrecorded
                | Self::IngestWriterShared
                | Self::IngestUnmarked
                | Self::SourceNotReadable
                | Self::TargetNotWritable
                | Self::AtomWithoutOwnRow
                | Self::ClaimLevelUnknown
                | Self::NotPredicted
                | Self::BehindHeld
        )
    }

    /// The reason's name, as in the report.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::EndedEdge => "ended_edge",
            Self::Candidate => "candidate",
            Self::BeliefNeutral => "belief_neutral",
            Self::RetiredEnd => "retired_end",
            Self::IngestAgentUnproven => "ingest_agent_unproven",
            Self::IngestWriterDiffers => "ingest_writer_differs",
            Self::IngestWriterUnrecorded => "ingest_writer_unrecorded",
            Self::IngestWriterShared => "ingest_writer_shared",
            Self::IngestUnmarked => "ingest_unmarked",
            Self::SourceNotReadable => "source_not_readable",
            Self::TargetNotWritable => "target_not_writable",
            Self::AtomWithoutOwnRow => "atom_without_own_row",
            Self::ClaimLevelUnknown => "claim_level_unknown",
            Self::NotPredicted => "not_predicted",
            Self::BehindHeld => "behind_held",
            Self::SourceWithoutBelief => "source_without_belief",
            Self::Vacuous => "vacuous",
        }
    }
}

/// Which trace proved the ingesting agent (strongest first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Proof {
    /// The ingest-written marker's `by` (with that agent's stamp and the
    /// edge's recorded writer, or at the edge's own instant).
    Marker,
    /// The `paper_ingest_records` row.
    IngestRecord,
    /// The pipeline's `processed_by` stamp, at the edge's own instant.
    ProcessedBy,
}

impl Proof {
    const fn label(self) -> &'static str {
        match self {
            Self::Marker => "marker",
            Self::IngestRecord => "ingest_record",
            Self::ProcessedBy => "processed_by",
        }
    }
}

/// The part of a claim's cached belief this verb predicts and compares.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Cache {
    pub belief: Option<f64>,
    pub plausibility: Option<f64>,
    pub pignistic_prob: Option<f64>,
    pub open_world_mass: Option<f64>,
    pub belief_frame_id: Option<Uuid>,
}

impl Cache {
    /// The largest change of belief, plausibility or pignistic probability
    /// between the two; `None` when one side has a value the other lacks.
    #[must_use]
    pub fn distance(&self, other: &Self) -> Option<f64> {
        [
            (self.belief, other.belief),
            (self.plausibility, other.plausibility),
            (self.pignistic_prob, other.pignistic_prob),
        ]
        .into_iter()
        .try_fold(0.0_f64, |most, pair| match pair {
            (Some(a), Some(b)) => Some(most.max((a - b).abs())),
            (None, None) => Some(most),
            _ => None,
        })
    }

    /// The same belief on the same frame, to [`TOLERANCE`].
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        self.belief_frame_id == other.belief_frame_id
            && self.distance(other).is_some_and(|d| d <= TOLERANCE)
    }
}

/// One claim-to-claim belief edge inside a paper.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocEdge {
    pub id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
    pub created_at: DateTime<Utc>,
    /// The group of the session that wrote it, where one is recorded.
    writer_group_id: Option<Uuid>,
    /// Older than the last maintenance step that writes `writer_group_id`, so
    /// that a match with an agent does not show the agent wrote it.
    writer_may_be_rewritten: bool,
    ended: bool,
    committed: bool,
    neutral: bool,
    has_factor: bool,
    /// The papers that assert both ends, by id.
    papers: Vec<Uuid>,
}

/// What the plan reads of a claim.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ClaimRow {
    id: Uuid,
    current: bool,
    committed: bool,
    public: bool,
    owner_group_id: Uuid,
    compound: bool,
    /// The level an ingest recorded on it, as text.
    level: Option<String>,
    /// It holds a belief row of its own, as a re-ingest asks it: a retracted
    /// row counts as one.
    own_row: bool,
    belief: Option<f64>,
    plausibility: Option<f64>,
    pignistic_prob: Option<f64>,
    open_world_mass: Option<f64>,
    belief_frame_id: Option<Uuid>,
}

impl ClaimRow {
    /// Why its edges wait for a belief row of its own, if they do. An ingest
    /// gives an atom (level 3) one, and a thesis, section or paragraph (0 to 2)
    /// none. An atom that an ingest found already written by another tool
    /// records no level.
    fn awaits_own_row(&self) -> Option<Hold> {
        if self.own_row {
            return None;
        }
        match self.level.as_deref() {
            Some("0" | "1" | "2") => None,
            Some("3") => Some(Hold::AtomWithoutOwnRow),
            _ => Some(Hold::ClaimLevelUnknown),
        }
    }

    const fn cache(&self) -> Cache {
        Cache {
            belief: self.belief,
            plausibility: self.plausibility,
            pignistic_prob: self.pignistic_prob,
            open_world_mass: self.open_world_mass,
            belief_frame_id: self.belief_frame_id,
        }
    }
}

/// One factor the applied run stores, in the order it stores them.
#[derive(Debug, Clone)]
pub struct PlannedWire {
    pub edge: DocEdge,
    pub paper: Uuid,
    /// The ingesting agent, who signs the factor.
    pub signer: Uuid,
    pub proof: Proof,
    pub writer: Writer,
    /// The target's owner group.
    pub owner_group: Uuid,
    /// Source and target belong to different groups.
    pub cross_group: bool,
    /// The edge lies on a cycle.
    pub on_cycle: bool,
    /// The source had no belief before the run.
    pub source_gains_belief: bool,
    /// The row it stores.
    pub row: PlannedRow,
    /// The target's cache once this factor is stored. A factor that does not
    /// enter the cached belief leaves it as it was, whatever its row says.
    pub cache_after: Cache,
}

/// What a factor's `mass_functions` row says.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PlannedRow {
    pub masses: Value,
    pub source_strength: Option<f64>,
    pub evidence_type: Option<String>,
    pub locality_tag: String,
}

impl PlannedRow {
    /// The masses by focal element, in order.
    fn by_element(&self) -> BTreeMap<&str, Option<f64>> {
        self.masses
            .as_object()
            .into_iter()
            .flatten()
            .map(|(element, mass)| (element.as_str(), mass.as_f64()))
            .collect()
    }

    /// The same evidence, to [`TOLERANCE`].
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        let close = |a: Option<f64>, b: Option<f64>| match (a, b) {
            (Some(a), Some(b)) => (a - b).abs() <= TOLERANCE,
            _ => false,
        };
        let (mine, others) = (self.by_element(), other.by_element());
        mine.len() == others.len()
            && mine
                .iter()
                .all(|(element, &mass)| others.get(element).is_some_and(|&m| close(mass, m)))
            && close(self.source_strength, other.source_strength)
            && self.evidence_type == other.evidence_type
            && self.locality_tag == other.locality_tag
    }
}

/// A claim whose cached belief the run changes.
#[derive(Debug, Clone, Serialize)]
pub struct MovedClaim {
    pub claim: Uuid,
    pub owner_group: Uuid,
    /// The largest change of belief, plausibility or pignistic probability;
    /// `None` for a claim that had no belief.
    pub change: Option<f64>,
    pub before: Cache,
    pub after: Cache,
}

/// Counts of what the run does not touch but a reader should know of.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Reach {
    /// Moved claims another paper asserts too.
    pub moved_claims_in_other_papers: i64,
    /// Existing factors taken from a claim this run moves: they keep the
    /// belief they were taken from.
    pub existing_factors_from_moved_claims: i64,
    /// The claims those factors sit on.
    pub claims_holding_them: i64,
    /// Compound claims directly above a moved claim: their belief is computed
    /// from their parts when it is read, so it moves with them.
    pub compounds_above_moved_claims: i64,
    /// Claims of this run whose own atom row carries its confidence without
    /// the methodology weight, as an older repair stored it.
    pub atoms_with_unweighted_mass: i64,
}

/// An edge the run leaves without a factor.
#[derive(Debug, Clone)]
pub struct Held {
    pub edge: DocEdge,
    pub paper: Uuid,
    pub why: Hold,
    /// The source holds a belief today.
    pub source_believed: bool,
    /// Where the ingesting agent is not proven: the one agent every trace of
    /// its papers names.
    pub likely_agent: Option<Uuid>,
}

/// The plan.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub wires: Vec<PlannedWire>,
    pub held: Vec<Held>,
    pub moved: Vec<MovedClaim>,
    pub reach: Reach,
    /// Factors that are stored but may not enter the target's cache (the
    /// source or the edge is narrower than the target).
    pub outside_cache: u64,
    /// Factors on a compound claim, whose cache is not a fold of its rows.
    pub on_compounds: u64,
}

impl Plan {
    /// The papers the run writes for.
    #[must_use]
    pub fn papers(&self) -> usize {
        self.wires
            .iter()
            .map(|w| w.paper)
            .collect::<HashSet<_>>()
            .len()
    }

    /// The edges a plain query finds: in force, no factor, and a source that
    /// holds a belief already.
    #[must_use]
    pub fn census(&self) -> usize {
        let planned = self.wires.iter().filter(|w| !w.source_gains_belief);
        let left = self
            .held
            .iter()
            .filter(|h| h.source_believed && !h.edge.ended);
        planned.count() + left.count()
    }

    fn held_by_reason(&self) -> BTreeMap<&'static str, u64> {
        count_by(self.held.iter().map(|h| h.why.label()))
    }
}

fn count_by<K: Ord>(keys: impl Iterator<Item = K>) -> BTreeMap<K, u64> {
    let mut out = BTreeMap::new();
    for key in keys {
        *out.entry(key).or_default() += 1;
    }
    out
}

/// The belief modes a plan was computed under. Its beliefs hold for a run under
/// the same ones.
#[derive(Debug, Clone, Serialize)]
pub struct Modes {
    pub this_process: BeliefModes,
    /// Why these are not known to be the API server's, and the build's own.
    pub not_as_the_api: Option<String>,
}

impl Modes {
    /// This process's modes, compared with the API's (`EPIGRAPH_API`).
    pub async fn read(bin: &str) -> Self {
        let ours = belief_modes::current();
        let api = resolve_api_base(
            std::env::var("EPIGRAPH_API").ok(),
            std::env::var("EPIGRAPH_API_URL").ok(),
        );
        // The server itself, not what a proxy variable or a redirect names.
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build();
        let theirs = match http {
            Ok(http) => fetch_server_modes(&http, &api).await,
            Err(e) => Err(e.to_string()),
        };
        let not_as_the_api = match theirs {
            Err(why) => Some(format!("the API's could not be read: {why}")),
            Ok(theirs) => {
                let skew: Vec<String> = ours.skew(&theirs).iter().map(|s| s.to_string()).collect();
                if skew.is_empty() {
                    check_build_writes_fold(bin, ours).err()
                } else {
                    Some(format!("they differ from the API's: {}", skew.join("; ")))
                }
            }
        };
        Self {
            this_process: *ours,
            not_as_the_api,
        }
    }
}

/// The calibration this process weighs and folds with. An API server does not
/// report its own, so nothing here says that they are the same: a run that
/// writes needs the digest of the server's, stated by the operator.
#[derive(Debug, Clone, Serialize)]
pub struct Calibration {
    /// The file `CALIBRATION_PATH` names, or the copy compiled in.
    pub source: String,
    /// SHA-256 of the TOML text, as `sha256sum` gives it for the file.
    pub sha256: String,
}

impl Calibration {
    /// The process's calibration.
    ///
    /// # Errors
    /// `CALIBRATION_PATH` names a file that cannot be loaded: the copy compiled
    /// in would then be used in its place.
    pub fn read() -> anyhow::Result<Self> {
        let source = CalibrationConfig::cached_source();
        if let CalibrationSource::Embedded {
            failed_override: Some((path, why)),
        } = source
        {
            bail!(
                "CALIBRATION_PATH={} cannot be loaded ({why}); nothing was done",
                path.display()
            );
        }
        Ok(Self {
            source: source.to_string(),
            sha256: hex::encode(Sha256::digest(CalibrationConfig::cached_text())),
        })
    }

    /// Refuse a writing run unless `server`, the operator's word for what the
    /// API server runs with, is this calibration's digest.
    ///
    /// # Errors
    /// It is missing or another.
    pub fn confirm(&self, server: Option<&str>) -> anyhow::Result<()> {
        match server {
            None => bail!(
                "--apply needs --confirm-calibration <SHA-256 of the calibration.toml the API \
                 server runs with>: the server does not report it, so it is not checked"
            ),
            Some(server) if server.trim().eq_ignore_ascii_case(&self.sha256) => Ok(()),
            Some(server) => bail!(
                "refusing: --confirm-calibration {server} is not this process's calibration, {} \
                 ({}); nothing was done",
                self.sha256,
                self.source
            ),
        }
    }
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub modes: Modes,
    pub calibration: Calibration,
    /// Under `--apply`, the digest of the API server's calibration.
    pub confirm_calibration: Option<String>,
    pub apply: bool,
    /// Under `--apply`, the approved plan's [`digest`].
    pub confirm_plan: Option<String>,
    /// Where the machine-readable plan goes (a new file).
    pub out: Option<PathBuf>,
    /// Where the applied run records what it wrote (a new file).
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    /// Stop after this many committed batches.
    pub max_batches: Option<usize>,
    pub lock_timeout: String,
    pub statement_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// A dry run without `--out`; `--apply` without the plan's digest, the digest
/// of the server's calibration, a new `--manifest-out` and a `--reason`; a file
/// that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.apply {
        if o.confirm_plan.is_none() {
            bail!("--apply needs --confirm-plan <the approved dry run's `plan digest`>");
        }
        if o.manifest_out.is_none() {
            bail!("--apply needs --manifest-out <a new file>");
        }
        if o.reason.trim().is_empty() {
            bail!("--apply needs --reason <text>");
        }
        if o.max_batches == Some(0) {
            bail!("--max-batches must be at least 1");
        }
        o.calibration.confirm(o.confirm_calibration.as_deref())?;
    } else {
        if o.out.is_none() {
            bail!("a dry run needs --out <a new file> for its machine-readable plan");
        }
        if o.confirm_calibration.is_some()
            || o.confirm_plan.is_some()
            || o.manifest_out.is_some()
            || o.max_batches.is_some()
        {
            bail!(
                "--confirm-calibration, --confirm-plan, --manifest-out and --max-batches go with \
                 --apply; nothing was done"
            );
        }
    }
    for path in [&o.out, &o.manifest_out].into_iter().flatten() {
        if path.exists() {
            bail!("{} exists; a run never overwrites a file", path.display());
        }
    }
    Ok(())
}

/// Read the plan on one read-only snapshot. Writes nothing.
///
/// # Errors
/// A statement fails, or a stored belief cannot be folded.
pub async fn plan(
    conn: &mut PgConnection,
    viewer: &Viewer,
    statement_timeout: &str,
) -> anyhow::Result<Plan> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(statement_timeout)
        .execute(&mut *tx)
        .await?;
    let plan = plan_on(&mut tx, viewer).await?;
    tx.rollback().await?;
    Ok(plan)
}

/// The relationships in use between claims that carry belief, as stored.
async fn belief_relationships(conn: &mut PgConnection) -> anyhow::Result<Vec<String>> {
    let used: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT e.relationship::text FROM public.edges e \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim'",
    )
    .fetch_all(&mut *conn)
    .await?;
    let profile = RestrictionProfile::scientific();
    Ok(used
        .into_iter()
        .filter(|r| {
            !matches!(
                restriction_kind_with_profile(r, &profile),
                RestrictionKind::Neutral
            )
        })
        .collect())
}

/// Every belief edge whose two ends one paper asserts, with or without a
/// factor.
async fn document_edges(
    conn: &mut PgConnection,
    relationships: &[String],
) -> anyhow::Result<Vec<DocEdge>> {
    Ok(sqlx::query_as(
        "SELECT e.id, e.source_id, e.target_id, e.relationship::text AS relationship, \
                e.created_at, \
                e.writer_group_id, \
                e.created_at <= COALESCE( \
                    (SELECT max(r.created_at) FROM public.security_events r \
                      WHERE r.event_type = 'edges.legacy_signer_reown'), \
                    '-infinity'::timestamptz) AS writer_may_be_rewritten, \
                COALESCE(e.valid_to <= now(), false) AS ended, \
                e.candidate_state = 'committed' AS committed, \
                COALESCE(e.properties->>'moves_belief' = 'false', false) AS neutral, \
                EXISTS (SELECT 1 FROM public.mass_functions mf \
                         WHERE mf.slot_kind = 'edge' AND mf.slot_id = e.id) AS has_factor, \
                p.papers \
           FROM public.edges e \
          CROSS JOIN LATERAL ( \
                SELECT array_agg(DISTINCT a.source_id ORDER BY a.source_id) AS papers \
                  FROM public.edges a \
                  JOIN public.edges b ON b.source_id = a.source_id \
                   AND b.source_type = 'paper' AND b.target_type = 'claim' \
                   AND b.relationship = 'asserts' AND b.target_id = e.target_id \
                 WHERE a.source_type = 'paper' AND a.target_type = 'claim' \
                   AND a.relationship = 'asserts' AND a.target_id = e.source_id) p \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
            AND e.relationship::text = ANY($1) AND p.papers IS NOT NULL \
          ORDER BY e.created_at, e.id",
    )
    .bind(relationships)
    .fetch_all(&mut *conn)
    .await?)
}

/// The times one claim was asserted, each with the ingest its row names.
type Asserts = Vec<(DateTime<Utc>, Option<Uuid>)>;

/// The writer an edge records, as seen from the agent that signs its factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Writer {
    /// The agent's own personal group.
    OwnGroup,
    /// Its operator's personal group, which other agents write under too: the
    /// agent is proven by the edge's exact instant.
    OperatorGroup,
    /// None: the agent is proven by the edge's exact instant alone.
    Unrecorded,
}

impl Writer {
    const fn label(self) -> &'static str {
        match self {
            Self::OwnGroup => "own_group",
            Self::OperatorGroup => "operator_group",
            Self::Unrecorded => "unrecorded",
        }
    }
}

/// What the ingests of the selected papers left behind.
#[derive(Default)]
struct Traces {
    /// The agents a trace of one instant names, each with the strongest.
    instants: HashMap<(Uuid, DateTime<Utc>), BTreeMap<Uuid, Proof>>,
    /// When (paper, claim) was asserted, and by whose ingest if marked.
    asserted: HashMap<(Uuid, Uuid), Asserts>,
    /// The paper's `processed_by` stamps, oldest first.
    stamps: HashMap<Uuid, Vec<(DateTime<Utc>, Uuid)>>,
    /// Every agent a trace of the paper names, at any time.
    named: HashMap<Uuid, BTreeSet<Uuid>>,
    /// The groups a named agent's own writes are recorded under, and whose
    /// they are.
    homes: HashMap<Uuid, HashMap<Uuid, Writer>>,
    /// The named agents whose own group other agents' writes are recorded
    /// under too, because they act for it.
    operators: HashSet<Uuid>,
}

impl Traces {
    /// Whom the edge's recorded writer is to `agent`; `None` for someone else.
    fn writer(&self, edge: &DocEdge, agent: Uuid) -> Option<Writer> {
        match edge.writer_group_id {
            None => Some(Writer::Unrecorded),
            Some(group) => self.homes.get(&agent)?.get(&group).copied(),
        }
    }

    /// The latest moment by which an ingest had asserted both ends of `edge`,
    /// before writing it, reading the `asserts` rows whose marker `counts`.
    fn ends_asserted(
        &self,
        paper: Uuid,
        edge: &DocEdge,
        counts: impl Fn(Option<Uuid>) -> bool,
    ) -> Option<DateTime<Utc>> {
        let asserted = |claim: Uuid| {
            self.asserted
                .get(&(paper, claim))?
                .iter()
                .filter(|(at, marked)| *at <= edge.created_at && counts(*marked))
                .map(|(at, _)| *at)
                .max()
        };
        Some(asserted(edge.source_id)?.max(asserted(edge.target_id)?))
    }

    /// The agents whose ingest of `paper` may have written `edge`, each with
    /// the proof that it did or what is missing for one (module doc, "Whose
    /// factor it is").
    fn ingester(&self, paper: Uuid, edge: &DocEdge) -> BTreeMap<Uuid, Result<Proof, Hold>> {
        let instant = self.instants.get(&(paper, edge.created_at));
        let stamps = self.stamps.get(&paper).map_or(&[][..], Vec::as_slice);
        let mut found = BTreeMap::new();
        for &agent in self.named.get(&paper).into_iter().flatten() {
            let open_at_the_edge = |stamp: Option<&(DateTime<Utc>, Uuid)>| {
                stamp.is_some_and(|(at, by)| *by == agent && *at >= edge.created_at)
            };
            let marked = || {
                self.ends_asserted(paper, edge, |by| by == Some(agent))
                    .and_then(|from| stamps.iter().find(|(at, by)| *by == agent && *at >= from))
            };
            // A row that names nobody: the first stamp after it, whoever's,
            // closes the ingest that wrote it.
            let unmarked = || {
                self.ends_asserted(paper, edge, |by| by.is_none() || by == Some(agent))
                    .and_then(|from| stamps.iter().find(|(at, _)| *at >= from))
            };
            let own = self.writer(edge, agent).is_some();
            let fit = if let Some(&proof) = instant.and_then(|agents| agents.get(&agent)) {
                own.then_some(proof).ok_or(Hold::IngestWriterDiffers)
            } else if open_at_the_edge(marked()) {
                if edge.writer_group_id.is_none() || edge.writer_may_be_rewritten {
                    Err(Hold::IngestWriterUnrecorded)
                } else {
                    match self.writer(edge, agent) {
                        None => Err(Hold::IngestWriterDiffers),
                        Some(Writer::OwnGroup) if !self.operators.contains(&agent) => {
                            Ok(Proof::Marker)
                        }
                        Some(_) => Err(Hold::IngestWriterShared),
                    }
                }
            } else if open_at_the_edge(unmarked()) {
                Err(if own || edge.writer_may_be_rewritten {
                    Hold::IngestUnmarked
                } else {
                    Hold::IngestWriterDiffers
                })
            } else {
                continue;
            };
            found.insert(agent, fit);
        }
        found
    }

    /// The one agent the traces of the edge's papers name.
    fn only_agent(&self, edge: &DocEdge) -> Option<Uuid> {
        let mut named = edge.papers.iter().filter_map(|p| self.named.get(p));
        let first = *named.next()?.first()?;
        let all = edge.papers.iter().filter_map(|p| self.named.get(p));
        all.flatten().all(|&a| a == first).then_some(first)
    }
}

async fn ingest_traces(
    conn: &mut PgConnection,
    papers: &[Uuid],
    claims: &[Uuid],
) -> anyhow::Result<Traces> {
    let marked = ingest_written_edge_sql("e");
    let by = ingest_written_by_sql("e");
    let agent = |paper: Uuid, by: &str| {
        Uuid::parse_str(by)
            .with_context(|| format!("paper {paper}: its ingest marker names no agent id"))
    };
    let mut traces = Traces::default();
    let asserted: Vec<(Uuid, Uuid, DateTime<Utc>, Option<String>)> = sqlx::query_as(&format!(
        "SELECT e.source_id, e.target_id, e.created_at, \
                CASE WHEN {marked} THEN {by} END \
           FROM public.edges e \
          WHERE e.source_type = 'paper' AND e.target_type = 'claim' \
            AND e.relationship = 'asserts' AND e.source_id = ANY($1) \
            AND e.target_id = ANY($2)"
    ))
    .bind(papers)
    .bind(claims)
    .fetch_all(&mut *conn)
    .await?;
    for (paper, claim, at, by) in asserted {
        let by = by.map(|by| agent(paper, &by)).transpose()?;
        traces
            .asserted
            .entry((paper, claim))
            .or_default()
            .push((at, by));
        if let Some(by) = by {
            traces.named.entry(paper).or_default().insert(by);
            traces
                .instants
                .entry((paper, at))
                .or_default()
                .insert(by, Proof::Marker);
        }
    }
    let records: Vec<(Uuid, DateTime<Utc>, Uuid)> = sqlx::query_as(
        "SELECT r.paper_id, r.ingested_at, r.ingested_by \
           FROM public.paper_ingest_records r WHERE r.paper_id = ANY($1)",
    )
    .bind(papers)
    .fetch_all(&mut *conn)
    .await?;
    let stamps: Vec<(Uuid, DateTime<Utc>, Uuid)> = sqlx::query_as(
        "SELECT e.source_id, e.created_at, e.target_id FROM public.edges e \
          WHERE e.source_type = 'paper' AND e.target_type = 'agent' \
            AND e.relationship = 'processed_by' AND e.source_id = ANY($1) \
          ORDER BY e.created_at, e.id",
    )
    .bind(papers)
    .fetch_all(&mut *conn)
    .await?;
    for &(paper, at, by) in &stamps {
        traces.stamps.entry(paper).or_default().push((at, by));
    }
    // Weakest last: a stronger trace of the same instant stands.
    for (rows, proof) in [(records, Proof::IngestRecord), (stamps, Proof::ProcessedBy)] {
        for (paper, at, by) in rows {
            traces.named.entry(paper).or_default().insert(by);
            traces
                .instants
                .entry((paper, at))
                .or_default()
                .entry(by)
                .or_insert(proof);
        }
    }
    (traces.homes, traces.operators) = home_groups(&mut *conn, &traces.named).await?;
    Ok(traces)
}

/// The groups the database records as the writer of an agent's edges
/// (`epigraph_writer_group()`): its personal group, or its operator's, of an
/// ended operator link too, since the edge may date from then. With them, the
/// agents whose own group is such an operator's.
async fn home_groups(
    conn: &mut PgConnection,
    named: &HashMap<Uuid, BTreeSet<Uuid>>,
) -> anyhow::Result<(HashMap<Uuid, HashMap<Uuid, Writer>>, HashSet<Uuid>)> {
    let agents: Vec<Uuid> = named
        .values()
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rows: Vec<(Uuid, Uuid, bool, bool)> = sqlx::query_as(
        "SELECT a.id, g.id, true, \
                public.epigraph_is_human_operator(a.id) \
                OR EXISTS (SELECT 1 FROM public.operator_links l \
                            WHERE l.operator_id = a.id OR l.operator_group_id = g.id) \
           FROM unnest($1::uuid[]) AS a(id) \
           JOIN public.groups g ON g.did_key = 'did:epigraph:personal:' || a.id::text \
            AND g.kind = 'personal' AND g.created_by_agent_id = a.id \
          UNION \
         SELECT a.id, o.operator_group_id, false, false FROM unnest($1::uuid[]) AS a(id) \
          CROSS JOIN LATERAL public.epigraph_operator_of_author(a.id) o \
          WHERE o.operator_group_id IS NOT NULL",
    )
    .bind(&agents)
    .fetch_all(&mut *conn)
    .await?;
    let mut homes: HashMap<Uuid, HashMap<Uuid, Writer>> = HashMap::new();
    let mut operators = HashSet::new();
    for (agent, group, own, operator) in rows {
        if operator {
            operators.insert(agent);
        }
        let whose = if own {
            Writer::OwnGroup
        } else {
            Writer::OperatorGroup
        };
        homes
            .entry(agent)
            .or_default()
            .entry(group)
            .and_modify(|w| *w = (*w).min(whose))
            .or_insert(whose);
    }
    Ok((homes, operators))
}

/// The agent proven to have written an edge, or why none is.
type Signer = Result<(Uuid, Proof), Hold>;

/// The paper an edge is counted under, and the agent whose ingest wrote it
/// when exactly one is proven, or why none is.
fn attribute(edge: &DocEdge, traces: &Traces) -> (Uuid, Signer) {
    let mut agents: BTreeMap<Uuid, Result<Proof, Hold>> = BTreeMap::new();
    let mut traced = None;
    for &paper in &edge.papers {
        for (agent, fit) in traces.ingester(paper, edge) {
            traced = traced.or(Some(paper));
            agents
                .entry(agent)
                .and_modify(|f| {
                    *f = match (*f, fit) {
                        (Ok(a), Ok(b)) => Ok(a.min(b)),
                        (Ok(a), Err(_)) | (Err(_), Ok(a)) => Ok(a),
                        (Err(a), Err(b)) => Err(a.min(b)),
                    }
                })
                .or_insert(fit);
        }
    }
    let paper = traced
        .or_else(|| edge.papers.first().copied())
        .unwrap_or_default();
    let mut agents = agents.into_iter();
    match (agents.next(), agents.next()) {
        (Some((agent, fit)), None) => (paper, fit.map(|proof| (agent, proof))),
        _ => (paper, Err(Hold::IngestAgentUnproven)),
    }
}

async fn claim_rows(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, ClaimRow>> {
    // The definer's call, asked per row instead of for one bound claim.
    let compound = IS_COMPOUND_DEFINER_CALL.replace("$1", "c.id");
    let rows: Vec<ClaimRow> = sqlx::query_as(&format!(
        "SELECT c.id, COALESCE(c.is_current, true) AS current, \
                c.candidate_state = 'committed' AS committed, \
                c.visibility = 'public' AS public, c.owner_group_id, \
                {compound} AS compound, \
                c.properties->>'level' AS level, \
                EXISTS (SELECT 1 FROM public.mass_functions mf \
                         WHERE mf.claim_id = c.id \
                           AND mf.perspective_id IS NULL \
                           AND mf.slot_kind IS NULL) AS own_row, \
                c.belief, c.plausibility, c.pignistic_prob, c.open_world_mass, \
                c.belief_frame_id \
           FROM public.claims c WHERE c.id = ANY($1)"
    ))
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r)).collect())
}

/// The groups an ingesting agent reads and writes today, as its own ingest
/// would resolve them: its memberships, and the teams its operator writes.
pub(super) struct AgentGroups {
    reads: HashSet<Uuid>,
    writes: HashSet<Uuid>,
}

impl AgentGroups {
    /// Why the agent may not take a factor from a source with this tenancy
    /// onto a target of this group.
    pub(super) fn refuse(
        &self,
        source_public: bool,
        source_group: Uuid,
        target_group: Uuid,
    ) -> Option<Hold> {
        if !source_public && !self.reads.contains(&source_group) {
            Some(Hold::SourceNotReadable)
        } else if !self.writes.contains(&target_group) {
            Some(Hold::TargetNotWritable)
        } else {
            None
        }
    }
}

pub(super) async fn agent_groups(
    conn: &mut PgConnection,
    agent: Uuid,
) -> anyhow::Result<AgentGroups> {
    // The reads stamp the agent as principal: in a savepoint always rolled back.
    let mut sp = conn.begin().await?;
    let read = async {
        let viewer = Viewer::resolve_conn(&mut sp, agent).await?;
        let teams = ClaimRepository::writable_teams(&mut sp, agent).await?;
        Ok::<_, epigraph_db::DbError>((viewer, teams))
    }
    .await;
    sp.rollback().await?;
    let (viewer, teams) = read.with_context(|| format!("reading the groups of agent {agent}"))?;
    let teams = || teams.iter().map(|(group, _)| *group);
    Ok(AgentGroups {
        reads: viewer
            .group_bind()
            .unwrap_or_default()
            .iter()
            .copied()
            .chain(teams())
            .collect(),
        writes: viewer
            .writable_groups()
            .iter()
            .copied()
            .chain(teams())
            .collect(),
    })
}

/// The targets whose exact new belief the prediction cannot state.
async fn unpredictable(
    conn: &mut PgConnection,
    viewer: &Viewer,
    frame: Option<Uuid>,
    targets: &BTreeSet<Uuid>,
) -> anyhow::Result<HashSet<Uuid>> {
    let mut out = HashSet::new();
    for &target in targets {
        let Some(frame) = frame else {
            out.insert(target);
            continue;
        };
        if files_elsewhere(&mut *conn, viewer, frame, target).await? {
            out.insert(target);
        }
    }
    Ok(out)
}

/// Whether an edge factor on `target` would be filed on another frame than
/// `frame` (`binary_truth`), or would reassign the hypothesis the claim is
/// about there.
pub(super) async fn files_elsewhere(
    conn: &mut PgConnection,
    viewer: &Viewer,
    frame: Uuid,
    target: Uuid,
) -> anyhow::Result<bool> {
    if epigraph_engine::promotion::hypothesis_filing_frame(&mut *conn, viewer, target)
        .await?
        .is_some()
    {
        return Ok(true);
    }
    let assigned = FrameRepository::get_claim_assignment(&mut *conn, viewer, target, frame).await?;
    Ok(assigned
        .and_then(|a| a.hypothesis_index)
        .is_some_and(|index| index != 0))
}

async fn plan_on(conn: &mut PgConnection, viewer: &Viewer) -> anyhow::Result<Plan> {
    let relationships = belief_relationships(&mut *conn).await?;
    let mut edges = document_edges(&mut *conn, &relationships).await?;
    let selected: Vec<Uuid> = edges
        .iter()
        .filter(|e| !e.has_factor)
        .flat_map(|e| e.papers.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if selected.is_empty() {
        return Ok(Plan::default());
    }
    let in_selected: HashSet<Uuid> = selected.iter().copied().collect();
    // An ended edge that has no factor is only counted; it orders nothing.
    edges.retain(|e| {
        !e.has_factor || (!e.ended && e.papers.iter().any(|p| in_selected.contains(p)))
    });
    let ends: Vec<Uuid> = edges
        .iter()
        .flat_map(|e| [e.source_id, e.target_id])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let traces = ingest_traces(&mut *conn, &selected, &ends).await?;
    let attributed: Vec<(Uuid, Signer)> = edges.iter().map(|e| attribute(e, &traces)).collect();
    let claims = claim_rows(&mut *conn, &ends).await?;
    let claim = |id: Uuid| {
        claims
            .get(&id)
            .ok_or_else(|| anyhow!("claim {id} of a belief edge has no row"))
    };
    let frame = find_binary_frame(&mut *conn, viewer)
        .await
        .map_err(|e| anyhow!(e))?;
    let mut groups: HashMap<Uuid, AgentGroups> = HashMap::new();
    for (_, signer) in &attributed {
        if let Ok((agent, _)) = signer {
            if !groups.contains_key(agent) {
                let found = agent_groups(&mut *conn, *agent).await?;
                groups.insert(*agent, found);
            }
        }
    }
    let targets: BTreeSet<Uuid> = edges
        .iter()
        .filter(|e| !e.has_factor)
        .map(|e| e.target_id)
        .collect();
    let unpredictable = unpredictable(&mut *conn, viewer, frame, &targets).await?;

    let mut holds: Vec<Option<Hold>> = Vec::with_capacity(edges.len());
    for (e, (_, signer)) in edges.iter().zip(&attributed) {
        let (source, target) = (claim(e.source_id)?, claim(e.target_id)?);
        holds.push(if e.has_factor {
            None
        } else if e.ended {
            Some(Hold::EndedEdge)
        } else if !e.committed || !source.committed {
            Some(Hold::Candidate)
        } else if e.neutral {
            Some(Hold::BeliefNeutral)
        } else if !source.current || !target.current {
            Some(Hold::RetiredEnd)
        } else {
            match signer {
                Err(why) => Some(*why),
                Ok((agent, _)) => groups[agent]
                    .refuse(source.public, source.owner_group_id, target.owner_group_id)
                    .or_else(|| source.awaits_own_row())
                    .or_else(|| target.awaits_own_row())
                    .or_else(|| {
                        unpredictable
                            .contains(&e.target_id)
                            .then_some(Hold::NotPredicted)
                    }),
            }
        });
    }
    hold_downstream(&edges, &mut holds);

    // `document_edges` answers by (created_at, id); a stable sort by paper
    // puts the edges of one document together.
    let mut order: Vec<usize> = (0..edges.len()).filter(|&i| !edges[i].ended).collect();
    order.sort_by_key(|&i| attributed[i].0);
    let pairs: Vec<(Uuid, Uuid)> = order
        .iter()
        .map(|&i| (edges[i].source_id, edges[i].target_id))
        .collect();

    let mut plan = Plan::default();
    let mut predicted = Predicted {
        frame,
        intra_factor: match frame {
            Some(frame) => edge_intra_locality_factor(&mut *conn, frame, BeliefProfile::served())
                .await
                .map_err(|e| anyhow!(e))?,
            None => 0.0,
        },
        caches: claims.iter().map(|(&id, c)| (id, c.cache())).collect(),
        rows: HashMap::new(),
    };
    for step in factor_order(&pairs) {
        let mut open: Vec<usize> = step
            .edges
            .iter()
            .map(|&k| order[k])
            .filter(|&i| !edges[i].has_factor && holds[i].is_none())
            .collect();
        loop {
            let mut wired_any = false;
            let mut unfed = Vec::new();
            for i in open {
                let (paper, signer) = attributed[i];
                let Ok((signer, proof)) = signer else {
                    bail!("edge {} is planned without a signer", edges[i].id);
                };
                let (source, target) = (claim(edges[i].source_id)?, claim(edges[i].target_id)?);
                match predicted
                    .wire(&mut *conn, viewer, &edges[i], signer, target.compound)
                    .await?
                {
                    Wire::SourceWithoutBelief => unfed.push(i),
                    Wire::Vacuous => holds[i] = Some(Hold::Vacuous),
                    Wire::Stored(place, row) => {
                        wired_any = true;
                        match place {
                            Place::InCache => {}
                            Place::OutsideCache => plan.outside_cache += 1,
                            Place::OnCompound => plan.on_compounds += 1,
                        }
                        plan.wires.push(PlannedWire {
                            edge: edges[i].clone(),
                            paper,
                            signer,
                            proof,
                            writer: traces
                                .writer(&edges[i], signer)
                                .unwrap_or(Writer::Unrecorded),
                            owner_group: target.owner_group_id,
                            cross_group: source.owner_group_id != target.owner_group_id,
                            on_cycle: step.cyclic,
                            source_gains_belief: source.belief.is_none()
                                || source.plausibility.is_none(),
                            row,
                            cache_after: predicted.caches[&edges[i].target_id],
                        });
                    }
                }
            }
            if step.cyclic && wired_any && !unfed.is_empty() {
                open = unfed;
                continue;
            }
            for i in unfed {
                holds[i] = Some(Hold::SourceWithoutBelief);
            }
            break;
        }
    }
    for ((edge, (paper, signer)), hold) in edges.iter().zip(&attributed).zip(&holds) {
        if let Some(why) = *hold {
            plan.held.push(Held {
                edge: edge.clone(),
                paper: *paper,
                why,
                source_believed: {
                    let source = claim(edge.source_id)?;
                    source.belief.is_some() && source.plausibility.is_some()
                },
                likely_agent: (*signer == Err(why))
                    .then(|| traces.only_agent(edge))
                    .flatten(),
            });
        }
    }
    let wired: BTreeSet<Uuid> = plan.wires.iter().map(|w| w.edge.target_id).collect();
    for id in wired {
        let row = claim(id)?;
        let (before, after) = (row.cache(), predicted.caches[&id]);
        if !before.same(&after) {
            plan.moved.push(MovedClaim {
                claim: id,
                owner_group: row.owner_group_id,
                change: before.distance(&after),
                before,
                after,
            });
        }
    }
    let size = |m: &MovedClaim| m.change.unwrap_or(f64::INFINITY);
    plan.moved
        .sort_by(|a, b| size(b).total_cmp(&size(a)).then(a.claim.cmp(&b.claim)));
    plan.reach = reach(&mut *conn, &plan).await?;
    Ok(plan)
}

/// Hold every edge without a factor that leaves the target of an edge held for
/// a reason a later decision could lift, and so on down.
fn hold_downstream(edges: &[DocEdge], holds: &mut [Option<Hold>]) {
    let mut out: HashMap<Uuid, Vec<usize>> = HashMap::new();
    for (i, e) in edges.iter().enumerate() {
        if !e.has_factor {
            out.entry(e.source_id).or_default().push(i);
        }
    }
    let mut waiting: Vec<Uuid> = edges
        .iter()
        .zip(holds.iter())
        .filter(|(_, h)| h.is_some_and(Hold::holds_downstream))
        .map(|(e, _)| e.target_id)
        .collect();
    let mut seen: HashSet<Uuid> = waiting.iter().copied().collect();
    while let Some(claim) = waiting.pop() {
        for &i in out.get(&claim).into_iter().flatten() {
            if holds[i].is_none() {
                holds[i] = Some(Hold::BehindHeld);
                if seen.insert(edges[i].target_id) {
                    waiting.push(edges[i].target_id);
                }
            }
        }
    }
}

/// Where a predicted factor lands.
enum Place {
    InCache,
    OutsideCache,
    OnCompound,
}

enum Wire {
    SourceWithoutBelief,
    Vacuous,
    Stored(Place, PlannedRow),
}

/// The state the run would have reached so far: the cache of every claim, and
/// the rows it would have stored that enter one.
struct Predicted {
    frame: Option<Uuid>,
    intra_factor: f64,
    caches: HashMap<Uuid, Cache>,
    rows: HashMap<Uuid, Vec<MassFunctionRow>>,
}

impl Predicted {
    /// What `epigraph_engine::edge_factor::auto_wire_ds_for_edge` would do
    /// with `edge` now, in the same steps, writing nothing.
    async fn wire(
        &mut self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        edge: &DocEdge,
        signer: Uuid,
        compound: bool,
    ) -> anyhow::Result<Wire> {
        let frame = self
            .frame
            .ok_or_else(|| anyhow!("a wire was predicted without the binary frame"))?;
        let source = self.caches[&edge.source_id];
        let (Some(belief), Some(plausibility)) = (source.belief, source.plausibility) else {
            return Ok(Wire::SourceWithoutBelief);
        };
        let intra = edge_source_is_intra(&mut *conn, edge.source_id, edge.target_id)
            .await
            .map_err(|e| anyhow!(e))?;
        let bba = match build_edge_bba(
            (belief, plausibility, source.open_world_mass),
            &edge.relationship,
            intra,
            self.intra_factor,
            BeliefProfile::served(),
        )
        .map_err(|e| anyhow!("edge {}: {e}", edge.id))?
        {
            EdgeBbaBuild::Built(bba) => bba,
            EdgeBbaBuild::Vacuous => return Ok(Wire::Vacuous),
            EdgeBbaBuild::NonEpistemic => bail!("edge {} carries no belief", edge.id),
        };
        let row = PlannedRow {
            masses: bba.masses_json.clone(),
            source_strength: Some(bba.source_strength),
            evidence_type: Some(bba.evidence_type.clone()),
            locality_tag: bba.locality_tag.to_string(),
        };
        if !DerivationScopeRepository::edge_factor_would_be_admissible(
            &mut *conn,
            edge.id,
            edge.target_id,
        )
        .await?
        {
            return Ok(Wire::Stored(Place::OutsideCache, row));
        }
        if compound {
            return Ok(Wire::Stored(Place::OnCompound, row));
        }
        let rows = self.rows.entry(edge.target_id).or_default();
        rows.push(MassFunctionRow {
            id: Uuid::new_v4(),
            claim_id: edge.target_id,
            frame_id: frame,
            source_agent_id: Some(signer),
            perspective_id: None,
            slot_kind: Some("edge".to_string()),
            slot_id: Some(edge.id),
            masses: bba.masses_json,
            conflict_k: None,
            combination_method: Some("edge_factor".to_string()),
            source_strength: Some(bba.source_strength),
            evidence_type: Some(bba.evidence_type),
            locality_tag: bba.locality_tag.to_string(),
            evidence_id: None,
            class_weight_baked: false,
            created_at: Utc::now(),
        });
        let folded =
            preview_claim_belief_with_prospective(&mut *conn, viewer, edge.target_id, frame, rows)
                .await
                .map_err(|e| anyhow!("claim {}: {e}", edge.target_id))?
                .ok_or_else(|| {
                    anyhow!("claim {}: a fold of a stored row is empty", edge.target_id)
                })?;
        // As `MassFunctionRepository::update_claim_belief` stores it.
        let (belief, plausibility, pignistic_prob, _, _) =
            epigraph_ds::measures::clamp_claim_belief_measures(
                folded.belief,
                folded.plausibility,
                Some(folded.pignistic_prob),
                folded.conflict_k,
                folded.missing_mass,
            );
        self.caches.insert(
            edge.target_id,
            Cache {
                belief: Some(belief),
                plausibility: Some(plausibility),
                pignistic_prob,
                open_world_mass: Some(epigraph_ds::measures::clamp_open_world_mass(
                    folded.open_world_mass,
                )),
                belief_frame_id: Some(frame),
            },
        );
        Ok(Wire::Stored(Place::InCache, row))
    }
}

async fn reach(conn: &mut PgConnection, plan: &Plan) -> anyhow::Result<Reach> {
    let moved: Vec<Uuid> = plan.moved.iter().map(|m| m.claim).collect();
    let papers: HashMap<Uuid, BTreeSet<Uuid>> =
        plan.wires.iter().fold(HashMap::new(), |mut by, w| {
            by.entry(w.edge.target_id)
                .or_insert_with(BTreeSet::new)
                .insert(w.paper);
            by
        });
    let asserted: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT e.target_id, e.source_id FROM public.edges e \
          WHERE e.source_type = 'paper' AND e.target_type = 'claim' \
            AND e.relationship = 'asserts' AND e.target_id = ANY($1) \
            AND (e.valid_to IS NULL OR e.valid_to > now())",
    )
    .bind(&moved)
    .fetch_all(&mut *conn)
    .await?;
    let elsewhere: HashSet<Uuid> = asserted
        .into_iter()
        .filter(|(claim, paper)| !papers.get(claim).is_some_and(|p| p.contains(paper)))
        .map(|(claim, _)| claim)
        .collect();
    let (existing_factors_from_moved_claims, claims_holding_them): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT mf.claim_id) FROM public.edges e \
           JOIN public.mass_functions mf ON mf.slot_kind = 'edge' AND mf.slot_id = e.id \
          WHERE e.source_type = 'claim' AND e.source_id = ANY($1) \
            AND mf.retracted_at IS NULL",
    )
    .bind(&moved)
    .fetch_one(&mut *conn)
    .await?;
    let compounds_above_moved_claims: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT e.source_id) FROM public.edges e \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
            AND e.relationship = 'decomposes_to' AND e.target_id = ANY($1) \
            AND (e.valid_to IS NULL OR e.valid_to > now())",
    )
    .bind(&moved)
    .fetch_one(&mut *conn)
    .await?;
    let ends: Vec<Uuid> = plan
        .wires
        .iter()
        .flat_map(|w| [w.edge.source_id, w.edge.target_id])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // The ingest stores a typed atom's mass as confidence times methodology
    // weight, which is also the claim's first truth value; an older repair
    // stored the confidence alone, with the weight beside it.
    let atoms_with_unweighted_mass: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT c.id) FROM public.mass_functions mf \
           JOIN public.claims c ON c.id = mf.claim_id \
           JOIN public.claim_frames cf ON cf.claim_id = mf.claim_id AND cf.frame_id = mf.frame_id \
          CROSS JOIN LATERAL (SELECT (mf.masses ->> cf.hypothesis_index::text)::float8 AS m) v \
          WHERE mf.claim_id = ANY($1) AND mf.combination_method = 'auto_wire' \
            AND mf.perspective_id IS NULL AND mf.slot_kind IS NULL \
            AND mf.retracted_at IS NULL AND mf.evidence_type IS NOT NULL \
            AND mf.source_strength <> 1 \
            AND abs(v.m * mf.source_strength - c.truth_value) < 1e-6 \
            AND abs(v.m - c.truth_value) > 1e-6",
    )
    .bind(&ends)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Reach {
        moved_claims_in_other_papers: i64::try_from(elsewhere.len())?,
        existing_factors_from_moved_claims,
        claims_holding_them,
        compounds_above_moved_claims,
        atoms_with_unweighted_mass,
    })
}

fn bucket(change: Option<f64>) -> String {
    let Some(change) = change else {
        return "had no belief".to_string();
    };
    let mut from = 0.0;
    for to in BUCKETS {
        if change < to {
            return format!("{from} to {to}");
        }
        from = to;
    }
    format!("{from} or more")
}

/// What an approval of the plan is an approval of: SHA-256 over every factor in
/// order (its edge with both claims and the relationship, the target's group,
/// who signs, the row it stores, and the belief it gives) and over the belief
/// modes and the calibration they were computed with. The row is there for
/// itself: a factor that does not enter its target's cached belief leaves that
/// belief as it was. The numbers enter in millionths, since two folds of the
/// same rows may differ in the last bits ([`TOLERANCE`]).
#[must_use]
pub fn digest(p: &Plan, o: &Options) -> String {
    // `+ 0.0` turns a negative zero into zero.
    let millionths = |v: Option<f64>| {
        v.map_or_else(
            || "none".to_string(),
            |v| format!("{:.0}", (v * 1e6).round() + 0.0),
        )
    };
    let mut hash = Sha256::new();
    hash.update(format!(
        "{OPERATION} {VERSION}\n{}\n{}\n",
        o.modes.this_process.summary(),
        o.calibration.sha256
    ));
    for w in &p.wires {
        let c = &w.cache_after;
        hash.update(format!(
            "{} {} {:?} {} {} {}\n",
            w.edge.id,
            w.edge.source_id,
            w.edge.relationship,
            w.edge.target_id,
            w.owner_group,
            w.signer,
        ));
        for (element, mass) in w.row.by_element() {
            hash.update(format!("{element:?} {} ", millionths(mass)));
        }
        hash.update(format!(
            "{} {:?} {:?}\n",
            millionths(w.row.source_strength),
            w.row.evidence_type,
            w.row.locality_tag,
        ));
        hash.update(format!(
            "{} {} {} {} {}\n",
            millionths(c.belief),
            millionths(c.plausibility),
            millionths(c.pignistic_prob),
            millionths(c.open_world_mass),
            c.belief_frame_id
                .map_or_else(|| "none".to_string(), |f| f.to_string()),
        ));
    }
    hex::encode(hash.finalize())
}

/// The counts, as the report file and the summary give them.
#[must_use]
pub fn counts(p: &Plan) -> Value {
    json!({
        "factors_to_store": p.wires.len(),
        "claims_whose_belief_moves": p.moved.len(),
        "papers": p.papers(),
        "by_relationship": count_by(p.wires.iter().map(|w| w.edge.relationship.as_str())),
        "by_owner_group": count_by(p.wires.iter().map(|w| w.owner_group.to_string())),
        "by_signer_proof": count_by(p.wires.iter().map(|w| w.proof.label())),
        "by_recorded_writer": count_by(p.wires.iter().map(|w| w.writer.label())),
        "claims_by_size_of_change": count_by(p.moved.iter().map(|m| bucket(m.change))),
        "claims_whose_belief_changes_frame": p.moved.iter()
            .filter(|m| m.before.belief_frame_id.is_some()
                && m.before.belief_frame_id != m.after.belief_frame_id)
            .count(),
        "source_gains_its_belief_in_this_run": p.wires.iter()
            .filter(|w| w.source_gains_belief).count(),
        "on_a_cycle": p.wires.iter().filter(|w| w.on_cycle).count(),
        "across_groups": p.wires.iter().filter(|w| w.cross_group).count(),
        "stored_outside_the_targets_cache": p.outside_cache,
        "stored_on_a_compound": p.on_compounds,
        "in_force_with_a_believed_source": p.census(),
        "left_without_a_factor": p.held_by_reason(),
        "left_with_one_likely_agent": p.held.iter().filter(|h| h.likely_agent.is_some()).count(),
        "reach": p.reach,
    })
}

/// The machine-readable report.
#[must_use]
pub fn report(p: &Plan, o: &Options, session_user: &str, read_only: bool) -> Value {
    json!({
        "operation": OPERATION,
        "version": VERSION,
        "created_at": Utc::now().to_rfc3339(),
        "session_user": session_user,
        "session_default_read_only": read_only,
        "belief_modes": o.modes,
        "calibration": o.calibration,
        "plan_digest": digest(p, o),
        "counts": counts(p),
        "factors": p.wires.iter().enumerate().map(|(n, w)| json!({
            "order": n,
            "edge": w.edge.id,
            "paper": w.paper,
            "source": w.edge.source_id,
            "target": w.edge.target_id,
            "relationship": w.edge.relationship,
            "signer": w.signer,
            "signer_proof": w.proof,
            "recorded_writer": w.writer,
            "owner_group": w.owner_group,
            "across_groups": w.cross_group,
            "on_cycle": w.on_cycle,
            "row": w.row,
            "target_cache_after": w.cache_after,
        })).collect::<Vec<_>>(),
        "claims": p.moved,
        "left": p.held.iter().map(|h| json!({
            "edge": h.edge.id,
            "paper": h.paper,
            "source": h.edge.source_id,
            "target": h.edge.target_id,
            "relationship": h.edge.relationship,
            "reason": h.why,
            "source_believed": h.source_believed,
            "likely_agent": h.likely_agent,
        })).collect::<Vec<_>>(),
    })
}

/// The summary, one line each.
#[must_use]
pub fn describe(p: &Plan) -> Vec<String> {
    let c = counts(p);
    let mut out = vec![
        format!("factors to store: {}", p.wires.len()),
        format!("claims whose belief moves: {}", p.moved.len()),
        format!("papers: {}", p.papers()),
    ];
    let mut table = |title: &str, key: &str| {
        out.push(format!("{title}:"));
        for (name, n) in c[key].as_object().into_iter().flatten() {
            out.push(format!("  {name}: {n}"));
        }
    };
    table("by relationship", "by_relationship");
    table("by owner group of the target", "by_owner_group");
    table(
        "signed by the ingesting agent, proven by",
        "by_signer_proof",
    );
    table(
        "the edge's recorded writer is the signer's",
        "by_recorded_writer",
    );
    table(
        "claims by size of change (belief, plausibility or pignistic, the largest)",
        "claims_by_size_of_change",
    );
    table("left without a factor", "left_without_a_factor");
    if p.held.iter().any(|h| h.why == Hold::AtomWithoutOwnRow) {
        out.push(
            "  atom_without_own_row: repaired by ingesting the document again as the atom's \
             author, which stores the atom's row and then its factors"
                .to_string(),
        );
    }
    if p.held.iter().any(|h| h.why == Hold::ClaimLevelUnknown) {
        out.push(
            "  claim_level_unknown: a claim that has no belief row of its own and records no \
             level; whether it is an atom that lacks one is a decision by hand"
                .to_string(),
        );
    }
    for (title, key) in [
        (
            "edges left whose ingesting agent is not proven, though every trace of the paper \
             names one",
            "left_with_one_likely_agent",
        ),
        (
            "claims whose cached belief moves to the binary frame from another",
            "claims_whose_belief_changes_frame",
        ),
        (
            "edges in force without a factor whose source is believed already, stored or left \
             (what a plain query counts)",
            "in_force_with_a_believed_source",
        ),
        (
            "factors whose source gains its belief in this run (not in that count)",
            "source_gains_its_belief_in_this_run",
        ),
        (
            "factors on a cycle (the document's own order there is not stored; a fresh ingest may \
             differ)",
            "on_a_cycle",
        ),
        ("factors across two owner groups", "across_groups"),
        (
            "factors stored but kept out of the target's belief (source or edge narrower than the \
             target)",
            "stored_outside_the_targets_cache",
        ),
        ("factors on a compound claim", "stored_on_a_compound"),
    ] {
        out.push(format!("{title}: {}", c[key]));
    }
    out.push(
        "claims refolded beyond the targets above: 0 (a wire refolds its own target only)"
            .to_string(),
    );
    let r = &p.reach;
    out.push(format!(
        "moved claims another paper asserts too: {}",
        r.moved_claims_in_other_papers
    ));
    out.push(format!(
        "existing factors taken from a moved claim: {} on {} claim(s); they keep the belief they \
         were taken from",
        r.existing_factors_from_moved_claims, r.claims_holding_them
    ));
    out.push(format!(
        "compound claims directly above a moved claim: {} (computed from their parts when read)",
        r.compounds_above_moved_claims
    ));
    out.push(format!(
        "atoms holding their confidence without the methodology weight: {} (reported only)",
        r.atoms_with_unweighted_mass
    ));
    if !p.moved.is_empty() {
        out.push(format!(
            "largest changes (first {}):",
            p.moved.len().min(LARGEST_PRINTED)
        ));
        let show = |v: Option<f64>| v.map_or_else(|| "none".to_string(), |v| format!("{v:.4}"));
        for m in p.moved.iter().take(LARGEST_PRINTED) {
            out.push(format!(
                "  {}: belief {} -> {}, plausibility {} -> {}, pignistic {} -> {}",
                m.claim,
                show(m.before.belief),
                show(m.after.belief),
                show(m.before.plausibility),
                show(m.after.plausibility),
                show(m.before.pignistic_prob),
                show(m.after.pignistic_prob),
            ));
        }
    }
    out
}

/// Plan, print the summary and write the report file. Writes nothing to the
/// database.
///
/// # Errors
/// The session of a dry run is not read-only by default, the file cannot be
/// created, or the plan cannot be read.
pub async fn dry_run(
    conn: &mut PgConnection,
    viewer: &Viewer,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Plan> {
    let read_only: bool =
        sqlx::query_scalar("SELECT current_setting('default_transaction_read_only')::boolean")
            .fetch_one(&mut *conn)
            .await?;
    if !o.apply && !read_only {
        bail!(
            "a dry run needs a session that is read-only by default: set PGOPTIONS='-c \
             default_transaction_read_only=on'. Nothing was done"
        );
    }
    // Before the plan, so that a path that cannot be written costs no run.
    let file = match &o.out {
        Some(path) => Some((
            path,
            super::create_private(path).with_context(|| format!("creating {}", path.display()))?,
        )),
        None => None,
    };
    let p = match plan(&mut *conn, viewer, &o.statement_timeout).await {
        Ok(p) => p,
        Err(e) => {
            if let Some((path, _)) = &file {
                let _ = std::fs::remove_file(path);
            }
            return Err(e);
        }
    };
    for line in describe(&p) {
        writeln!(out, "{line}")?;
    }
    match &o.modes.not_as_the_api {
        None => writeln!(out, "belief modes: the same as the API server's")?,
        Some(why) => writeln!(
            out,
            "belief modes: NOT KNOWN to be the API server's, so the beliefs above hold only for \
             this process's own ({}): {why}",
            o.modes.this_process.summary()
        )?,
    }
    writeln!(
        out,
        "calibration: {}, sha256 {}; NOT CHECKED against the API server's, which does not report \
         it: the beliefs above are the server's only if its calibration has this digest",
        o.calibration.source, o.calibration.sha256
    )?;
    let digest = digest(&p, o);
    writeln!(out, "plan digest: {digest}")?;
    if let Some((path, mut file)) = file {
        serde_json::to_writer_pretty(&mut file, &report(&p, o, session_user, read_only))?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        writeln!(out, "plan: {}", path.display())?;
    }
    if !o.apply {
        writeln!(
            out,
            "DRY RUN: nothing was written (session read-only by default: yes). After approval: \
             --apply --confirm-calibration <sha256 of the server's calibration.toml> \
             --confirm-plan {digest} --manifest-out <new file> --reason <text>"
        )?;
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(source: u128, target: u128, has_factor: bool) -> DocEdge {
        DocEdge {
            id: Uuid::new_v4(),
            source_id: Uuid::from_u128(source),
            target_id: Uuid::from_u128(target),
            relationship: "supports".to_string(),
            created_at: DateTime::UNIX_EPOCH,
            writer_group_id: None,
            writer_may_be_rewritten: false,
            ended: false,
            committed: true,
            neutral: false,
            has_factor,
            papers: vec![Uuid::from_u128(100), Uuid::from_u128(200)],
        }
    }

    #[test]
    fn a_hold_reaches_every_unwired_edge_behind_it_and_stops_at_a_stored_factor() {
        let edges = [
            edge(1, 2, false),
            edge(2, 3, false),
            edge(3, 4, false),
            edge(2, 5, true),
            edge(5, 6, false),
        ];
        let mut holds = vec![None; edges.len()];
        holds[0] = Some(Hold::TargetNotWritable);
        hold_downstream(&edges, &mut holds);
        assert_eq!(
            holds,
            [
                Some(Hold::TargetNotWritable),
                Some(Hold::BehindHeld),
                Some(Hold::BehindHeld),
                None,
                None
            ]
        );
        // What an ingest would leave unwired for good holds nothing back.
        let mut holds = vec![None; edges.len()];
        holds[0] = Some(Hold::EndedEdge);
        hold_downstream(&edges, &mut holds);
        assert_eq!(holds[1], None);
    }

    /// Traces of one paper (100): `asserts` rows as (minute, claim, marker)
    /// and stamps as (minute, agent). The home group of agent n is n + 1000.
    fn traces(asserted: &[(i64, u128, Option<u128>)], stamps: &[(i64, u128)]) -> Traces {
        let mut out = Traces::default();
        let paper = Uuid::from_u128(100);
        let mut named = BTreeSet::new();
        for &(at, claim, by) in asserted {
            named.extend(by);
            out.asserted
                .entry((paper, Uuid::from_u128(claim)))
                .or_default()
                .push((minute(at), by.map(Uuid::from_u128)));
        }
        for &(at, by) in stamps {
            named.insert(by);
            out.stamps
                .entry(paper)
                .or_default()
                .push((minute(at), Uuid::from_u128(by)));
        }
        for agent in named {
            out.name(paper, Uuid::from_u128(agent));
            out.homes.insert(
                Uuid::from_u128(agent),
                HashMap::from([(Uuid::from_u128(agent + 1000), Writer::OwnGroup)]),
            );
        }
        out
    }

    impl Traces {
        fn name(&mut self, paper: Uuid, agent: Uuid) {
            self.named.entry(paper).or_default().insert(agent);
        }

        fn at(&mut self, paper: Uuid, at: i64, agent: Uuid, proof: Proof) {
            self.name(paper, agent);
            self.instants
                .insert((paper, minute(at)), BTreeMap::from([(agent, proof)]));
        }
    }

    fn minute(n: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + chrono::Duration::minutes(n)
    }

    /// The agent proven for an edge 1 -> 2 written at minute 10 by a session
    /// of `writer`'s home group.
    fn proven(traces: &Traces, writer: Option<u128>) -> Result<(u128, Proof), Hold> {
        let mut e = edge(1, 2, false);
        e.created_at = minute(10);
        e.writer_group_id = writer.map(|w| Uuid::from_u128(w + 1000));
        let (paper, agent) = attribute(&e, traces);
        assert_eq!(paper, Uuid::from_u128(100));
        agent.map(|(a, proof)| (a.as_u128(), proof))
    }

    const UNPROVEN: Result<(u128, Proof), Hold> = Err(Hold::IngestAgentUnproven);

    #[test]
    fn an_edge_belongs_to_the_ingest_that_was_open_when_its_agent_wrote_it() {
        let (x, y) = (7, 8);
        let by_x = [(5, 1, Some(x)), (6, 2, Some(x))];
        let by = |stamps: &[(i64, u128)]| proven(&traces(&by_x, stamps), Some(x));
        assert_eq!(by(&[(12, x)]), Ok((x, Proof::Marker)), "all three");
        assert_eq!(
            by(&[(8, x), (12, x)]),
            UNPROVEN,
            "written after that ingest had ended, whatever a later one stamps"
        );
        assert_eq!(by(&[(8, x)]), UNPROVEN, "no later stamp");
        assert_eq!(by(&[(12, y)]), UNPROVEN, "another agent's stamp");
        assert_eq!(
            proven(&traces(&by_x[..1], &[(12, x)]), Some(x)),
            UNPROVEN,
            "only one end asserted"
        );
        assert_eq!(
            proven(
                &traces(&[(5, 1, Some(x)), (11, 2, Some(x))], &[(12, x)]),
                Some(x)
            ),
            UNPROVEN,
            "an end asserted after the edge"
        );
        let both = [by_x, [(5, 1, Some(y)), (6, 2, Some(y))]].concat();
        assert_eq!(
            proven(&traces(&both, &[(8, x), (12, y)]), Some(y)),
            Ok((y, Proof::Marker)),
            "the second agent's ingest wrote it"
        );
        assert_eq!(
            proven(&traces(&both, &[(12, x), (13, y)]), Some(y)),
            UNPROVEN,
            "two ingests were open"
        );
    }

    #[test]
    fn a_time_window_without_the_agents_own_write_proves_nothing() {
        let (x, y) = (7, 8);
        let open = traces(&[(5, 1, Some(x)), (6, 2, Some(x))], &[(12, x)]);
        assert_eq!(proven(&open, Some(y)), Err(Hold::IngestWriterDiffers));
        assert_eq!(proven(&open, None), Err(Hold::IngestWriterUnrecorded));
        let mut unknown = traces(&[(5, 1, Some(x)), (6, 2, Some(x))], &[(12, x)]);
        unknown.homes.clear();
        assert_eq!(
            proven(&unknown, Some(x)),
            Err(Hold::IngestWriterDiffers),
            "an agent without a home group wrote no recorded edge"
        );
    }

    #[test]
    fn a_group_several_agents_write_under_names_none_of_them_in_a_time_window() {
        let x = 7;
        let agent = Uuid::from_u128(x);
        let open = || traces(&[(5, 1, Some(x)), (6, 2, Some(x))], &[(12, x)]);
        let mut operated = open();
        operated.homes.insert(
            agent,
            HashMap::from([(Uuid::from_u128(x + 1000), Writer::OperatorGroup)]),
        );
        assert_eq!(proven(&operated, Some(x)), Err(Hold::IngestWriterShared));
        let mut operator = open();
        operator.operators.insert(agent);
        assert_eq!(proven(&operator, Some(x)), Err(Hold::IngestWriterShared));
        // The edge's exact instant names the agent without its writer.
        for mut traces in [operated, operator] {
            traces.at(Uuid::from_u128(100), 10, agent, Proof::Marker);
            assert_eq!(proven(&traces, Some(x)), Ok((x, Proof::Marker)));
        }
    }

    #[test]
    fn a_writer_that_may_be_rewritten_speaks_against_an_agent_but_never_for_one() {
        let (x, y) = (7, 8);
        let ours = Uuid::from_u128(x);
        let open = traces(&[(5, 1, Some(x)), (6, 2, Some(x))], &[(12, x)]);
        let mut instant = traces(&[], &[(10, x)]);
        instant.at(Uuid::from_u128(100), 10, ours, Proof::ProcessedBy);
        // The agent's group, another's, none; in the open ingest, at the instant.
        let signed = Ok((ours, Proof::ProcessedBy));
        for (writer, at_the_instant) in [
            (Some(x), signed),
            (Some(y), Err(Hold::IngestWriterDiffers)),
            (None, signed),
        ] {
            let mut e = edge(1, 2, false);
            e.created_at = minute(10);
            e.writer_group_id = writer.map(|w| Uuid::from_u128(w + 1000));
            e.writer_may_be_rewritten = true;
            assert_eq!(
                attribute(&e, &open).1,
                Err(Hold::IngestWriterUnrecorded),
                "{writer:?} in the open ingest"
            );
            assert_eq!(attribute(&e, &instant).1, at_the_instant, "{writer:?}");
        }
    }

    #[test]
    fn rows_that_name_no_ingest_prove_nothing_but_at_the_edges_own_instant() {
        let (x, y) = (7, 8);
        let unmarked = [(5, 1, None), (6, 2, None)];
        for writer in [None, Some(x)] {
            assert_eq!(
                proven(&traces(&unmarked, &[(12, x)]), writer),
                Err(Hold::IngestUnmarked)
            );
        }
        assert_eq!(
            proven(&traces(&unmarked, &[(8, x), (12, y)]), Some(y)),
            UNPROVEN,
            "written between two ingests"
        );
        assert_eq!(
            proven(
                &traces(&[(2, 1, None), (6, 2, Some(y))], &[(3, x), (12, y)]),
                Some(y)
            ),
            Err(Hold::IngestUnmarked),
            "a later ingest's own claim, joined to an earlier unmarked one"
        );
    }

    #[test]
    fn a_trace_of_the_edges_own_instant_names_the_agent() {
        let (x, y) = (Uuid::from_u128(7), Uuid::from_u128(8));
        let (first, second) = (Uuid::from_u128(100), Uuid::from_u128(200));
        let unproven = (first, Err(Hold::IngestAgentUnproven));
        let mut e = edge(1, 2, false);
        e.created_at = minute(10);
        let mut traces = Traces::default();
        assert_eq!(attribute(&e, &traces), unproven, "no trace");
        traces.at(first, 11, y, Proof::Marker);
        assert_eq!(attribute(&e, &traces), unproven, "another instant");
        traces.at(second, 10, x, Proof::IngestRecord);
        assert_eq!(
            attribute(&e, &traces),
            (second, Ok((x, Proof::IngestRecord))),
            "the paper that holds the trace, not the lowest; no writer recorded then"
        );
        e.writer_group_id = Some(Uuid::from_u128(1008));
        assert_eq!(
            attribute(&e, &traces),
            (second, Err(Hold::IngestWriterDiffers)),
            "a recorded writer that is not the agent's"
        );
        e.writer_group_id = None;
        traces.at(first, 10, y, Proof::Marker);
        assert_eq!(attribute(&e, &traces), unproven, "two agents");
    }

    #[test]
    fn an_agent_is_likely_only_when_no_other_left_a_trace() {
        let (x, y) = (Uuid::from_u128(7), Uuid::from_u128(8));
        let e = edge(1, 2, false);
        let mut traces = Traces::default();
        assert_eq!(traces.only_agent(&e), None);
        traces.name(Uuid::from_u128(200), x);
        assert_eq!(traces.only_agent(&e), Some(x));
        traces.name(Uuid::from_u128(100), x);
        assert_eq!(traces.only_agent(&e), Some(x));
        traces.name(Uuid::from_u128(200), y);
        assert_eq!(traces.only_agent(&e), None);
    }

    #[test]
    fn changes_fall_into_the_bucket_that_holds_them() {
        assert_eq!(bucket(None), "had no belief");
        assert_eq!(bucket(Some(0.0005)), "0 to 0.001");
        assert_eq!(bucket(Some(0.05)), "0.05 to 0.1");
        assert_eq!(bucket(Some(0.9)), "0.25 or more");
    }
}
