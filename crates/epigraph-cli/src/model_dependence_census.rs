//! The read-only census behind the `model_dependence_census` binary (backlog
//! c308b118): how many agent assessments share a claim, which models they come
//! from, and what each claim's belief would be if assessments of one model
//! family were folded as dependent.
//!
//! It changes no belief and no stored row. The served fold does not group by
//! model; the candidate is [`epigraph_engine::model_dependence`], which only
//! this census calls.
//!
//! # The census
//!
//! Over every live `agent_assessment` BBA of a current claim, counted once per
//! (claim, frame) because BBAs only combine within one frame: how many pairs
//! hold assessments of two or more agents, and of two or more humans (the
//! same-human rule already folds one human's agents as dependent). Each
//! writing agent's model is its ATTESTED one (the latest recorded start in
//! `agent_prompt_snapshots`), else the one its profile DECLARES
//! (`properties.llm_model`, which the agent can write itself), else unknown.
//! A name of no vendor line this module knows ([`vendor_family`]) is unknown
//! too, and the report lists it (`unrecognized_models`).
//!
//! # The dry run
//!
//! For every claim whose cache-owner frame holds two or more assessments, the
//! frame's BBAs are folded the served way and under four candidates: two
//! definitions of "family" ([`FamilyRule`]) by two reaches of the dependence
//! ([`AssessmentScope`]). The deltas are candidate less served, both computed
//! now, so a stale stored cache is not mistaken for an effect of the rule.
//! A claim with fewer than two assessments on that frame cannot change and is
//! not folded.
//!
//! Two things besides a shared model group assessments: one of unknown model
//! groups every assessment on the claim, and a human whose agents run on
//! several families joins those families. Each candidate therefore also
//! reports its effect split by [`Cause`], and its effect with neither link in
//! force (`shared_model_only`).
//!
//! Neither is a link's marginal effect. A claim's whole change is counted
//! under one cause. `shared_model_only` is the effect with the links cut, and
//! it can be larger or smaller than the candidate's: where the candidate also
//! groups the assessments against a claim, cutting a link can move the claim
//! further from its served value.
//!
//! # Privacy
//!
//! The findings (`sink`) name claim ids, and so do the log lines and errors
//! about a single claim: keep the log as private as the findings.
//!
//! Known limits: the served side is the default (legacy) claim fold, not the
//! atom-level fold; only the frame that owns the claim's cache is folded; a
//! compound claim has no cache-owner frame and is counted, not folded.
//!
//! Every read runs in ONE `REPEATABLE READ READ ONLY` transaction, rolled back
//! at the end; the report records `transaction_read_only` as read inside it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;

use serde::Serialize;
use uuid::Uuid;

use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, FrameRepository, MassFunctionRepository, MassFunctionRow};
use epigraph_ds::{combination, measures, FocalElement, FrameOfDiscernment, MassFunction};
use epigraph_engine::belief_profile::BeliefProfile;
use epigraph_engine::calibration::{CalibrationConfig, AGENT_ASSESSMENT_EVIDENCE_TYPE};
use epigraph_engine::edge_factor::{
    effective_source_strength_profiled, frame_fold_profile, preview_claim_belief_on_frame_adjusted,
    resolve_hypothesis_index,
};
use epigraph_engine::model_dependence::{fold_with_model_dependence, AssessmentScope, Testimony};
use epigraph_engine::source_dependence::{
    bba_sources_for_rows, combine_with_owner_dependence, BbaSource,
};

/// A smaller difference between two folds is rounding.
pub const BELIEF_EPS: f64 = 1e-9;

/// What counts as one model family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyRule {
    /// Every model of one vendor's line: `claude-opus-4-6` and
    /// `claude-haiku-4-5` are one family ([`vendor_family`]).
    Vendor,
    /// Each model id on its own ([`model_id`]).
    Model,
}

/// Where an agent's model is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelSource {
    /// The attested model, else the declared one.
    #[default]
    AttestedElseDeclared,
    /// The attested model only; a declared one counts as unknown.
    AttestedOnly,
}

/// The four candidates of the dry run, in report order.
pub const VARIANTS: [(FamilyRule, AssessmentScope); 4] = [
    (FamilyRule::Vendor, AssessmentScope::AcrossAgents),
    (FamilyRule::Vendor, AssessmentScope::EveryAssessment),
    (FamilyRule::Model, AssessmentScope::AcrossAgents),
    (FamilyRule::Model, AssessmentScope::EveryAssessment),
];

/// The vendor lines the census knows, each with the names that mean it. A word
/// of an id is such a name when it is all of the word, or all but a version
/// (`llama3`, `gpt4o`; not `gpt4all`).
const VENDOR_LINES: [(&str, &[&str]); 8] = [
    ("claude", &["claude", "opus", "sonnet", "haiku", "fable"]),
    ("gpt", &["gpt", "chatgpt", "codex"]),
    ("gemini", &["gemini", "gemma"]),
    ("llama", &["llama", "codellama"]),
    (
        "mistral",
        &[
            "mistral",
            "mixtral",
            "ministral",
            "codestral",
            "devstral",
            "magistral",
        ],
    ),
    ("deepseek", &["deepseek"]),
    ("qwen", &["qwen", "qwq"]),
    ("grok", &["grok"]),
];

/// Words that say where a model is served or who made it, and may stand before
/// its name. A path before the last `/` needs no entry here.
const ROUTES: [&str; 14] = [
    "us",
    "eu",
    "apac",
    "global",
    "anthropic",
    "openai",
    "google",
    "meta",
    "mistralai",
    "xai",
    "bedrock",
    "vertex",
    "azure",
    "ollama",
];

/// Words that say the model is not known, whatever stands beside them.
const NOT_A_NAME: [&str; 3] = ["unknown", "default", "none"];

/// The vendor line one word of a model id names.
fn vendor_of_word(word: &str) -> Option<&'static str> {
    // A version: digits, then at most one letter.
    let versioned = word
        .strip_suffix(|c: char| c.is_ascii_alphabetic())
        .filter(|head| head.ends_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(word);
    let name = versioned.trim_end_matches(|c: char| c.is_ascii_digit());
    // `o1`, `o3`: a bare `o` names nothing.
    if name == "o" && word.len() > 1 {
        return Some("gpt");
    }
    VENDOR_LINES
        .iter()
        .find(|(_, names)| names.contains(&name))
        .map(|(line, _)| *line)
}

/// The lower-case words of a model id, without the marks that name a build of
/// a model and not a model: a context size (`[1m]`), a deployment revision
/// (`-v1:0`), a date (`-20260101`, `-2026-01-01`, `-0613`), `-latest`.
fn words(raw: &str) -> Vec<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let mut id = lower.as_str();
    if let Some((head, _)) = id.strip_suffix(']').and_then(|h| h.rsplit_once('[')) {
        id = head;
    }
    let digits = |w: &str, len: usize| w.len() == len && w.bytes().all(|b| b.is_ascii_digit());
    let revision = |w: &str| {
        w.strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    // `:0` after a revision; `llama3:8b` keeps its size.
    let deployed = id
        .rsplit_once(':')
        .filter(|(_, tail)| !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()));
    if let Some((head, _)) = deployed {
        id = head;
    }
    let mut words: Vec<String> = id
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    // Only a Claude id ends in a bare `-v1` for its deployment: `deepseek-v3`
    // is a model.
    let revised = deployed.is_some() || words.iter().any(|w| vendor_of_word(w) == Some("claude"));
    while words.len() > 1 {
        let n = words.len();
        let last = &words[n - 1];
        let drop = if last == "latest"
            || digits(last, 8)
            || digits(last, 4)
            || (revised && revision(last))
        {
            1
        } else if n > 3 && digits(last, 2) && digits(&words[n - 2], 2) && digits(&words[n - 3], 4) {
            3
        } else {
            break;
        };
        words.truncate(n - drop);
    }
    words
}

/// The vendor line of a model id, and the id's words from the model's name on.
fn named(raw: &str) -> Option<(&'static str, Vec<String>)> {
    let every = words(raw);
    if every.iter().any(|w| NOT_A_NAME.contains(&w.as_str())) {
        return None;
    }
    let mut name = words(raw.rsplit('/').next()?);
    let start = name.iter().position(|w| !ROUTES.contains(&w.as_str()))?;
    let name = name.split_off(start);
    let line = vendor_of_word(&name[0])?;
    let one_line = every
        .iter()
        .filter_map(|w| vendor_of_word(w))
        .all(|l| l == line);
    one_line.then_some((line, name))
}

/// The vendor line of a model id: `claude` for `us.anthropic.claude-x`,
/// `anthropic:claude-x` and `opus`. `None` when the id does not START with a
/// name the census knows, after its route (`not-claude`), when it names two
/// lines, or when it says `unknown`: such a model is unknown, which the rule
/// reads as dependent.
#[must_use]
pub fn vendor_family(raw: &str) -> Option<&'static str> {
    named(raw).map(|(line, _)| line)
}

/// The model itself, whatever route, build or spelling the id names it by:
/// `claude-opus-4-6` for `us.anthropic.claude-opus-4-6-v1:0`,
/// `Claude Opus 4.6` and `claude-opus-4-6[1m]`. `None` where
/// [`vendor_family`] is.
#[must_use]
pub fn model_id(raw: &str) -> Option<String> {
    let (line, name) = named(raw)?;
    let id = name.join("-");
    // `opus-4-6` is `claude-opus-4-6`.
    if line == "claude" && !id.starts_with(line) {
        return Some(format!("{line}-{id}"));
    }
    Some(id)
}

fn family(rule: FamilyRule, model: &str) -> Option<String> {
    match rule {
        FamilyRule::Vendor => vendor_family(model).map(str::to_string),
        FamilyRule::Model => model_id(model),
    }
}

/// How the census runs.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Fold at most this many claims.
    pub limit: Option<usize>,
    pub model_source: ModelSource,
    /// `SET LOCAL statement_timeout` inside the transaction, in milliseconds.
    pub statement_timeout_ms: Option<u64>,
}

/// Agents and the assessments they wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub agents: u64,
    pub assessments: u64,
}

impl Tally {
    fn add(&mut self, assessments: u64) {
        self.agents += 1;
        self.assessments += assessments;
    }
}

/// One recorded model, how the census reads it, and what its agents wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelTally {
    pub model: String,
    pub model_id: Option<String>,
    pub vendor_family: Option<&'static str>,
    #[serde(flatten)]
    pub tally: Tally,
}

/// The counts, before any fold.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Counts {
    /// Live `agent_assessment` BBAs of current claims.
    pub assessments: u64,
    /// Those that name no writing agent (their model is unknown).
    pub assessments_without_agent: u64,
    /// Current claims with at least one.
    pub claims: u64,
    pub claim_frames: u64,
    pub claim_frames_with_two_assessments: u64,
    pub claim_frames_with_two_agents: u64,
    /// Agents acting for two or more humans: where the served fold treats
    /// assessments as independent whatever their models.
    pub claim_frames_with_two_owners: u64,
    /// Agents whose model is attested, declared only, or unknown (none
    /// recorded, or a name of no vendor line the census knows).
    pub attested: Tally,
    pub declared_only: Tally,
    pub unknown_model: Tally,
    /// Of `unknown_model`: agents recorded as human, who run no model.
    pub unknown_model_human: Tally,
    /// Agents whose declared model is not their attested one.
    pub declared_differs_from_attested: Tally,
    /// Per model as the dry run used it, most assessments first. Agents declare
    /// names themselves, and one that starts with a known name is believed
    /// (`gpt-j-6b` reads as `gpt`): check the families listed here.
    pub models: Vec<ModelTally>,
    /// Those of `models` that name no vendor line the census knows. The dry
    /// run treats them as unknown: read these names before its deltas.
    pub unrecognized_models: Vec<ModelTally>,
    /// Live BBAs of the assess route's own slot under another evidence type.
    /// They are not agent assessments to this census.
    pub assess_route_bbas_of_other_types: i64,
}

/// Quantiles of `|delta BetP|` over the claims that change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Quantiles {
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
    pub max: f64,
}

/// What makes a candidate group a claim's assessments. A claim has one cause
/// per candidate: the first of these that applies, from the last up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// One agent's own assessments ([`AssessmentScope::EveryAssessment`]).
    OneAgent,
    /// Two speakers on one known family.
    SharedModel,
    /// A human whose agents run on several families is in a group, which holds
    /// all of those families.
    HumanOnSeveralFamilies,
    /// Two or more assessments of unknown model group the whole claim.
    SeveralUnknown,
    /// One assessment by an agent of unknown model groups the whole claim.
    OneUnknownAgent,
    /// One assessment by a human, who runs no model, groups the whole claim.
    OneHuman,
}

/// How one fold differs from the served one, over a set of claims.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Effect {
    /// Claims with a reduced group.
    pub claims_grouped: u64,
    /// Claims whose Bel or BetP moves by more than [`BELIEF_EPS`].
    pub claims_changed: u64,
    pub betp_lower: u64,
    pub betp_higher: u64,
    pub betp_delta: Quantiles,
    /// The largest drop in Bel.
    pub max_bel_drop: f64,
    /// Claims whose BetP crosses the `confirmed` gate, down and up.
    pub leaves_confirmed: u64,
    pub enters_confirmed: u64,
}

/// One candidate's effect over the claims folded.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VariantReport {
    pub family: FamilyRule,
    pub scope: AssessmentScope,
    /// The candidate as ruled.
    #[serde(flatten)]
    pub effect: Effect,
    /// The same claims, each with its whole change under the one [`Cause`]
    /// that applies first.
    pub by_cause: BTreeMap<Cause, Effect>,
    /// The effect with both links cut: an unknown model is a family of its own
    /// for each agent, and so is a human whose agents run on several families,
    /// even where one of them shares a model with another speaker. It can be
    /// larger or smaller than `effect`, and it is no bound of it.
    pub shared_model_only: Effect,
    /// Claims with a group the cautious rule cannot reduce, folded as served.
    pub claims_with_undefined_group: u64,
}

/// The dry run's summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DryRun {
    pub model_source: ModelSource,
    /// The `confirmed` threshold of the served belief profile.
    pub confirmed_score: f64,
    /// Claims with two or more assessments on one frame: the only ones a
    /// grouping can change.
    pub candidates: u64,
    /// Candidates looked at; fewer than `candidates` only under a limit.
    pub scanned: u64,
    /// Scanned claims with no cache-owner frame (compounds).
    pub no_cache_owner: u64,
    /// Scanned claims whose cache-owner frame folds fewer than two
    /// assessments: they sit on another frame, or may not enter the cache.
    pub under_two_on_owner_frame: u64,
    pub folded: u64,
    /// Scanned claims whose stored BBAs or frame no fold accepts (each is named
    /// on the log).
    pub unfoldable: u64,
    /// Claims where this census's served fold is not the engine's own; they
    /// are left out of every variant. Anything but 0 voids the run.
    pub baseline_mismatches: u64,
    pub variants: Vec<VariantReport>,
}

/// The census's summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    /// `current_setting('transaction_read_only')`, read inside the census's
    /// transaction: `true` is the proof that nothing could be written.
    pub transaction_read_only: bool,
    pub transaction_isolation: String,
    /// The limit on each statement, as the server prints it (`0` = none).
    pub statement_timeout: String,
    /// The belief profile both folds read, and where it was loaded from.
    pub calibration_source: String,
    pub belief_profile_hash: String,
    pub counts: Counts,
    pub dry_run: DryRun,
}

/// A belief about the claim's hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Value {
    pub bel: f64,
    pub betp: f64,
}

/// A claim's value under one candidate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Candidate {
    pub family: FamilyRule,
    pub scope: AssessmentScope,
    #[serde(flatten)]
    pub value: Value,
    pub delta_betp: f64,
    /// Why the claim is grouped; `None` when it is not.
    pub cause: Option<Cause>,
    /// Its value without the two links ([`VariantReport::shared_model_only`]).
    pub shared_model_only: Value,
    /// Whether anything is grouped without them.
    pub shared_model_grouped: bool,
    pub undefined_groups: usize,
}

/// One JSONL line: a claim that at least one candidate changes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    pub bbas: usize,
    pub assessments: usize,
    pub agents: usize,
    pub owners: usize,
    pub served: Value,
    pub candidates: Vec<Candidate>,
}

/// Run the census in one read-only transaction on `conn` (a connection whose
/// row security `viewer` may bypass), writing one JSON line per claim whose
/// belief a candidate changes to `sink`.
///
/// # Errors
/// A calibration with a startup problem, a database error, or a sink error.
pub async fn run_read_only(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    opts: &Options,
    sink: &mut dyn Write,
) -> Result<Report, String> {
    let problems = CalibrationConfig::startup_problems();
    if !problems.is_empty() {
        return Err(format!(
            "the calibration both folds read has a problem: {}",
            problems.join("; ")
        ));
    }
    let mut tx = epigraph_engine::supersede_delta::begin_read_only(conn)
        .await
        .map_err(|e| format!("begin the read-only transaction: {e}"))?;
    let report = census(&mut tx, viewer, opts, sink).await;
    tx.rollback()
        .await
        .map_err(|e| format!("end the read-only transaction: {e}"))?;
    report
}

/// The live assessments of one agent on one (claim, frame).
#[derive(Debug, sqlx::FromRow)]
struct AssessmentCount {
    claim_id: Uuid,
    frame_id: Uuid,
    source_agent_id: Option<Uuid>,
    n: i64,
}

async fn assessment_counts(
    conn: &mut sqlx::PgConnection,
) -> Result<Vec<AssessmentCount>, sqlx::Error> {
    sqlx::query_as(
        "SELECT m.claim_id, m.frame_id, m.source_agent_id, count(*) AS n \
           FROM mass_functions m \
           JOIN claims c ON c.id = m.claim_id AND c.is_current \
          WHERE m.retracted_at IS NULL AND lower(m.evidence_type) = $1 \
          GROUP BY 1, 2, 3 \
          ORDER BY 1, 2, 3",
    )
    .bind(AGENT_ASSESSMENT_EVIDENCE_TYPE)
    .fetch_all(conn)
    .await
}

/// An agent's recorded models.
#[derive(Debug, sqlx::FromRow)]
struct AgentModel {
    id: Uuid,
    human: bool,
    attested: Option<String>,
    declared: Option<String>,
}

impl AgentModel {
    fn model(&self, source: ModelSource) -> Option<&str> {
        match source {
            ModelSource::AttestedElseDeclared => {
                self.attested.as_deref().or(self.declared.as_deref())
            }
            ModelSource::AttestedOnly => self.attested.as_deref(),
        }
    }
}

async fn agent_models(
    conn: &mut sqlx::PgConnection,
    agents: &[Uuid],
) -> Result<HashMap<Uuid, AgentModel>, sqlx::Error> {
    let rows: Vec<AgentModel> = sqlx::query_as(
        "SELECT a.id, \
                COALESCE(a.agent_type = 'human', false) AS human, \
                (SELECT s.model FROM agent_prompt_snapshots s \
                  WHERE s.agent_id = a.id \
                  ORDER BY s.last_seen DESC, s.id LIMIT 1) AS attested, \
                NULLIF(btrim(a.properties->>'llm_model'), '') AS declared \
           FROM agents a \
          WHERE a.id = ANY($1)",
    )
    .bind(agents)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r)).collect())
}

/// Whether two names are of one model the census knows.
fn same_model(a: &str, b: &str) -> bool {
    model_id(a).is_some_and(|id| Some(id) == model_id(b))
}

fn count_models(
    rows: &[AssessmentCount],
    models: &HashMap<Uuid, AgentModel>,
    source: ModelSource,
    counts: &mut Counts,
) {
    let mut per_agent: BTreeMap<Uuid, u64> = BTreeMap::new();
    for r in rows {
        if let Some(a) = r.source_agent_id {
            *per_agent.entry(a).or_default() += r.n.unsigned_abs();
        }
    }
    let mut per_model: BTreeMap<&str, Tally> = BTreeMap::new();
    for (agent, n) in per_agent {
        let Some(m) = models.get(&agent) else {
            counts.unknown_model.add(n);
            continue;
        };
        let recorded = m.model(ModelSource::AttestedElseDeclared);
        if recorded.and_then(vendor_family).is_none() {
            counts.unknown_model.add(n);
            if m.human {
                counts.unknown_model_human.add(n);
            }
        } else if m.attested.is_some() {
            counts.attested.add(n);
        } else {
            counts.declared_only.add(n);
        }
        if let (Some(attested), Some(declared)) = (&m.attested, &m.declared) {
            if declared != attested && !same_model(declared, attested) {
                counts.declared_differs_from_attested.add(n);
            }
        }
        if let Some(model) = m.model(source) {
            per_model.entry(model).or_default().add(n);
        }
    }
    counts.models = per_model
        .into_iter()
        .map(|(model, tally)| ModelTally {
            model: model.to_string(),
            model_id: model_id(model),
            vendor_family: vendor_family(model),
            tally,
        })
        .collect();
    counts
        .models
        .sort_by_key(|m| std::cmp::Reverse(m.tally.assessments));
    counts.unrecognized_models = counts
        .models
        .iter()
        .filter(|m| m.vendor_family.is_none())
        .cloned()
        .collect();
}

/// The counts over (claim, frame) pairs, and the claims with two or more
/// assessments on one frame.
fn count_pairs(
    rows: &[AssessmentCount],
    humans: &HashMap<Uuid, Uuid>,
    counts: &mut Counts,
) -> BTreeSet<Uuid> {
    let mut claims: BTreeSet<Uuid> = BTreeSet::new();
    let mut candidates: BTreeSet<Uuid> = BTreeSet::new();
    let same_pair = |a: &AssessmentCount, b: &AssessmentCount| {
        (a.claim_id, a.frame_id) == (b.claim_id, b.frame_id)
    };
    for pair in rows.chunk_by(same_pair) {
        let n: u64 = pair.iter().map(|r| r.n.unsigned_abs()).sum();
        counts.assessments += n;
        counts.claim_frames += 1;
        claims.insert(pair[0].claim_id);
        if n > 1 {
            counts.claim_frames_with_two_assessments += 1;
            candidates.insert(pair[0].claim_id);
        }
        let agents: BTreeSet<Uuid> = pair.iter().filter_map(|r| r.source_agent_id).collect();
        let owners: BTreeSet<Uuid> = agents
            .iter()
            .map(|a| humans.get(a).copied().unwrap_or(*a))
            .collect();
        counts.claim_frames_with_two_agents += u64::from(agents.len() > 1);
        counts.claim_frames_with_two_owners += u64::from(owners.len() > 1);
        counts.assessments_without_agent += pair
            .iter()
            .filter(|r| r.source_agent_id.is_none())
            .map(|r| r.n.unsigned_abs())
            .sum::<u64>();
    }
    counts.claims = claims.len() as u64;
    candidates
}

async fn census(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    opts: &Options,
    sink: &mut dyn Write,
) -> Result<Report, String> {
    if let Some(ms) = opts.statement_timeout_ms {
        sqlx::query(&format!("SET LOCAL statement_timeout = {ms}"))
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("set the statement timeout: {e}"))?;
    }
    let (read_only, isolation, statement_timeout): (String, String, String) = sqlx::query_as(
        "SELECT current_setting('transaction_read_only'), \
                current_setting('transaction_isolation'), \
                current_setting('statement_timeout')",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("read the transaction mode: {e}"))?;

    let rows = assessment_counts(&mut *conn)
        .await
        .map_err(|e| format!("count the assessments: {e}"))?;
    let agents: Vec<Uuid> = rows
        .iter()
        .filter_map(|r| r.source_agent_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let models = agent_models(&mut *conn, &agents)
        .await
        .map_err(|e| format!("read the agents' models: {e}"))?;
    let humans = AgentRepository::humans_of(&mut *conn, &agents, true)
        .await
        .map_err(|e| format!("read the agents' humans: {e}"))?;
    let mut counts = Counts::default();
    count_models(&rows, &models, opts.model_source, &mut counts);
    let candidates = count_pairs(&rows, &humans, &mut counts);
    counts.assess_route_bbas_of_other_types = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions m \
           JOIN claims c ON c.id = m.claim_id AND c.is_current \
          WHERE m.retracted_at IS NULL AND m.slot_kind = 'assessment' \
            AND lower(m.evidence_type) IS DISTINCT FROM $1",
    )
    .bind(AGENT_ASSESSMENT_EVIDENCE_TYPE)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("count the assess route's BBAs: {e}"))?;

    let mut dry_run = DryRun {
        model_source: opts.model_source,
        confirmed_score: BeliefProfile::served().gates.confirmed_score,
        candidates: candidates.len() as u64,
        scanned: 0,
        no_cache_owner: 0,
        under_two_on_owner_frame: 0,
        folded: 0,
        unfoldable: 0,
        baseline_mismatches: 0,
        variants: Vec::new(),
    };
    let mut tallies: Vec<VariantTally> = VARIANTS.iter().map(|_| VariantTally::default()).collect();
    for claim_id in candidates
        .into_iter()
        .take(opts.limit.unwrap_or(usize::MAX))
    {
        dry_run.scanned += 1;
        let finding = match refold(&mut *conn, viewer, claim_id, &models, opts.model_source).await?
        {
            Refold::NoCacheOwner => {
                dry_run.no_cache_owner += 1;
                continue;
            }
            Refold::UnderTwoAssessments => {
                dry_run.under_two_on_owner_frame += 1;
                continue;
            }
            Refold::Unfoldable(why) => {
                tracing::warn!(%claim_id, "not folded: {why}");
                dry_run.unfoldable += 1;
                continue;
            }
            Refold::BaselineMismatch => {
                tracing::warn!(%claim_id, "the served fold is not the engine's own");
                dry_run.folded += 1;
                dry_run.baseline_mismatches += 1;
                continue;
            }
            Refold::Folded(finding) => finding,
        };
        dry_run.folded += 1;
        let mut any = false;
        for (tally, candidate) in tallies.iter_mut().zip(&finding.candidates) {
            any |= tally.add(finding.served, candidate, dry_run.confirmed_score);
        }
        if any {
            serde_json::to_writer(&mut *sink, &finding)
                .map_err(|e| format!("write a finding: {e}"))?;
            sink.write_all(b"\n")
                .map_err(|e| format!("write a finding: {e}"))?;
        }
    }
    sink.flush()
        .map_err(|e| format!("flush the findings: {e}"))?;
    dry_run.variants = VARIANTS
        .iter()
        .zip(tallies)
        .map(|(&(family, scope), t)| t.report(family, scope))
        .collect();
    Ok(Report {
        transaction_read_only: read_only == "on",
        transaction_isolation: isolation,
        statement_timeout,
        calibration_source: CalibrationConfig::cached_source().to_string(),
        belief_profile_hash: BeliefProfile::served().profile_hash(),
        counts,
        dry_run,
    })
}

/// The running totals behind an [`Effect`].
#[derive(Debug, Default)]
struct EffectTally {
    effect: Effect,
    /// `|delta BetP|` of every changed claim.
    moves: Vec<f64>,
}

impl EffectTally {
    /// Count one claim's `value`; whether it differs from the served one.
    fn add(&mut self, served: Value, value: Value, grouped: bool, gate: f64) -> bool {
        let e = &mut self.effect;
        e.claims_grouped += u64::from(grouped);
        let delta = value.betp - served.betp;
        let bel_drop = served.bel - value.bel;
        let changed = delta.abs() > BELIEF_EPS || bel_drop.abs() > BELIEF_EPS;
        if changed {
            self.moves.push(delta.abs());
            e.claims_changed += 1;
            e.betp_lower += u64::from(delta < -BELIEF_EPS);
            e.betp_higher += u64::from(delta > BELIEF_EPS);
            e.max_bel_drop = e.max_bel_drop.max(bel_drop);
            e.leaves_confirmed += u64::from(served.betp >= gate && value.betp < gate);
            e.enters_confirmed += u64::from(served.betp < gate && value.betp >= gate);
        }
        changed
    }

    fn report(mut self) -> Effect {
        self.moves.sort_by(f64::total_cmp);
        self.effect.betp_delta = Quantiles {
            p50: quantile(&self.moves, 50),
            p90: quantile(&self.moves, 90),
            p99: quantile(&self.moves, 99),
            max: quantile(&self.moves, 100),
        };
        self.effect
    }
}

/// One candidate's running totals.
#[derive(Debug, Default)]
struct VariantTally {
    all: EffectTally,
    by_cause: BTreeMap<Cause, EffectTally>,
    shared_model_only: EffectTally,
    undefined: u64,
}

impl VariantTally {
    /// Count one claim; whether the candidate changes it.
    fn add(&mut self, served: Value, c: &Candidate, gate: f64) -> bool {
        self.undefined += u64::from(c.undefined_groups > 0);
        if let Some(cause) = c.cause {
            let tally = self.by_cause.entry(cause).or_default();
            tally.add(served, c.value, true, gate);
        }
        self.shared_model_only
            .add(served, c.shared_model_only, c.shared_model_grouped, gate);
        self.all.add(served, c.value, c.cause.is_some(), gate)
    }

    fn report(self, family: FamilyRule, scope: AssessmentScope) -> VariantReport {
        VariantReport {
            family,
            scope,
            effect: self.all.report(),
            by_cause: self
                .by_cause
                .into_iter()
                .map(|(cause, t)| (cause, t.report()))
                .collect(),
            shared_model_only: self.shared_model_only.report(),
            claims_with_undefined_group: self.undefined,
        }
    }
}

/// The nearest-rank `percent` quantile of sorted values; 0 when there are none.
fn quantile(sorted: &[f64], percent: usize) -> f64 {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted.get(rank.max(1) - 1).copied().unwrap_or(0.0)
}

enum Refold {
    NoCacheOwner,
    UnderTwoAssessments,
    /// Stored data that no fold accepts, and why.
    Unfoldable(String),
    BaselineMismatch,
    Folded(Finding),
}

fn is_assessment(row: &MassFunctionRow) -> bool {
    row.evidence_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case(AGENT_ASSESSMENT_EVIDENCE_TYPE))
}

/// `tags` with every link but a shared known family cut: each agent of unknown
/// model, and each human whose agents run on several families, becomes a
/// family of its own.
fn without_links(items: &[(BbaSource, MassFunction)], tags: &[Testimony]) -> Vec<Testimony> {
    let mut families: HashMap<Uuid, BTreeSet<&str>> = HashMap::new();
    for ((source, _), tag) in items.iter().zip(tags) {
        if let (Some(owner), Testimony::Assessment(Some(f))) = (source.owner_id, tag) {
            families.entry(owner).or_default().insert(f);
        }
    }
    items
        .iter()
        .zip(tags)
        .enumerate()
        .map(|(i, ((source, _), tag))| {
            let several = source
                .owner_id
                .is_some_and(|o| families.get(&o).is_some_and(|f| f.len() > 1));
            match tag {
                // No known family contains a space.
                Testimony::Assessment(None) => Testimony::Assessment(Some(
                    source
                        .agent_id
                        .map_or_else(|| format!("row {i}"), |a| format!("agent {a}")),
                )),
                Testimony::Assessment(Some(_)) if several => {
                    Testimony::Assessment(source.owner_id.map(|o| format!("human {o}")))
                }
                tag => tag.clone(),
            }
        })
        .collect()
}

/// Fold one claim's cache-owner frame as served and under every variant.
async fn refold(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    models: &HashMap<Uuid, AgentModel>,
    model_source: ModelSource,
) -> Result<Refold, String> {
    let at = |what: &str, e: &dyn std::fmt::Display| format!("{what} ({claim_id}): {e}");
    let Some(frame_id) =
        MassFunctionRepository::cache_owner_frame_for_claim(&mut *conn, viewer, claim_id)
            .await
            .map_err(|e| at("cache owner", &e))?
    else {
        return Ok(Refold::NoCacheOwner);
    };
    let rows = MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id)
        .await
        .map_err(|e| at("BBAs", &e))?;
    let rows = epigraph_engine::derivation_scope::retain_for_cache(&mut *conn, rows)
        .await
        .map_err(|e| at("derivation scope", &e))?;
    let assessments = rows.iter().filter(|r| is_assessment(r)).count();
    if assessments < 2 {
        return Ok(Refold::UnderTwoAssessments);
    }

    let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await
        .map_err(|e| at("frame", &e))?
        .ok_or_else(|| at("frame", &"not found"))?;
    let frame = match FrameOfDiscernment::new(frame_row.name, frame_row.hypotheses) {
        Ok(frame) => frame,
        Err(e) => return Ok(Refold::Unfoldable(e.to_string())),
    };
    let profile = frame_fold_profile(&mut *conn, viewer, frame_id, BeliefProfile::served())
        .await
        .map_err(|e| at("belief profile", &e))?;
    let threshold = profile.combination.conflict_threshold;
    let hypothesis = resolve_hypothesis_index(
        FrameRepository::get_claim_assignment(&mut *conn, viewer, claim_id, frame_id)
            .await
            .map_err(|e| at("claim assignment", &e))?
            .and_then(|a| a.hypothesis_index),
        frame.hypothesis_count(),
    );
    let value = |m: &MassFunction| Value {
        bel: measures::belief(m, &FocalElement::positive(BTreeSet::from([hypothesis]))),
        betp: measures::pignistic_probability(m, hypothesis),
    };
    let sources = bba_sources_for_rows(&mut *conn, viewer, &rows)
        .await
        .map_err(|e| at("BBA sources", &e))?;
    let items: Result<Vec<(BbaSource, MassFunction)>, String> = rows
        .iter()
        .zip(sources)
        .map(|(row, source)| {
            let m = MassFunction::from_json_masses(frame.clone(), &row.masses)?;
            let strength = effective_source_strength_profiled(row, &profile);
            let m = combination::discount(&m, strength).map_err(|e| e.to_string())?;
            Ok((source, m))
        })
        .collect();
    let folded = items.and_then(|items| {
        let (combined, _) =
            combine_with_owner_dependence(items.clone(), threshold).map_err(|e| e.to_string())?;
        Ok((items, combined))
    });
    let (items, combined) = match folded {
        Ok(folded) => folded,
        Err(why) => return Ok(Refold::Unfoldable(why)),
    };
    let served = value(&combined);

    // The inputs above are assembled here, so check them against the fold a
    // recompute runs.
    let engine = preview_claim_belief_on_frame_adjusted(conn, viewer, claim_id, frame_id, |r| r)
        .await
        .map_err(|e| at("engine fold", &e))?;
    let agrees = engine.is_some_and(|p| {
        (p.belief - served.bel).abs() <= BELIEF_EPS
            && (p.pignistic_prob - served.betp).abs() <= BELIEF_EPS
    });
    if !agrees {
        return Ok(Refold::BaselineMismatch);
    }

    let mut candidates = Vec::with_capacity(VARIANTS.len());
    for (rule, scope) in VARIANTS {
        let tags: Vec<Testimony> = rows
            .iter()
            .map(|row| {
                if !is_assessment(row) {
                    return Testimony::NotAssessment;
                }
                let model = row.source_agent_id.and_then(|a| models.get(&a));
                let model = model.and_then(|m| m.model(model_source));
                Testimony::Assessment(model.and_then(|m| family(rule, m)))
            })
            .collect();
        let fold_under = |tags: Vec<Testimony>| {
            let tagged = items.iter().zip(tags);
            let tagged = tagged.map(|((source, m), t)| (source.clone(), t, m.clone()));
            fold_with_model_dependence(tagged.collect(), scope, threshold)
                .map_err(|e| at("candidate fold", &e))
        };
        let unlinked = fold_under(without_links(&items, &tags))?;
        let unknown: Vec<&MassFunctionRow> = rows
            .iter()
            .zip(&tags)
            .filter(|(_, t)| **t == Testimony::Assessment(None))
            .map(|(row, _)| row)
            .collect();
        let fold = fold_under(tags)?;
        let cause = if fold.linked_by_unknown {
            Some(match unknown[..] {
                [row] => {
                    let writer = row.source_agent_id.and_then(|a| models.get(&a));
                    if writer.is_some_and(|m| m.human) {
                        Cause::OneHuman
                    } else {
                        Cause::OneUnknownAgent
                    }
                }
                _ => Cause::SeveralUnknown,
            })
        } else if fold.linked_by_human {
            Some(Cause::HumanOnSeveralFamilies)
        } else if fold.model_groups > 0 {
            Some(Cause::SharedModel)
        } else {
            (fold.agent_groups > 0).then_some(Cause::OneAgent)
        };
        let value_under = value(&fold.combined);
        candidates.push(Candidate {
            family: rule,
            scope,
            value: value_under,
            delta_betp: value_under.betp - served.betp,
            cause,
            shared_model_only: value(&unlinked.combined),
            shared_model_grouped: unlinked.model_groups + unlinked.agent_groups > 0,
            undefined_groups: fold.undefined_groups,
        });
    }
    let writers = || rows.iter().zip(&items).filter(|(r, _)| is_assessment(r));
    Ok(Refold::Folded(Finding {
        claim_id,
        frame_id,
        bbas: rows.len(),
        assessments,
        agents: writers()
            .filter_map(|(r, _)| r.source_agent_id)
            .collect::<BTreeSet<_>>()
            .len(),
        owners: writers()
            .filter_map(|(_, (s, _))| s.owner_id)
            .collect::<BTreeSet<_>>()
            .len(),
        served,
        candidates,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_model_is_that_model() {
        for (id, vendor, spellings) in [
            (
                "claude-opus-4-6",
                "claude",
                &[
                    "claude-opus-4-6",
                    " Claude Opus 4.6",
                    "Anthropic Claude Opus 4.6",
                    "opus-4-6",
                    "anthropic/claude-opus-4-6",
                    "anthropic:claude-opus-4-6",
                    "us.anthropic.claude-opus-4-6-v1:0",
                    "claude-opus-4-6-v1",
                    "claude-opus-4-6[1m]",
                    "claude-opus-4-6-20260101",
                    "claude-opus-4-6@20260101",
                    "us.anthropic.claude-opus-4-6-20260101-v1:0[1m]",
                    "claude-opus-4-6-latest",
                    "openrouter/anthropic/claude-opus-4.6",
                    "bedrock/us.anthropic.claude-opus-4-6-v1:0",
                ][..],
            ),
            ("claude-haiku-4-5", "claude", &["claude-haiku-4-5"]),
            ("gpt-4-1", "gpt", &["gpt-4.1", "openai/gpt-4.1-2025-04-14"]),
            ("gpt-4", "gpt", &["gpt-4-0613"]),
            ("gpt-4o", "gpt", &["gpt-4o"]),
            ("gpt4o", "gpt", &["gpt4o"]),
            ("o3-mini", "gpt", &["o3-mini", "openai:o3-mini"]),
            ("chatgpt-4o", "gpt", &["chatgpt-4o-latest"]),
            ("qwen3-32b", "qwen", &["Qwen/Qwen3-32B"]),
            ("deepseek-r1", "deepseek", &["deepseek-ai/DeepSeek-R1"]),
            ("llama-3-70b", "llama", &["meta-llama/Llama-3-70b"]),
            ("grok-4", "grok", &["x-ai/grok-4"]),
            ("gemini-2-5-pro", "gemini", &["models/gemini-2.5-pro"]),
            // A version or a size of the model itself is kept.
            ("deepseek-v3", "deepseek", &["deepseek-v3"]),
            ("llama3-8b", "llama", &["llama3:8b", "ollama/llama3:8b"]),
            ("mixtral-8x7b", "mistral", &["mixtral-8x7b"]),
        ] {
            for raw in spellings {
                assert_eq!(model_id(raw).as_deref(), Some(id), "{raw}");
                assert_eq!(vendor_family(raw), Some(vendor), "{raw}");
            }
        }
    }

    #[test]
    fn a_name_of_no_known_vendor_line_is_unknown() {
        for raw in [
            "",
            "  ",
            "unknown",
            "default",
            "none",
            "anthropic",
            "o",
            "7b-local",
            "claudette",
            // A known name that is not where the model's name starts, that is
            // only part of a word, or that is disowned.
            "not-claude",
            "my-org/not-claude",
            "gpt4all",
            "gpt-unknown",
            "claude-default",
            "ollama",
            // Two lines: no telling which one it shares its training with.
            "deepseek-r1-distill-llama-70b",
        ] {
            assert_eq!(vendor_family(raw), None, "{raw}");
            assert_eq!(model_id(raw), None, "{raw}");
        }
    }

    #[test]
    fn quantiles_are_nearest_rank() {
        let v: Vec<f64> = (1..=10).map(f64::from).collect();
        let got = [50, 90, 99, 100].map(|p| quantile(&v, p));
        assert_eq!(got, [5.0, 9.0, 10.0, 10.0]);
        assert_eq!(quantile(&[], 50), 0.0);
    }
}
