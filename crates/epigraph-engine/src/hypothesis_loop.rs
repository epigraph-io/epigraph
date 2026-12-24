//! The hypothesis and experiment loop: create a hypothesis with its prior and
//! value-of-information score, design an experiment on it, file and analyze
//! results, read its status, and promote it.
//!
//! One implementation (backlog 2e64b8a2) for the two surfaces that run it: the
//! HTTP routes (`epigraph-api`'s `routes/hypothesis.rs` and
//! `routes/experiment_loop.rs`) and the operator commands (`epigraph-cli`'s
//! `hypothesis` and `experiment`). Each surface had its own copy of every
//! write, and the copies drifted.
//!
//! # What the caller decides
//!
//! * **The transaction.** Every function takes the caller's connection and
//!   commits nothing. A route hands in the transaction it stamped with the
//!   caller's viewer; a command hands in one on its maintenance connection. A
//!   function that writes must be handed a transaction, so that a failure
//!   leaves nothing behind.
//! * **Who may do it.** The authority gate (scope, the hypothesis's
//!   writability, the author's identity) is the surface's, before it calls. The
//!   one exception is [`promote`], which reads the standing again on its own
//!   transaction because it must agree with the status write.
//! * **The edge key.** `key` attests each edge at INSERT; `None` writes it
//!   unsigned.

use epigraph_core::{AgentId, ClaimId, Evidence, EvidenceType, TenancyDecl, TruthValue};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    AnalysisRecord, AnalysisRepository, BbaSlot, ClaimRepository, DbError, EdgeRepository,
    EvidenceEdge, EvidenceRepository, ExperimentRepository, ExperimentResultRepository,
    ExperimentResultRow, FactorRepository, FrameRepository, HypothesisRepository,
    MassFunctionRepository, PromotionStanding,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::edge_factor::{preview_claim_belief_on_frame, recompute_claim_cached_belief};
use crate::error_mass::{
    build_error_mass, ErrorBudget, ErrorMassResult, EvidenceDirection, ScopeLimitation,
};
use crate::promotion::{
    evaluate_promotion, hypothesis_evidence_frame, status_belief_frame, PromotionFailure,
    PromotionInput, PromotionResult, HYPOTHESIS_ASSESSMENT_FRAME, PROMOTED_STATUS,
    RESEARCH_VALIDITY_FRAME,
};
use crate::voi::{compute_voi, Neighbor, VoiResult};

/// How many grounded neighbours a VOI score is computed from at most.
const VOI_NEIGHBOR_LIMIT: i64 = 50;

/// What a failed statement was doing ([`LoopError::Db`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Read,
    Write,
}

/// Why a step of the loop did not happen. Nothing the failed call wrote
/// survives, because the caller's transaction is not committed.
#[derive(Debug, thiserror::Error)]
pub enum LoopError {
    /// A statement failed. `what` names the step, and `step` says whether it
    /// read or wrote: a refused WRITE is an answer about the caller's
    /// authority, a refused read (a missing grant) is a fault of the instance.
    #[error("{what}: {source}")]
    Db {
        what: &'static str,
        step: Step,
        #[source]
        source: DbError,
    },
    /// The hypothesis's belief could not be folded. `what` names the step.
    #[error("{what}: {reason}")]
    Fold { what: &'static str, reason: String },
    /// The instance has no frame of this name.
    #[error("{0} frame not found")]
    FrameMissing(&'static str),
    /// No such row, or one the viewer cannot read.
    #[error("{entity} {id} not found")]
    NotFound { entity: &'static str, id: Uuid },
    /// The viewer may read the hypothesis and not write it.
    #[error("hypothesis {0} is not writable by this caller; nothing was written")]
    NotWritable(Uuid),
    /// A hypothesis is promoted once. `concurrent` when another promotion
    /// committed while this one ran.
    #[error("hypothesis {id} is already promoted{}; nothing was written",
            if *.concurrent { " (a concurrent promotion committed first)" } else { "" })]
    AlreadyPromoted { id: Uuid, concurrent: bool },
    /// The promotion gate's unmet criteria.
    #[error("Hypothesis not ready for promotion: {0:?}")]
    NotReady(Vec<PromotionFailure>),
    /// The database refused the promotion's status write although the standing
    /// read the hypothesis writable.
    #[error("the status write on hypothesis {0} was refused; nothing was written")]
    StatusWriteRefused(Uuid),
    /// The experiment is past `running`: it holds results, or it ended.
    #[error("experiment {id} is {status} and cannot be started; nothing was written")]
    NotStartable { id: Uuid, status: String },
    /// A measurement names the hypothesis as its own source.
    #[error(
        "Circularity rejected: measurement source references the hypothesis itself. \
         A hypothesis cannot provide evidence for itself."
    )]
    CircularSource,
    /// Measurements name source claims with no grounded evidence.
    #[error(
        "Evidence rejected: {} measurement source(s) lack grounded evidence \
         (no paper, experimental data, or analysis provenance). \
         Claim-to-claim propagation is not sufficient evidence. \
         Ungrounded sources: {0:?}", .0.len()
    )]
    UngroundedSources(Vec<String>),
    /// The measurements' errors do not make a mass function.
    #[error("Mass function error: {0}")]
    MassFunction(String),
}

/// Name the read a database error stopped.
fn reading(what: &'static str) -> impl FnOnce(DbError) -> LoopError {
    move |source| LoopError::Db {
        what,
        step: Step::Read,
        source,
    }
}

/// Name the write a database error stopped.
fn writing(what: &'static str) -> impl FnOnce(DbError) -> LoopError {
    move |source| LoopError::Db {
        what,
        step: Step::Write,
        source,
    }
}

/// [`reading`] for the belief fold, whose errors are strings.
fn folding(what: &'static str) -> impl FnOnce(String) -> LoopError {
    move |reason| LoopError::Fold { what, reason }
}

async fn frame_named(
    conn: &mut PgConnection,
    viewer: &Viewer,
    name: &'static str,
) -> Result<Uuid, LoopError> {
    FrameRepository::id_by_name(&mut *conn, viewer, name)
        .await
        .map_err(reading("Failed to read the hypothesis's frame"))?
        .ok_or(LoopError::FrameMissing(name))
}

// ── Hypothesis ──

/// A hypothesis to create.
#[derive(Clone, Copy)]
pub struct NewHypothesis<'a> {
    pub statement: &'a str,
    pub research_question: Option<&'a str>,
    /// Least cosine similarity a claim must have to be a VOI neighbour.
    pub search_radius: f64,
    /// The claim's author and the prior's source.
    pub agent_id: Uuid,
    /// Who may read the hypothesis, and who owns it. It also decides which
    /// claims may feed the score stored on it ([`TenancyDecl::audience_group`]).
    pub decl: TenancyDecl,
    /// The statement's vector, as [`epigraph_db::pgvector_literal`] spells it.
    pub vector: &'a str,
    /// Whether `vector` comes from the provider that owns `claims.embedding`.
    /// When it does not, it still ranks the neighbourhood and is not stored
    /// (backlog 211bd623).
    pub store_vector: bool,
    /// Signs the claim row, when the author is the caller this process attests
    /// for. `None` stores the claim unsigned.
    pub key: Option<EdgeSigningKey<'a>>,
}

/// What [`create_hypothesis`] wrote.
#[derive(Debug, Clone)]
pub struct CreatedHypothesis {
    pub id: Uuid,
    /// The `hypothesis_assessment` frame the claim was bound to.
    pub frame_id: Uuid,
    pub voi: VoiResult,
}

/// Write a hypothesis: its claim, its `hypothesis_assessment` frame bind, a
/// vacuous prior (`m(Theta) = 1`) and its value-of-information score.
///
/// Always a new claim: an equal statement is not deduplicated, because two
/// hypotheses with one wording each carry their own prior, experiments and
/// promotion.
///
/// The score is computed from the grounded claims near the statement that
/// every reader of the hypothesis may read
/// ([`ClaimRepository::grounded_neighborhood`]), since it is stored where all
/// of them see it.
///
/// # Errors
/// [`LoopError::FrameMissing`] without a `hypothesis_assessment` frame;
/// [`LoopError::Db`] when a statement fails.
pub async fn create_hypothesis(
    conn: &mut PgConnection,
    viewer: &Viewer,
    new: &NewHypothesis<'_>,
) -> Result<CreatedHypothesis, LoopError> {
    const CLAIM: &str = "Failed to create hypothesis claim";
    let id = Uuid::new_v4();
    let digest = epigraph_crypto::ContentHasher::hash(new.statement.as_bytes());
    // A fresh id, so this is always an INSERT.
    ClaimRepository::create_with_id_if_absent_signed_conn(
        &mut *conn,
        id,
        new.statement,
        &digest,
        new.agent_id,
        TruthValue::uncertain(),
        &["hypothesis".to_string()],
        new.decl,
        new.key.map(|k| {
            (
                k.signer.public_key(),
                k.signer
                    .sign_entity(epigraph_crypto::SignedEntity::Claim, &digest),
                k.signer_id,
            )
        }),
    )
    .await
    .map_err(writing(CLAIM))?;
    ClaimRepository::set_properties_conn(
        &mut *conn,
        ClaimId::from_uuid(id),
        serde_json::json!({
            "hypothesis_status": "active",
            "research_question": new.research_question,
            "search_radius": new.search_radius,
        }),
    )
    .await
    .map_err(writing(CLAIM))?;
    if new.store_vector {
        let stored =
            ClaimRepository::store_embedding_if_unsealed(&mut *conn, viewer, id, new.vector)
                .await
                .map_err(writing("Failed to store the hypothesis's embedding"))?;
        if !stored {
            return Err(writing("Failed to store the hypothesis's embedding")(
                DbError::WriteRefused {
                    entity: "claim".to_string(),
                    id,
                    action: "update".to_string(),
                },
            ));
        }
    }

    let frame_id = frame_named(&mut *conn, viewer, HYPOTHESIS_ASSESSMENT_FRAME).await?;
    HypothesisRepository::bind_frame_conn(&mut *conn, id, frame_id)
        .await
        .map_err(writing("Failed to bind claim to frame"))?;
    MassFunctionRepository::store_with_perspective(
        &mut *conn,
        id,
        frame_id,
        Some(new.agent_id),
        None,
        &serde_json::json!({"0,1": 1.0}),
        None,
        Some("prior"),
        None,
        None,      // vacuous prior: not evidence, so no evidence type (bc06ec6f)
        "unknown", // vacuous prior; no evidence yet (issue #197)
        None,      // vacuous prior: no evidence row (issue #197 Phase 3)
    )
    .await
    .map_err(writing("Failed to store prior mass function"))?;

    let neighbors: Vec<Neighbor> = ClaimRepository::grounded_neighborhood(
        &mut *conn,
        viewer,
        new.vector,
        id,
        new.search_radius,
        VOI_NEIGHBOR_LIMIT,
        new.decl.audience_group(),
    )
    .await
    .map_err(reading("Failed to query neighborhood"))?
    .iter()
    .map(|n| Neighbor {
        belief: n.belief.unwrap_or(0.0),
        plausibility: n.plausibility.unwrap_or(1.0),
        similarity: n.similarity.unwrap_or(0.0),
    })
    .collect();
    let voi = compute_voi(&neighbors);
    HypothesisRepository::set_voi_score_conn(&mut *conn, viewer, id, voi.score)
        .await
        .map_err(writing("Failed to cache the VOI score"))?;

    Ok(CreatedHypothesis { id, frame_id, voi })
}

/// Where a hypothesis stands.
#[derive(Debug, Clone)]
pub struct HypothesisStatus {
    pub id: Uuid,
    pub content: String,
    /// `properties.hypothesis_status` (`active`, `promoted`).
    pub status: Option<String>,
    /// Belief in the hypothesis and against it: the fold of every BBA on the
    /// frame its readers read ([`status_belief_frame`]).
    pub bel_supported: f64,
    pub bel_unsupported: f64,
    pub experiments: usize,
    pub completed_with_analysis: i64,
    /// The promotion gate's verdict on the above.
    pub promotion: PromotionResult,
}

/// Read a hypothesis's status through `viewer`.
///
/// # Errors
/// [`LoopError::NotFound`] when `viewer` reads no such claim;
/// [`LoopError::Db`] when a read fails. A failed read is never reported as a
/// zero: the gate would turn it into a verdict.
pub async fn hypothesis_status(
    conn: &mut PgConnection,
    viewer: &Viewer,
    id: Uuid,
) -> Result<HypothesisStatus, LoopError> {
    let (content, properties) = ClaimRepository::content_and_properties(&mut *conn, viewer, id)
        .await
        .map_err(reading("Failed to fetch hypothesis"))?
        .ok_or(LoopError::NotFound {
            entity: "hypothesis",
            id,
        })?;
    let status = properties
        .get("hypothesis_status")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    let experiments = ExperimentRepository::get_for_hypothesis(&mut *conn, id)
        .await
        .map_err(reading("Failed to read the hypothesis's experiments"))?
        .len();

    // The fold, not one row (backlog 4146768d), by the pipeline that writes
    // the claim's cache, so this status, the gate below and `get_belief` read
    // one value.
    let frame =
        FrameRepository::id_by_name(&mut *conn, viewer, status_belief_frame(status.as_deref()))
            .await
            .map_err(reading("Failed to read the hypothesis's frame"))?;
    let (bel_supported, bel_unsupported) = match frame {
        Some(frame) => preview_claim_belief_on_frame(&mut *conn, viewer, id, frame)
            .await
            .map_err(folding("Failed to fold the hypothesis's belief"))?
            .map_or((0.0, 0.0), |fold| (fold.belief, fold.disbelief)),
        None => (0.0, 0.0),
    };

    let completed_with_analysis =
        ExperimentRepository::count_completed_with_analysis(&mut *conn, viewer, id)
            .await
            .map_err(reading("Failed to count the analyzed experiments"))?;
    let has_explicit_scope = HypothesisRepository::has_explicit_scope(&mut *conn, id)
        .await
        .map_err(reading("Failed to read the analyses' scope"))?;

    Ok(HypothesisStatus {
        id,
        content,
        status,
        bel_supported,
        bel_unsupported,
        experiments,
        completed_with_analysis,
        promotion: evaluate_promotion(&PromotionInput {
            bel_supported,
            bel_unsupported,
            completed_experiments_with_analysis: usize::try_from(completed_with_analysis)
                .unwrap_or(0),
            has_explicit_scope,
        }),
    })
}

/// Refuse unless `viewer` may promote hypothesis `id` now: missing or
/// unreadable, not writable, already promoted, in that order.
///
/// # Errors
/// [`LoopError::NotFound`], [`LoopError::NotWritable`],
/// [`LoopError::AlreadyPromoted`], or [`LoopError::Db`] when the read fails.
pub async fn require_promotable(
    conn: &mut PgConnection,
    viewer: &Viewer,
    id: Uuid,
) -> Result<(), LoopError> {
    require_promotable_after(conn, viewer, id, false).await
}

async fn require_promotable_after(
    conn: &mut PgConnection,
    viewer: &Viewer,
    id: Uuid,
    concurrent: bool,
) -> Result<(), LoopError> {
    match ClaimRepository::promotion_standing_of(&mut *conn, viewer, id)
        .await
        .map_err(reading("Failed to read the hypothesis's standing"))?
    {
        PromotionStanding::Promotable => Ok(()),
        PromotionStanding::NotFound => Err(LoopError::NotFound {
            entity: "hypothesis",
            id,
        }),
        PromotionStanding::NotWritable { .. } => Err(LoopError::NotWritable(id)),
        PromotionStanding::AlreadyPromoted => Err(LoopError::AlreadyPromoted { id, concurrent }),
    }
}

/// Promote a hypothesis to `research_validity` and return that frame's id.
///
/// Takes the status the gate is decided on, so a promotion cannot be written
/// without one having been read. The status may have been read on another
/// connection: the status write below is conditional, so two promotions that
/// both passed the gate cannot both be written.
///
/// # Errors
/// [`LoopError::AlreadyPromoted`] or [`LoopError::NotReady`] from `status`;
/// the errors of [`require_promotable`], read again on `conn`;
/// [`LoopError::StatusWriteRefused`] when the database refused the write;
/// [`LoopError::Db`] when a statement fails.
pub async fn promote(
    conn: &mut PgConnection,
    viewer: &Viewer,
    status: &HypothesisStatus,
) -> Result<Uuid, LoopError> {
    let id = status.id;
    if status.status.as_deref() == Some(PROMOTED_STATUS) {
        return Err(LoopError::AlreadyPromoted {
            id,
            concurrent: false,
        });
    }
    if !status.promotion.ready {
        return Err(LoopError::NotReady(status.promotion.failures.clone()));
    }

    let frame_id = frame_named(&mut *conn, viewer, RESEARCH_VALIDITY_FRAME).await?;
    require_promotable(&mut *conn, viewer, id).await?;

    // The status write comes first and is conditional, so the gate is atomic
    // (backlog 03b1508f): it takes the claim row's lock, and a promotion that
    // waited on another one that has since committed changes nothing.
    let flipped = HypothesisRepository::mark_promoted_conn(&mut *conn, viewer, id)
        .await
        .map_err(writing("Failed to update status"))?;
    if flipped != 1 {
        // The standing above read it promotable, so either a promotion
        // committed meanwhile (a new statement sees it) or the database would
        // not let this caller write the row.
        require_promotable_after(&mut *conn, viewer, id, true).await?;
        return Err(LoopError::StatusWriteRefused(id));
    }

    // MOVE every BBA in place (migration 422's definer, backlog 4146768d), so
    // that every input of the fold the gate read moves with its id, owner,
    // author and slot. Then the factors, through migration 345's definer. Both
    // refuse a session that does not write this, now promoted, claim.
    MassFunctionRepository::promote_hypothesis_bbas(&mut *conn, id)
        .await
        .map_err(writing("Failed to move the hypothesis's BBAs"))?;
    HypothesisRepository::bind_frame_conn(&mut *conn, id, frame_id)
        .await
        .map_err(writing("Failed to add to frame"))?;
    FactorRepository::promote_hypothesis_factors(&mut *conn, id)
        .await
        .map_err(writing("Failed to move the hypothesis's factors"))?;

    // The cache follows the evidence, so `get_belief` serves the fold the gate
    // read.
    recompute_claim_cached_belief(&mut *conn, viewer, id)
        .await
        .map_err(folding("Failed to refold the promoted hypothesis's belief"))?;
    Ok(frame_id)
}

// ── Experiment ──

/// Design an experiment on `hypothesis_id`, with its `tests_hypothesis` edge.
///
/// # Errors
/// [`LoopError::Db`] when a statement fails.
pub async fn create_experiment(
    conn: &mut PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    hypothesis_id: Uuid,
    author: Uuid,
    method_ids: Option<&[Uuid]>,
    protocol: Option<&str>,
) -> Result<Uuid, LoopError> {
    let id = ExperimentRepository::create(
        &mut *conn,
        hypothesis_id,
        author,
        method_ids,
        protocol,
        None,
    )
    .await
    .map_err(writing("Failed to create experiment"))?;
    EdgeRepository::create_signed_conn(
        &mut *conn,
        key,
        id,
        "experiment",
        hypothesis_id,
        "claim",
        "tests_hypothesis",
        None,
        None,
        None,
    )
    .await
    .map_err(writing("Failed to create tests_hypothesis edge"))?;
    Ok(id)
}

/// Start an experiment: `designed` becomes `running`. Starting a running one
/// again changes nothing.
///
/// # Errors
/// [`LoopError::NotFound`] when there is no such experiment;
/// [`LoopError::NotStartable`] when it is past `running`; [`LoopError::Db`]
/// when a statement fails or the write was refused.
pub async fn start_experiment(
    conn: &mut PgConnection,
    experiment_id: Uuid,
) -> Result<(), LoopError> {
    const START: &str = "Failed to start experiment";
    if ExperimentRepository::start(&mut *conn, experiment_id)
        .await
        .map_err(writing(START))?
    {
        return Ok(());
    }
    let status = ExperimentRepository::get(&mut *conn, experiment_id)
        .await
        .map_err(reading("Failed to read the experiment"))?
        .ok_or(LoopError::NotFound {
            entity: "experiment",
            id: experiment_id,
        })?
        .status;
    if matches!(status.as_str(), "designed" | "running") {
        // Startable and not written: the database kept this session from it.
        return Err(writing(START)(DbError::WriteRefused {
            entity: "experiment".to_string(),
            id: experiment_id,
            action: "update".to_string(),
        }));
    }
    Err(LoopError::NotStartable {
        id: experiment_id,
        status,
    })
}

/// File a result of `experiment_id` with its `result_of` edge, and mark the
/// experiment `collecting`. Returns the result's id.
///
/// # Errors
/// [`LoopError::Db`] when a statement fails.
pub async fn submit_results(
    conn: &mut PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    experiment_id: Uuid,
    data_source: &str,
    measurements: &[serde_json::Value],
) -> Result<Uuid, LoopError> {
    let result_id = ExperimentResultRepository::create(
        &mut *conn,
        experiment_id,
        data_source,
        &serde_json::json!(measurements),
        measurements.len() as i32,
    )
    .await
    .map_err(writing("Failed to create result"))?;
    EdgeRepository::create_signed_conn(
        &mut *conn,
        key,
        result_id,
        "experiment_result",
        experiment_id,
        "experiment",
        "result_of",
        Some(serde_json::json!({ "data_source": data_source })),
        None,
        None,
    )
    .await
    .map_err(writing("Failed to create result_of edge"))?;
    ExperimentRepository::update_status(&mut *conn, experiment_id, "collecting")
        .await
        .map_err(writing("Failed to update experiment status"))?;
    Ok(result_id)
}

/// Append measurements to a result and return how many it now holds. Its
/// effective random error is cleared: [`analyze`] computes it from them all.
///
/// # Errors
/// [`LoopError::NotFound`] when there is no such result; [`LoopError::Db`]
/// when a statement fails.
pub async fn add_measurements(
    conn: &mut PgConnection,
    result_id: Uuid,
    measurements: &[serde_json::Value],
) -> Result<i32, LoopError> {
    ExperimentResultRepository::add_measurements(
        &mut *conn,
        result_id,
        &serde_json::json!(measurements),
        measurements.len() as i32,
        &serde_json::Value::Null,
    )
    .await
    .map_err(writing("Failed to add measurements"))?;
    Ok(result_row(conn, result_id).await?.measurement_count)
}

async fn result_row(
    conn: &mut PgConnection,
    result_id: Uuid,
) -> Result<ExperimentResultRow, LoopError> {
    ExperimentResultRepository::get(&mut *conn, result_id)
        .await
        .map_err(reading("Failed to read the result"))?
        .ok_or(LoopError::NotFound {
            entity: "result",
            id: result_id,
        })
}

/// An analysis to run on one result.
#[derive(Debug, Clone, Copy)]
pub struct AnalysisRequest<'a> {
    /// The hypothesis `experiment_id` tests, and the experiment `result_id`
    /// belongs to: the caller's gate read both.
    pub hypothesis_id: Uuid,
    pub experiment_id: Uuid,
    pub result_id: Uuid,
    /// The author of the evidence row, the analysis and its BBA.
    pub author: Uuid,
    /// Whether the result supports the hypothesis or refutes it.
    pub direction: EvidenceDirection,
    /// Stated limits of the analysis, each `{"type": .., "weight"?: ..}`.
    pub scope_limitations: &'a [serde_json::Value],
    /// The value the hypothesis predicts; the effect size is each
    /// measurement's distance from it. `None` is zero.
    pub expected_value: Option<f64>,
}

/// Analyze a result into evidence on its hypothesis.
///
/// Writes (backlog 6e68279f):
///
/// * an `observation` evidence row on the hypothesis holding the result, with
///   its own edge in the analysis's direction. A second analysis of the same
///   result files nothing new and interprets the stored row again;
/// * the analysis node, and `evidence --interpreted_by--> analysis`,
///   `analysis --analyzes--> experiment_result` and
///   `analysis --concludes--> hypothesis`, the last carrying the direction and
///   the error-derived masses. (Commands wrote `provides_evidence` here before
///   backlog 2e64b8a2, as the routes did before 6e68279f; readers accept both.)
/// * the error-derived BBA, on the frame the hypothesis's readers read, in the
///   RESULT's slot (migration 422, backlog 4146768d): one row per author and
///   result, so a second result adds evidence and a re-analysis replaces its
///   own;
/// * the hypothesis's refolded belief cache, and `complete` on the result and
///   the experiment.
///
/// # Errors
/// [`LoopError::CircularSource`] and [`LoopError::UngroundedSources`] when a
/// measurement's `source` names the hypothesis, or a claim that has no grounded
/// evidence or that not every reader of the hypothesis may read;
/// [`LoopError::MassFunction`]; [`LoopError::NotFound`];
/// [`LoopError::FrameMissing`]; [`LoopError::Db`].
pub async fn analyze(
    conn: &mut PgConnection,
    viewer: &Viewer,
    key: Option<EdgeSigningKey<'_>>,
    request: &AnalysisRequest<'_>,
) -> Result<(Uuid, ErrorMassResult), LoopError> {
    let AnalysisRequest {
        hypothesis_id,
        experiment_id,
        result_id,
        author,
        direction,
        ..
    } = *request;
    let supports = direction == EvidenceDirection::Supports;
    let result = result_row(&mut *conn, result_id).await?;
    let no_measurements = Vec::new();
    let measurements = result
        .raw_measurements
        .as_array()
        .unwrap_or(&no_measurements);
    refuse_ungrounded_sources(&mut *conn, viewer, hypothesis_id, measurements).await?;

    let (random_error, systematic_error, effect_size) =
        aggregate_errors(measurements, request.expected_value.unwrap_or(0.0));
    let mass = build_error_mass(&ErrorBudget {
        random_error,
        systematic_error,
        scope_limitations: request
            .scope_limitations
            .iter()
            .filter_map(scope_limitation)
            .collect(),
        effect_size,
        direction,
    })
    .map_err(LoopError::MassFunction)?;

    let evidence_id = file_result_evidence(
        &mut *conn,
        viewer,
        key,
        author,
        hypothesis_id,
        &result,
        supports,
    )
    .await?;

    let analysis_id = AnalysisRepository::insert(
        &mut *conn,
        &AnalysisRecord {
            id: Uuid::new_v4(),
            analysis_type: "automated".to_string(),
            method_description: "Error-derived mass function from experimental measurements"
                .to_string(),
            inference_path: "novel".to_string(),
            constraints: None,
            coverage_context: serde_json::json!({}),
            // The input is the `interpreted_by` edge; the array is legacy.
            input_evidence_ids: Vec::new(),
            agent_id: author,
            properties: serde_json::json!({
                "scope_limitations": request.scope_limitations,
                "error_budget": {
                    "random_contribution": random_error,
                    "systematic_contribution": systematic_error,
                    "scope_penalty": mass.m_open_world,
                    "m_supported": if supports { mass.m_evidence } else { 0.0 },
                    "m_unsupported": if supports { 0.0 } else { mass.m_evidence },
                    "m_frame_ignorance": mass.m_frame_ignorance,
                    "m_open_world": mass.m_open_world,
                },
                "supports_hypothesis": supports,
            }),
            created_at: chrono::Utc::now(),
        },
        &[hypothesis_id],
    )
    .await
    .map_err(writing("Failed to create analysis"))?;

    EdgeRepository::create_signed_conn(
        &mut *conn,
        key,
        analysis_id,
        "analysis",
        result_id,
        "experiment_result",
        "analyzes",
        None,
        None,
        None,
    )
    .await
    .map_err(writing("Failed to create analyzes edge"))?;
    EdgeRepository::create_signed_conn(
        &mut *conn,
        key,
        evidence_id,
        "evidence",
        analysis_id,
        "analysis",
        "interpreted_by",
        None,
        None,
        None,
    )
    .await
    .map_err(writing("Failed to create interpreted_by edge"))?;
    EdgeRepository::create_signed_conn(
        &mut *conn,
        key,
        analysis_id,
        "analysis",
        hypothesis_id,
        "claim",
        "concludes",
        Some(serde_json::json!({
            "direction": direction.as_str(),
            "precision_ratio": mass.precision_ratio,
            "evidence_strength": mass.evidence_strength,
            "m_evidence": mass.m_evidence,
            "m_frame_ignorance": mass.m_frame_ignorance,
            "m_open_world": mass.m_open_world,
        })),
        None,
        None,
    )
    .await
    .map_err(writing("Failed to create concludes edge"))?;

    // The frame the hypothesis's readers read: `hypothesis_assessment`, or
    // `research_validity` once it is promoted (operator ruling R-8).
    let frame_name = hypothesis_evidence_frame(&mut *conn, viewer, hypothesis_id)
        .await
        .map_err(reading("Failed to read the hypothesis's status"))?;
    let frame_id = frame_named(&mut *conn, viewer, frame_name).await?;
    // Before the store, as every BBA writer that refolds takes it.
    MassFunctionRepository::lock_claim_for_refold(&mut *conn, viewer, hypothesis_id)
        .await
        .map_err(writing("Failed to lock the hypothesis"))?;
    MassFunctionRepository::store_in_slot(
        &mut *conn,
        hypothesis_id,
        frame_id,
        Some(author),
        BbaSlot::Analysis(result_id),
        &mass.mass_function.masses_to_json(),
        None,
        Some("error_derived"),
        None, // source_strength: the fold derives the reliability from the type
        // Untyped on purpose (bc06ec6f): the only type source in scope is the
        // submitter-declared `data_source`, and typing from it would raise the
        // row above the 0.5 unknown-type weight.
        None,
        "unknown", // experiment-derived; no evidence-DOI vs paper comparison (issue #197)
        None,      // error-derived BBA has no evidence row (issue #197 Phase 3)
    )
    .await
    .map_err(writing("Failed to store the mass function"))?;
    recompute_claim_cached_belief(&mut *conn, viewer, hypothesis_id)
        .await
        .map_err(folding("Failed to refold the hypothesis's belief"))?;

    ExperimentResultRepository::update_status(&mut *conn, result_id, "complete")
        .await
        .map_err(writing("Failed to update result status"))?;
    ExperimentRepository::update_status(&mut *conn, experiment_id, "complete")
        .await
        .map_err(writing("Failed to update experiment status"))?;
    Ok((analysis_id, mass))
}

/// The circularity guard: a measurement whose `source` is a claim id must not
/// name the hypothesis, and must name a claim with grounded evidence (as
/// `viewer` reads it) that every reader of the hypothesis may read. The id may
/// stand in surrounding whitespace, or in the `claim:<id>` form [`ClaimId`]
/// prints. Any other text names no claim.
///
/// The readers count because [`file_result_evidence`] stores the measurements
/// on the hypothesis, where all of them read the id. A claim outside their
/// scope is refused in the words a missing one is.
async fn refuse_ungrounded_sources(
    conn: &mut PgConnection,
    viewer: &Viewer,
    hypothesis_id: Uuid,
    measurements: &[serde_json::Value],
) -> Result<(), LoopError> {
    const SOURCE: &str = "Failed to read a measurement's source";
    let mut ungrounded = Vec::new();
    for source in measurements
        .iter()
        .filter_map(|m| m.get("source").and_then(serde_json::Value::as_str))
    {
        let id = source.trim();
        let id = id.strip_prefix("claim:").unwrap_or(id);
        let Ok(claim) = id.trim_start().parse::<Uuid>() else {
            continue;
        };
        if claim == hypothesis_id {
            return Err(LoopError::CircularSource);
        }
        let usable =
            ClaimRepository::readable_by_readers_of(&mut *conn, viewer, claim, hypothesis_id)
                .await
                .map_err(reading(SOURCE))?
                && ClaimRepository::has_grounded_evidence(&mut *conn, viewer, claim)
                    .await
                    .map_err(reading(SOURCE))?;
        if !usable {
            ungrounded.push(source.to_string());
        }
    }
    if ungrounded.is_empty() {
        Ok(())
    } else {
        Err(LoopError::UngroundedSources(ungrounded))
    }
}

/// One `{"type": .., "weight"?: ..}` entry; one without a `type` is ignored.
fn scope_limitation(stated: &serde_json::Value) -> Option<ScopeLimitation> {
    Some(match stated.get("type")?.as_str()? {
        "single_temperature_point" => ScopeLimitation::SingleTemperaturePoint,
        "single_material_system" => ScopeLimitation::SingleMaterialSystem,
        "non_standard_environment" => ScopeLimitation::NonStandardEnvironment,
        "small_sample_size" => ScopeLimitation::SmallSampleSize,
        "proxy_measurement" => ScopeLimitation::ProxyMeasurement,
        _ => ScopeLimitation::Custom(
            stated
                .get("weight")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(0.05),
        ),
    })
}

/// File `result` as an `observation` evidence row on the hypothesis and return
/// its id (backlog 6e68279f).
///
/// `raw_content` is the result's experiment, id, data source and measurements,
/// so the row says what was observed and is distinct per result. A second
/// analysis of the same result is refused as a duplicate and the stored row is
/// read back through `viewer`: one result is one evidence row however often it
/// is analyzed. Its edge keeps the direction of the analysis that filed it;
/// each analysis's own direction is on its `concludes` edge.
async fn file_result_evidence(
    conn: &mut PgConnection,
    viewer: &Viewer,
    key: Option<EdgeSigningKey<'_>>,
    author: Uuid,
    hypothesis_id: Uuid,
    result: &ExperimentResultRow,
    supports: bool,
) -> Result<Uuid, LoopError> {
    let raw_content = serde_json::json!({
        "experiment_id": result.experiment_id,
        "result_id": result.id,
        "data_source": result.data_source,
        "measurements": result.raw_measurements,
    })
    .to_string();
    let content_hash = epigraph_crypto::ContentHasher::hash(raw_content.as_bytes());
    let evidence = Evidence::new(
        AgentId::from_uuid(author),
        // Not stored: the evidence row records no public key.
        [0u8; 32],
        content_hash,
        EvidenceType::Observation {
            observed_at: result.created_at,
            method: format!("experiment result ({})", result.data_source),
            location: None,
        },
        Some(raw_content),
        ClaimId::from_uuid(hypothesis_id),
    );
    match EvidenceRepository::create(&mut *conn, &evidence, EvidenceEdge::new(key, supports)).await
    {
        Ok(created) => Ok(created.id.into()),
        Err(duplicate @ DbError::DuplicateKey { .. }) => {
            EvidenceRepository::id_by_content_on_claim(
                &mut *conn,
                viewer,
                hypothesis_id,
                content_hash.as_slice(),
            )
            .await
            .map_err(reading("Failed to read the result's evidence"))?
            .ok_or_else(|| {
                reading(
                    "The result's evidence is a duplicate of a row that is not readable on the \
                    hypothesis",
                )(duplicate)
            })
        }
        Err(e) => Err(writing("Failed to file the result as evidence")(e)),
    }
}

/// `(random error, systematic error, effect size)` of a measurement array: the
/// two errors as root mean squares, the random one after averaging
/// (`random_error / sqrt(n_averaged)`), and the effect size as the mean
/// distance of `value` from `expected_value`. All zero for no measurements.
fn aggregate_errors(measurements: &[serde_json::Value], expected_value: f64) -> (f64, f64, f64) {
    if measurements.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let field = |m: &serde_json::Value, name: &str, absent: f64| {
        m.get(name)
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(absent)
    };
    let (mut random_sq, mut systematic_sq, mut effect) = (0.0, 0.0, 0.0);
    for m in measurements {
        let averaged = field(m, "n_averaged", 1.0).max(1.0);
        random_sq += (field(m, "random_error", 0.0) / averaged.sqrt()).powi(2);
        systematic_sq += field(m, "systematic_error", 0.0).powi(2);
        effect += (field(m, "value", 0.0) - expected_value).abs();
    }
    let n = measurements.len() as f64;
    (
        (random_sq / n).sqrt(),
        (systematic_sq / n).sqrt(),
        effect / n,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_aggregate_as_rms_after_averaging() {
        let (random, systematic, effect) = aggregate_errors(
            &[
                serde_json::json!({
                    "value": 5.0, "random_error": 6.0, "systematic_error": 3.0, "n_averaged": 4
                }),
                serde_json::json!({"value": 1.0, "random_error": 4.0, "systematic_error": 4.0}),
            ],
            2.0,
        );
        // Random: 6/sqrt(4) = 3 and 4/sqrt(1) = 4. Effect: |5-2| and |1-2|.
        let rms = (12.5_f64).sqrt();
        assert!((random - rms).abs() < 1e-12, "{random}");
        assert!((systematic - rms).abs() < 1e-12, "{systematic}");
        assert!((effect - 2.0).abs() < 1e-12, "{effect}");
        assert_eq!(aggregate_errors(&[], 2.0), (0.0, 0.0, 0.0));
    }

    #[test]
    fn a_custom_scope_limitation_keeps_its_weight() {
        let weight = |v: serde_json::Value| match scope_limitation(&v) {
            Some(ScopeLimitation::Custom(w)) => Some(w),
            _ => None,
        };
        assert_eq!(
            weight(serde_json::json!({"type": "one lab", "weight": 0.2})),
            Some(0.2)
        );
        assert_eq!(weight(serde_json::json!({"type": "one lab"})), Some(0.05));
        assert!(matches!(
            scope_limitation(&serde_json::json!({"type": "small_sample_size"})),
            Some(ScopeLimitation::SmallSampleSize)
        ));
        assert!(scope_limitation(&serde_json::json!({"weight": 0.2})).is_none());
    }
}
