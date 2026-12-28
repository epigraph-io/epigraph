//! Epistemic Engine for `EpiGraph`
//!
//! This crate computes what the graph believes about each claim and keeps
//! that belief consistent as evidence, edges and claims change. What the
//! served paths run:
//!
//! - **The DS fold.** A claim's belief is a Dempster-Shafer fold of its
//!   stored BBAs (mass functions). [`bba`] builds a BBA from a piece of
//!   evidence, with the calibrated constants of [`calibration`].
//!   [`edge_factor::recompute_claim_cached_belief`] refreshes a claim's
//!   cache: it discounts each stored BBA by its source strength, combines
//!   them (BBAs from one source, or from agents acting for one human, are
//!   reduced first: [`source_dependence`]), classifies the result
//!   ([`classifier`]) and writes Bel, Pl and BetP to the claim row.
//!   [`scoped_belief`] keeps the per-perspective and per-community folds.
//! - **The belief profile and modes.** [`belief_profile`] holds every
//!   parameter of the fold (evidence-type weights, locality factors, tier
//!   tables, thresholds) in one hashed object. [`belief_modes`] reads the
//!   belief rollout flags once at startup and is the one place they are
//!   parsed.
//! - **Edge factors** ([`edge_factor`]). An epistemic edge `A -[rel]-> B` is
//!   a factor on `B`: `A`'s interval, restricted by the relationship's
//!   transmission factor, is stored as a BBA in the edge's slot and folded
//!   with `B`'s other evidence.
//! - **Cascades.** A supersede, a duplicate mark, a consolidation or a
//!   match-candidate retirement repairs the beliefs downstream of it.
//!   [`retraction_cascade`] re-points or retracts the affected edges,
//!   invalidates the BBAs they froze onto other claims and refolds those
//!   claims; [`admin_cascade`] runs that cascade as an audited
//!   administrative act. [`bba_retract`] refolds a claim after one of its
//!   BBAs is retracted or restored.
//! - **Cross-source matching** ([`matching`]): blocker → scorer → verifier
//!   → policy pipeline that emits `CORROBORATES` edges between same-claim
//!   pairs across sources. See
//!   `docs/superpowers/specs/2026-05-21-cross-source-matching-design.md`.
//!
//! - **The hypothesis loop** ([`hypothesis_loop`]): a hypothesis with its prior
//!   and value-of-information score, the experiments that test it, the analysis
//!   that turns a result's error budget into evidence ([`error_mass`]), and the
//!   promotion gate ([`promotion`]). The HTTP routes and the `hypothesis` and
//!   `experiment` commands both run it.
//!
//! Beside these, [`cdst_sheaf`] measures how inconsistent the graph's
//! beliefs are (sheaf cohomology over the CDST intervals) and
//! [`reconciliation`] runs interval belief propagation over the clusters of
//! inconsistent edges. [`bayesian`] is deprecated in favour of the DS fold,
//! though some API routes still reach it.
//!
//! # Core Principle
//!
//! Truth values are **derived from evidence**, not from agent reputation.
//! [`reputation`] computes an agent's reputation FROM the outcomes of its
//! claims, and the fold never reads it. This prevents the "Appeal to
//! Authority" fallacy.
//!
//! # Atom-level belief (rolling out)
//!
//! An atom's belief as the fold of its own evidence, and a compound's belief
//! as a query over its visible leaves, are being rolled out in stages. Until
//! the rollout completes, a large part of this crate is `pub` but reached
//! from no request path. Today these are reached ONLY from the CLI
//! maintenance bins (`recompute_betp`, `backfill_factors` and the other wave
//! bins) and from MCP `get_belief`'s `shadow` view, which only adds a view
//! beside the served values. The one exception is the framed and lens reads
//! ([`belief_query`]): under `EPIGRAPH_ATOM_FOLD=aef_standalone` or `aef`
//! they fold the atoms the mode covers through [`atom_items`]; under the
//! default `legacy` they do not reach it:
//!
//! - [`atom_items`]: the atom evidence fold (AEF);
//! - [`compound_belief`]: a compound's belief derived from its leaves;
//! - [`belief_view`]'s `progressive` and `strict` modes, which this build
//!   does not wire: both serve `legacy`
//!   ([`belief_view::CompoundBeliefMode::serving`]);
//! - the parameter groups of [`belief_profile`] marked "(not yet consumed)";
//! - [`edge_factor::recompute_atom_cache`], the single atom-cache writer,
//!   whose non-test callers are the CLI bins.
//!
//! [`belief_modes`] is the authoritative per-flag table of what this build
//! acts on (`EPIGRAPH_ATOM_FOLD`, `EPIGRAPH_COMPOUND_BELIEF` and the rest);
//! a flag's reported mode is configuration, not behaviour, wherever that
//! table says the flag is not acted on. Read it there rather than here.
//!
//! **Exit criterion.** The legacy per-site folds (and the `LegacyFold` arms
//! of the atom-cache writer) are deleted once the `strict` mode has been
//! SERVED on every process for N days with no rollback, N = 30 unless the
//! operator sets another value at the `strict` flip. Served means the mode
//! [`belief_view::CompoundBeliefMode::current`] resolves, under a build that
//! wires `strict`; setting `EPIGRAPH_COMPOUND_BELIEF=strict` on this build
//! does not count, because it still serves `legacy`. That deletes fold CODE
//! only: stored BBA rows are kept as rollback and attribution input.
//! The remaining rollout steps and this criterion are tracked in the backlog
//! (85c03e90).

pub mod admin_cascade;
pub mod alternative_competition;
pub mod atom_items;
pub mod bayesian;
pub mod bba;
pub mod bba_retract;
pub mod belief_modes;
pub mod belief_profile;
pub mod belief_query;
pub mod belief_view;
pub mod bp;
pub mod calibration;
pub mod candidate_review;
pub mod cdst_bp;
pub mod cdst_sheaf;
pub mod classifier;
pub mod compound_belief;
pub mod compound_write_guard;
pub mod confidence;
pub mod contradiction_guard;
pub mod cospan;
pub mod counterfactual;
pub mod dag;
pub mod derivation_scope;
pub mod diverse_retrieval;
pub mod diverse_select;
pub mod ds_divergence;
pub mod edge_factor;
pub mod env_text;
pub mod epistemic_interval;
pub mod error_mass;
pub mod errors;
pub mod evidence;
pub mod export;
pub mod hypothesis_loop;
pub mod interval_bp;
pub mod lifecycle;
pub mod matching;
pub mod model_dependence;
pub mod promotion;
pub mod propagation;
pub mod reasoning;
pub mod recall;
pub mod reconciliation;
pub mod reputation;
pub mod rerank;
pub mod retention;
pub mod retraction_cascade;
pub mod rule_comparison;
pub mod scoped_belief;
pub mod sealed_bba;
pub mod sheaf;
pub mod silence_alarm;
pub mod source_dependence;
pub mod supersede_delta;
pub mod theme_cluster;
pub mod triple_extractor;
pub mod uncertainty;
pub mod visibility_act;
pub mod voi;
pub mod workflow_cohort;
pub mod workflow_promotion;

pub use alternative_competition::{
    compute_cdst_cohomology_with_alternatives, contradicted_claims, EdgeCompetition,
    NodeCompetition,
};
#[allow(deprecated)]
pub use bayesian::BayesianUpdater;
pub use belief_query::{get_belief, BeliefInterval, BeliefQueryError};
pub use bp::{run_bp, BpConfig, BpResult, FactorPotential};
pub use cdst_sheaf::{
    build_cdst_sections, build_cdst_sections_with_alternatives, classify_obstruction,
    compute_cdst_cohomology, compute_cdst_edge_inconsistency, compute_cdst_expected,
    compute_cdst_section, CdstSheafCohomology, CdstSheafObstruction, CdstSheafSection,
    FrameEvidenceProposal, NeighborRow, ObstructionKind,
};
pub use cospan::{
    compose_cdst_cospans, compose_cospans, BoundaryDetail, CdstCompositionResult,
    CdstDecoratedCospan, CompositionResult, DecoratedCospan,
};
pub use dag::DagValidator;
pub use epistemic_interval::{
    restrict_epistemic_frame_evidence, restrict_epistemic_negative, restrict_epistemic_positive,
    EpistemicInterval,
};
pub use error_mass::{
    build_error_mass, ErrorBudget, ErrorMassResult, EvidenceDirection, ScopeLimitation,
};
pub use errors::EngineError;
pub use evidence::{EvidenceType, EvidenceWeightConfig, EvidenceWeighter};
pub use interval_bp::{
    compute_interval_factor_message, run_interval_bp, IntervalBpConfig, IntervalBpResult,
};
pub use promotion::{evaluate_promotion, PromotionFailure, PromotionInput, PromotionResult};
pub use propagation::{
    ClaimDependency, DatabasePropagator, PropagationAuditRecord, PropagationConfig,
    PropagationOrchestrator, PropagationResult,
};
pub use reasoning::{
    Contradiction, IndirectChallenge, ReasoningClaim, ReasoningEdge, ReasoningEngine,
    ReasoningResult, ReasoningStats, SupportCluster, TransitiveSupport,
};
pub use recall::{recall, recall_routed, RecallError, RecallResult, RecallRoute};
pub use reconciliation::{
    reconcile, reconcile_edge_pairs, ClusterSummary, ReconciliationConfig, ReconciliationResult,
    MAX_RECONCILE_DEPTH,
};
pub use reputation::ReputationCalculator;
pub use rerank::{
    apply_groundedness, build_groundedness_prompt, build_rerank_client_from_env,
    merge_rerank_scores, parse_groundedness_response, parse_rerank_response, Groundedness,
    GroundednessGate, HttpRerankClient, MockRerankClient, RerankCandidate, RerankClient,
    RerankError, RerankProviderConfig, RerankScore, RerankedHit,
};
pub use sheaf::{
    compute_edge_inconsistency, compute_expected_betp, compute_section, restriction_kind,
    RestrictionKind, SheafCohomology, SheafObstruction, SheafSection,
};
pub use voi::{compute_voi, Neighbor, VoiResult};
