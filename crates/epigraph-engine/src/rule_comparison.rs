//! Combination rules compared side by side on one claim's evidence, under an
//! optional perspective lens (backlog 171acd37). MCP `compare_methods` and
//! its REST twin `GET /api/v1/claims/:id/compare-methods` both answer with
//! [`compare_rules_conn`], so the two surfaces cannot drift.
//!
//! # Served fold and research lens
//!
//! Dempster's rule is the served fold: every belief read and the belief cache
//! fold a claim's BBAs with
//! [`crate::source_dependence::combine_with_owner_dependence`]. The other
//! rules (the unnormalised conjunctive rule, Yager open and closed,
//! Dubois-Prade, Inagaki) are a read-only research lens over the SAME inputs.
//! Nothing here writes, and no other read serves their values.
//!
//! # The inputs
//!
//! Exactly the served framed read's, so the Dempster row equals that read for
//! the same claim, frame and perspective (`scoped_belief` with a frame, or
//! `get_belief`'s lensed belief) when `hypothesis_index` is the hypothesis
//! that read measures: the claim's own on the frame (its assignment, 0 when
//! it has none). [`RuleComparison::conflict_k`] equals that read's conflict
//! for any index.
//!
//! 1. the claim's stored BBAs on the frame that the viewer may read (row
//!    security on the caller's stamped connection, then the derivation scope,
//!    [`crate::derivation_scope::retain_for_viewer`]);
//! 2. each discounted by its effective reliability under the frame tier and,
//!    with a perspective, that perspective's reliability maps
//!    ([`crate::belief_query::FramedBeliefContext`]);
//! 3. reduced by the same-source and same-human rules
//!    ([`crate::source_dependence::owner_dependence_inputs`]).
//!
//! # Fold order
//!
//! Yager, Dubois-Prade and Inagaki are not associative: the value depends on
//! the order the inputs are folded in. The rows are sorted by
//! `(created_at, id)` before anything else and reported in that order as
//! [`RuleComparison::fold_order`]. The reduction keeps that order for every
//! input outside a same-human sibling group (repeats of one source become one
//! input at the first repeat's place) and appends each sibling group's
//! reduction after them, in the order its owner first appears. Those rules
//! fold the inputs left to right in that order. Dempster's rule is
//! associative and folds exactly as the served read does.
//!
//! # Conflict
//!
//! [`RuleComparison::conflict_k`] is the conflict the inputs carry, as the
//! served fold reports it (the aggregate of every Dempster step's conflict
//! coefficient, sibling groups included). Each rule's row then says where that
//! rule left it: `mass_on_conflict` is the mass the rule's result keeps on the
//! empty set (the conjunctive rule keeps it all; the others move it), except
//! on the Dempster row, which reports `conflict_k` as every served read does,
//! because Dempster's rule normalises the conflict out of its result.

use std::collections::BTreeSet;

use serde::Serialize;
use uuid::Uuid;

use epigraph_core::ClaimId;
use epigraph_db::{
    ClaimRepository, FrameRepository, MassFunctionRepository, PerspectiveRepository,
};
use epigraph_ds::combination::{self, CombinationMethod};
use epigraph_ds::{measures, DsError, FocalElement, FrameOfDiscernment, MassFunction};

use crate::belief_query::{discounted_items, BeliefQueryError, FramedBeliefContext};
use crate::source_dependence::{
    bba_sources_for_rows, dempster_over_owner_inputs, owner_dependence_inputs,
};

/// The rules compared, in the order their rows are reported.
pub const COMPARED_METHODS: &[CombinationMethod] = &[
    CombinationMethod::Conjunctive,
    CombinationMethod::Dempster,
    CombinationMethod::YagerOpen,
    CombinationMethod::YagerClosed,
    CombinationMethod::DuboisPrade,
    CombinationMethod::Inagaki,
];

/// The served fold's rule.
pub const SERVED_METHOD: CombinationMethod = CombinationMethod::Dempster;

/// One rule's combined belief in the hypothesis.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleResult {
    /// The rule (`CombinationMethod`'s name).
    pub method: String,
    pub belief: f64,
    pub plausibility: f64,
    pub pignistic_prob: f64,
    /// Mass this rule's result keeps on the empty set; on the Dempster row,
    /// the served fold's conflict (see the module doc).
    pub mass_on_conflict: f64,
    /// Mass on the open-world element `(Omega, true)` in this rule's result.
    pub mass_on_missing: f64,
}

/// Every compared rule on one claim's evidence, under one lens.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleComparison {
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    pub hypothesis_index: i32,
    /// The perspective whose reliability maps discounted the inputs; absent
    /// for the unlensed (frame tier only) read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perspective_id: Option<Uuid>,
    /// The rule every served belief read folds with; the other rows are a
    /// read-only research lens.
    pub served_method: String,
    /// The conflict the inputs carry, as the served fold reports it.
    pub conflict_k: f64,
    /// The BBA rows the viewer may read, sorted `(created_at, id)`: the order
    /// the inputs are built in. It is not a one-row-per-step replay order: the
    /// rules fold the REDUCED inputs (module doc), where repeats of one source
    /// become one input at the first repeat's place and each same-human
    /// sibling group becomes one input after the others. With neither in the
    /// evidence, each row is one input, folded in this order.
    pub fold_order: Vec<Uuid>,
    /// One row per rule, in [`COMPARED_METHODS`] order.
    pub results: Vec<RuleResult>,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// Why a comparison was refused.
#[derive(Debug, thiserror::Error)]
pub enum CompareRulesError {
    /// The claim does not exist or the caller cannot read it (one answer for
    /// both, so the refusal discloses nothing).
    #[error("claim {0} not found")]
    ClaimNotFound(Uuid),
    /// The caller's request cannot be answered as asked; the text is for the
    /// caller.
    #[error("{0}")]
    Invalid(String),
    /// A database or computation fault; the text is for the server log.
    #[error(transparent)]
    Internal(BeliefQueryError),
}

impl From<BeliefQueryError> for CompareRulesError {
    fn from(e: BeliefQueryError) -> Self {
        match e {
            BeliefQueryError::ClaimNotFound(id) => Self::ClaimNotFound(id),
            BeliefQueryError::FrameNotFound(id) => Self::Invalid(format!("frame {id} not found")),
            BeliefQueryError::ParseMasses(msg) => {
                Self::Invalid(format!("invalid mass function: {msg}"))
            }
            other => Self::Internal(other),
        }
    }
}

impl From<epigraph_db::DbError> for CompareRulesError {
    fn from(e: epigraph_db::DbError) -> Self {
        Self::Internal(BeliefQueryError::Db(e))
    }
}

impl From<DsError> for CompareRulesError {
    fn from(e: DsError) -> Self {
        Self::Internal(BeliefQueryError::Ds(e))
    }
}

/// Parse an id the caller supplied, with the text both surfaces report.
///
/// # Errors
/// `Invalid` when `raw` is not a UUID.
pub fn parse_id(raw: &str) -> Result<Uuid, CompareRulesError> {
    Uuid::parse_str(raw).map_err(|e| CompareRulesError::Invalid(format!("invalid UUID: {e}")))
}

/// Compare every rule in [`COMPARED_METHODS`] on `claim_id`'s BBAs on
/// `frame_id`, for `hypothesis_index`, under `perspective_id`'s lens when
/// given. Every read runs on `conn`, which the caller has stamped with
/// `viewer` (a member's own group-private rows are invisible on an unstamped
/// session).
///
/// # Errors
/// - `ClaimNotFound` when `viewer` cannot read the claim, checked first so no
///   other answer tells an unreadable claim from a missing one;
/// - `Invalid` for an unknown frame or perspective, a hypothesis index outside
///   the frame, a malformed stored BBA, or no BBA the viewer may see;
/// - `Internal` on a database or computation fault.
pub async fn compare_rules_conn(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    frame_id: Uuid,
    perspective_id: Option<Uuid>,
    hypothesis_index: i32,
) -> Result<RuleComparison, CompareRulesError> {
    if ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
        .await?
        .is_none()
    {
        return Err(CompareRulesError::ClaimNotFound(claim_id));
    }
    let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await?
        .ok_or(BeliefQueryError::FrameNotFound(frame_id))?;
    let frame = FrameOfDiscernment::new(frame_row.name.clone(), frame_row.hypotheses.clone())?;
    let index = usize::try_from(hypothesis_index)
        .ok()
        .filter(|i| *i < frame.hypothesis_count())
        .ok_or_else(|| {
            CompareRulesError::Invalid(format!(
                "hypothesis_index {hypothesis_index} is outside frame {frame_id}, which has {} \
                 hypotheses",
                frame.hypothesis_count()
            ))
        })?;
    // An unknown perspective is refused rather than read as "no opinion": a
    // lensed answer equal to the unlensed one would mislead.
    if let Some(pid) = perspective_id {
        if PerspectiveRepository::get_by_id(&mut *conn, viewer, pid)
            .await?
            .is_none()
        {
            return Err(CompareRulesError::Invalid(format!(
                "perspective {pid} not found"
            )));
        }
    }

    let ctx = FramedBeliefContext::resolve(&mut *conn, viewer, &frame_row, perspective_id).await?;
    let rows =
        MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id).await?;
    let mut rows = crate::derivation_scope::retain_for_viewer(&mut *conn, viewer, rows).await?;
    if rows.is_empty() {
        return Err(CompareRulesError::Invalid(
            "no BBAs stored for this claim/frame".to_string(),
        ));
    }
    // The fold order, fixed before the sources are read: they are paired
    // with the rows by position.
    rows.sort_by_key(|r| (r.created_at, r.id));
    let sources = bba_sources_for_rows(conn, viewer, &rows).await?;
    let items = discounted_items(&frame, &rows, sources, &ctx)?;
    let threshold = ctx.profile().combination.conflict_threshold;
    let inputs = owner_dependence_inputs(items, threshold)?;
    let (served, conflict_k) = dempster_over_owner_inputs(inputs.clone(), threshold)?;

    let target = FocalElement::positive(BTreeSet::from([index]));
    let mut results = Vec::with_capacity(COMPARED_METHODS.len());
    for &method in COMPARED_METHODS {
        let (combined, on_conflict) = if method == SERVED_METHOD {
            (served.clone(), conflict_k)
        } else {
            let folded = fold_in_order(&inputs.inputs, method)?;
            let on_conflict = folded.mass_of_conflict();
            (folded, on_conflict)
        };
        results.push(RuleResult {
            method: format!("{method:?}"),
            belief: measures::belief(&combined, &target),
            plausibility: measures::plausibility(&combined, &target),
            pignistic_prob: measures::pignistic_probability(&combined, index),
            mass_on_conflict: on_conflict,
            mass_on_missing: combined.mass_of_missing(),
        });
    }

    Ok(RuleComparison {
        claim_id,
        frame_id,
        hypothesis_index,
        perspective_id,
        served_method: format!("{SERVED_METHOD:?}"),
        conflict_k,
        fold_order: rows.iter().map(|r| r.id).collect(),
        results,
        candidate_state: epigraph_db::CandidateStateRepository::uncommitted_state(
            conn, viewer, claim_id,
        )
        .await?,
    })
}

/// `inputs` folded left to right by `method` (its default parameters, as
/// [`combination::redistribute`] applies them). A single input is returned
/// as it is.
fn fold_in_order(
    inputs: &[MassFunction],
    method: CombinationMethod,
) -> Result<MassFunction, DsError> {
    let (first, rest) = inputs.split_first().ok_or(DsError::InsufficientSources)?;
    rest.iter().try_fold(first.clone(), |acc, m| {
        combination::redistribute(&acc, m, method, None)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> FrameOfDiscernment {
        FrameOfDiscernment::new("binary", vec!["T".into(), "F".into()]).unwrap()
    }

    fn bba(t: f64, f: f64) -> MassFunction {
        let fr = frame();
        MassFunction::from_json_masses(fr, &serde_json::json!({"0": t, "1": f, "0,1": 1.0 - t - f}))
            .unwrap()
    }

    /// The fold is left to right: for Yager's closed rule, a non-associative
    /// rule, the reverse order gives a different result, and the fold equals
    /// the explicit left-to-right steps.
    #[test]
    fn fold_in_order_folds_left_to_right() {
        let (a, b, c) = (bba(0.6, 0.3), bba(0.2, 0.7), bba(0.5, 0.1));
        let m = CombinationMethod::YagerClosed;
        let forward = fold_in_order(&[a.clone(), b.clone(), c.clone()], m).unwrap();
        let steps = combination::redistribute(
            &combination::redistribute(&a, &b, m, None).unwrap(),
            &c,
            m,
            None,
        )
        .unwrap();
        assert_eq!(forward.masses(), steps.masses());
        let reverse = fold_in_order(&[c, b, a], m).unwrap();
        assert_ne!(
            forward.masses(),
            reverse.masses(),
            "fixture: Yager closed must be order-dependent here"
        );
    }

    #[test]
    fn fold_in_order_returns_a_single_input_and_refuses_none() {
        let a = bba(0.6, 0.3);
        assert_eq!(
            fold_in_order(std::slice::from_ref(&a), CombinationMethod::YagerOpen)
                .unwrap()
                .masses(),
            a.masses()
        );
        assert!(matches!(
            fold_in_order(&[], CombinationMethod::YagerOpen),
            Err(DsError::InsufficientSources)
        ));
    }

    #[test]
    fn a_malformed_id_reports_the_shared_text() {
        match parse_id("nope") {
            Err(CompareRulesError::Invalid(m)) => assert!(m.starts_with("invalid UUID: "), "{m}"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }
}
