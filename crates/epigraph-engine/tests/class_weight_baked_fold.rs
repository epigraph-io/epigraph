//! The fold applies an evidence-class weight only to a row whose masses do
//! not already carry one (backlog 71d09b8d, the AD-2 slice, shadow-first).
//!
//! A row flagged `class_weight_baked` (migration 412) holds masses that were
//! built with the class weight multiplied in. The fold must read it as an
//! untyped row: no class-weight tier (a perspective's `source_reliability`, a
//! frame's `evidence_type_weights`, a frame or profile override of
//! `reliability.evidence_type_weights`, the served table) may reach it, so a
//! lens change of a class weight leaves it where it was, while the same row
//! unflagged moves with the lens.
//!
//! No database: synthetic rows through `effective_source_strength_profiled`,
//! the per-row reliability every fold reads.

use std::collections::HashMap;

use chrono::Utc;
use epigraph_db::MassFunctionRow;
use epigraph_engine::belief_profile::{BeliefProfile, FrameTier, PerspectiveTier};
use epigraph_engine::edge_factor::{effective_source_strength_profiled, PerspectiveReliability};
use uuid::Uuid;

const CLASS: &str = "testimonial";
/// The weight each lens below gives `CLASS`; all differ from the served one.
const FRAME_WEIGHT: f64 = 0.2;
const FRAME_OVERRIDE_WEIGHT: f64 = 0.3;
const PERSPECTIVE_WEIGHT: f64 = 0.1;
/// A stored write-time strength, distinct from every class weight above.
const STORED: f64 = 0.65;

fn row(
    evidence_type: Option<&str>,
    source_strength: Option<f64>,
    locality_tag: &str,
    class_weight_baked: bool,
) -> MassFunctionRow {
    MassFunctionRow {
        id: Uuid::new_v4(),
        claim_id: Uuid::new_v4(),
        frame_id: Uuid::new_v4(),
        source_agent_id: None,
        perspective_id: None,
        slot_kind: None,
        slot_id: None,
        masses: serde_json::json!({"0": 0.6, "0,1": 0.4}),
        conflict_k: None,
        combination_method: Some("discount".to_string()),
        source_strength,
        evidence_type: evidence_type.map(String::from),
        locality_tag: locality_tag.to_string(),
        evidence_id: None,
        class_weight_baked,
        created_at: Utc::now(),
    }
}

/// The served profile and each lens that changes `CLASS`'s weight, plus one
/// perspective that only has a locality opinion.
fn lenses() -> Vec<(&'static str, BeliefProfile)> {
    let base = BeliefProfile::served();
    let frame_weights = HashMap::from([(CLASS.to_string(), FRAME_WEIGHT)]);
    let frame_override = serde_json::json!({
        "reliability": { "evidence_type_weights": { CLASS: FRAME_OVERRIDE_WEIGHT } }
    });
    let perspective_class = PerspectiveReliability {
        source_reliability: HashMap::from([(CLASS.to_string(), PERSPECTIVE_WEIGHT)]),
        locality_reliability: HashMap::new(),
    };
    let perspective_locality = PerspectiveReliability {
        source_reliability: HashMap::new(),
        locality_reliability: HashMap::from([("cross".to_string(), 0.7)]),
    };
    let no_frame = || FrameTier {
        overrides: None,
        intra_evidence_locality_factor: None,
        evidence_type_weights: None,
    };
    vec![
        (
            "served",
            base.resolve(no_frame(), PerspectiveTier::default()),
        ),
        (
            "frame evidence_type_weights",
            base.resolve(
                FrameTier {
                    overrides: None,
                    intra_evidence_locality_factor: None,
                    evidence_type_weights: Some(&frame_weights),
                },
                PerspectiveTier::default(),
            ),
        ),
        (
            "frame belief_profile override",
            base.resolve(
                FrameTier {
                    overrides: Some(&frame_override),
                    intra_evidence_locality_factor: None,
                    evidence_type_weights: None,
                },
                PerspectiveTier::default(),
            ),
        ),
        (
            "perspective source_reliability",
            base.resolve(
                no_frame(),
                PerspectiveTier {
                    overrides: None,
                    reliability: Some(&perspective_class),
                },
            ),
        ),
        (
            "perspective locality_reliability",
            base.resolve(
                no_frame(),
                PerspectiveTier {
                    overrides: None,
                    reliability: Some(&perspective_locality),
                },
            ),
        ),
    ]
}

/// The ruling's test, at the reliability every fold reads: each lens change
/// of `CLASS`'s weight moves an unflagged typed row and leaves a flagged one
/// exactly where it was.
#[test]
fn a_lens_change_of_a_class_weight_moves_a_new_row_and_leaves_a_baked_row() {
    let lenses = lenses();
    let served = &lenses[0].1;
    assert!(
        served.evidence_type_weight_present(CLASS),
        "PREMISE: {CLASS} is a calibrated class"
    );
    let served_weight = served.evidence_type_weight(CLASS);
    for w in [
        FRAME_WEIGHT,
        FRAME_OVERRIDE_WEIGHT,
        PERSPECTIVE_WEIGHT,
        STORED,
    ] {
        assert!(
            (served_weight - w).abs() > 1e-6,
            "PREMISE: the served {CLASS} weight {served_weight} must differ from {w}"
        );
    }

    let new_row = row(Some(CLASS), Some(served_weight), "cross", false);
    let baked_row = row(Some(CLASS), Some(STORED), "cross", true);
    let new_served = effective_source_strength_profiled(&new_row, served);
    let baked_served = effective_source_strength_profiled(&baked_row, served);

    for (name, lens) in &lenses[1..4] {
        let moved = effective_source_strength_profiled(&new_row, lens);
        assert!(
            (moved - new_served).abs() > 1e-6,
            "{name}: an unflagged {CLASS} row must follow the lens's class weight \
             (served {new_served}, lensed {moved})"
        );
        let kept = effective_source_strength_profiled(&baked_row, lens);
        assert_eq!(
            kept.to_bits(),
            baked_served.to_bits(),
            "{name}: a baked row must not take any class weight (served {baked_served}, \
             lensed {kept})"
        );
    }
    assert_eq!(
        baked_served.to_bits(),
        STORED.to_bits(),
        "a baked row reads its stored strength, not the served class weight"
    );
}

/// The flagged arm IS the untyped chain: a baked row reads bit for bit as the
/// same row with no `evidence_type`, under every lens, with or without a
/// stored strength, intra or cross. So flagging an untyped row (all that
/// migration 412 flags) changes no value.
#[test]
fn a_baked_row_reads_exactly_as_the_same_row_untyped() {
    for (name, lens) in lenses() {
        for stored in [Some(STORED), None] {
            for locality in ["cross", "intra_self_cite", "unknown"] {
                let untyped =
                    effective_source_strength_profiled(&row(None, stored, locality, false), &lens);
                for etype in [Some(CLASS), Some("empirical"), Some("not_a_class"), None] {
                    let baked = effective_source_strength_profiled(
                        &row(etype, stored, locality, true),
                        &lens,
                    );
                    assert_eq!(
                        baked.to_bits(),
                        untyped.to_bits(),
                        "{name}, stored {stored:?}, {locality}, type {etype:?}: baked {baked} \
                         is not the untyped {untyped}"
                    );
                }
            }
        }
    }
}
