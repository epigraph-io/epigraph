//! Edge restriction reads a source's stored `claims.open_world_mass`
//! closed-world (backlog 9ad84331).
//!
//! The DS cache writers now store the fold's open-world mass. The edge
//! reader cannot take it as ignorance yet (CDST Pl leaves complement mass out,
//! so it already reads as FALSE, and an edge BBA's `m(Ω, ~)` is normalised away
//! as conflict against the target: see
//! `edge_factor::EDGE_RESTRICTION_READS_OPEN_WORLD`). These tests pin that a
//! source with complement mass builds exactly the edge factor the
//! closed-world reading (the column's old constant 0) built, so writing the
//! column does not move a served belief through an edge.

use std::collections::{BTreeMap, BTreeSet};

use epigraph_ds::mass::{FocalElement, MassFunction};
use epigraph_ds::{measures, FrameOfDiscernment};
use epigraph_engine::belief_profile::BeliefProfile;
use epigraph_engine::edge_factor::{
    build_edge_bba, edge_source_open_world, restrict_edge_source, EdgeBbaBuild, EdgeRestriction,
};

/// `(Bel, Pl, open_world_mass)` of the CDST source `{T .5, ~{F} .2,
/// m(Ω, ~) .1, Θ .2}`: Bel .5, Pl .7, open-world .3, wider than `Pl − Bel`.
fn cdst_source() -> (f64, f64, f64) {
    let frame = FrameOfDiscernment::new("ow_gate", vec!["T".into(), "F".into()]).unwrap();
    let mut masses = BTreeMap::new();
    masses.insert(FocalElement::positive(BTreeSet::from([0])), 0.5);
    masses.insert(FocalElement::negative(BTreeSet::from([1])), 0.2);
    masses.insert(FocalElement::missing(&frame), 0.1);
    masses.insert(FocalElement::theta(&frame), 0.2);
    let m = MassFunction::new(frame, masses).unwrap();
    let t = FocalElement::positive(BTreeSet::from([0]));
    (
        measures::belief(&m, &t),
        measures::plausibility(&m, &t),
        measures::open_world_mass(&m),
    )
}

#[test]
fn the_cdst_source_stores_more_open_world_mass_than_its_width() {
    let (bel, pl, ow) = cdst_source();
    assert!((bel - 0.5).abs() < 1e-12, "bel {bel}");
    assert!((pl - 0.7).abs() < 1e-12, "pl {pl}");
    assert!((ow - 0.3).abs() < 1e-12, "ow {ow}");
    assert!(ow > pl - bel, "the complement mass lies outside [Bel, Pl]");
}

#[test]
fn a_stored_open_world_mass_restricts_and_builds_like_the_closed_world_reading() {
    let profile = BeliefProfile::served();
    let (bel, pl, cdst_ow) = cdst_source();
    for rel in ["supports", "contradicts"] {
        let closed = restrict_edge_source((bel, pl, Some(0.0)), rel, profile);
        assert!(
            matches!(closed, EdgeRestriction::Restricted(_)),
            "{rel}: PREMISE: a real factor, not vacuous: {closed:?}"
        );
        for ow in [cdst_ow, 0.2, 0.1] {
            assert_eq!(
                restrict_edge_source((bel, pl, Some(ow)), rel, profile),
                closed,
                "{rel}, stored open-world {ow}: restriction reads it closed-world"
            );
            for is_intra in [false, true] {
                let built = build_edge_bba((bel, pl, Some(ow)), rel, is_intra, 0.3, profile)
                    .expect("build");
                assert_eq!(
                    built,
                    build_edge_bba((bel, pl, Some(0.0)), rel, is_intra, 0.3, profile)
                        .expect("build"),
                    "{rel}, stored open-world {ow}, intra {is_intra}: the stored edge row"
                );
                let EdgeBbaBuild::Built(row) = built else {
                    panic!("{rel}: not built: {built:?}");
                };
                let keys = row.masses_json.as_object().expect("masses object");
                assert!(
                    keys.keys().all(|k| !k.starts_with('~')),
                    "{rel}: no complement mass on the edge BBA: {}",
                    row.masses_json
                );
            }
        }
    }
}

#[test]
fn a_source_with_no_stored_value_keeps_the_profile_default() {
    let profile = BeliefProfile::served();
    let expected = 0.2 * profile.edge_factor.open_world_fraction_default;
    let got = edge_source_open_world(0.5, 0.7, None, profile);
    assert!((got - expected).abs() < 1e-12, "got {got}, want {expected}");
    assert!(expected > 0.0, "PREMISE: the default is not 0");
    assert_ne!(
        restrict_edge_source((0.5, 0.7, None), "supports", profile),
        restrict_edge_source((0.5, 0.7, Some(0.0)), "supports", profile),
        "no stored value is not the closed-world reading"
    );
}
