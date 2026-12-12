//! The engine's per-relationship tables agree with the relation registry
//! (backlog 0bd0d926): `epigraph_core::relation_registry::REGISTRY` is the one
//! source of truth for a relation's PROV-O term and whether it moves belief.

use epigraph_core::relation_registry::REGISTRY;
use epigraph_engine::export::prov::relationship_to_prov_predicate;
use epigraph_engine::{restriction_kind, RestrictionKind};

/// Every registered relation exports under the PROV-O term the registry names
/// (and a relation the registry gives no term is not exported).
#[test]
fn the_prov_export_maps_each_relation_to_its_registered_term() {
    for spec in REGISTRY {
        assert_eq!(
            relationship_to_prov_predicate(spec.name),
            spec.prov_term,
            "{}: the export's PROV-O term differs from the registry's",
            spec.name
        );
    }
}

/// The sheaf transmits belief over exactly the registered relations that
/// move it: a structural verb's restriction map is neutral.
#[test]
fn the_sheaf_moves_belief_exactly_over_the_registered_movers() {
    for spec in REGISTRY {
        let transmits = restriction_kind(spec.name) != RestrictionKind::Neutral;
        assert_eq!(
            transmits, spec.moves_belief,
            "{}: the sheaf restriction disagrees with the registry's moves_belief",
            spec.name
        );
    }
}
