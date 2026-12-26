//! Competition inside an alternative set, as the sheaf scan reads it.
//!
//! Claims joined by `alternative_of` are rivals: parallel routes to one goal,
//! each usually carrying `contradicts` edges from the others beside its own
//! supporting evidence. The rivals' contradictions hold such a claim's belief
//! down, so it sits below the floor its supporters set, and a scan that knows
//! nothing of the set reports every supporting edge as an obstruction. That
//! gap is the competition itself, not a dispute about the evidence.
//!
//! The scan therefore takes such a shortfall out of its obstructions and its
//! inconsistency totals and reports it separately, with the rivals that
//! explain it. CDST BP makes the matching choice for rival SUPPORTERS of one
//! target (`epigraph_ds::combination::combine_alternative_set`): it does not
//! treat members of a set as independent sources.
//!
//! # When a shortfall is competition
//!
//! A claim's Bel-floor shortfall is competition only when ALL of this holds:
//!
//! * the claim is itself disbelieved to some degree: `1 - Pl` is above
//!   [`MIN_TRANSMITTED_DISBELIEF`]. A claim nothing speaks against is merely
//!   stale, and stays reported;
//! * a member of its alternative set contradicts or refutes it (either
//!   direction: mutual exclusion is symmetric in the scan) and transmits
//!   disbelief, `Bel * factor`, above the same bound;
//! * NO claim outside the set does. One outside contradicter is a dispute the
//!   set does not explain, so the shortfall stays reported;
//! * the supporter is not itself a member of the set.
//!
//! Only a positive edge's floor is set aside. A contradiction between two
//! rivals that are both believed is still an obstruction.
//!
//! This changes what the scan REPORTS. It reads and writes no stored belief,
//! and belief propagation does not use it.

use std::collections::{BTreeSet, HashMap};

use serde::Serialize;
use uuid::Uuid;

use crate::cdst_bp::AltSetMembership;
use crate::cdst_sheaf::{compute_cdst_cohomology, CdstSheafCohomology, CdstSheafObstruction};
use crate::epistemic_interval::EpistemicInterval;
use crate::sheaf::{restriction_kind_with_profile, RestrictionKind, RestrictionProfile};

/// Disbelief at or below this does not count, whether a contradicter
/// transmits it or a claim holds it: the cohomology scan's default tolerance.
/// Not calibrated.
pub const MIN_TRANSMITTED_DISBELIEF: f64 = 0.05;

/// A supporting edge whose shortfall is competition.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EdgeCompetition {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
    /// How far the target's Bel sits below the edge's floor.
    pub shortfall: f64,
    /// The members of the target's alternative set that contradict it, by id.
    pub rival_ids: Vec<Uuid>,
}

/// A claim whose shortfall against its supporters is competition.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NodeCompetition {
    pub node_id: Uuid,
    /// How far the claim's Bel sits below its strongest supporter's floor.
    pub shortfall: f64,
    /// The members of its alternative set that contradict it, by id.
    pub rival_ids: Vec<Uuid>,
}

/// The claims at either end of a contradicting or refuting edge among
/// `(source, target, relationship)`: the only ones whose alternative set the
/// scan needs to load.
#[must_use]
pub fn contradicted_claims<'a>(
    edges: impl IntoIterator<Item = (Uuid, Uuid, &'a str)>,
) -> Vec<Uuid> {
    let profile = RestrictionProfile::scientific();
    let ends: BTreeSet<Uuid> = edges
        .into_iter()
        .filter(|(_, _, relationship)| {
            matches!(
                restriction_kind_with_profile(relationship, &profile),
                RestrictionKind::Negative(_)
            )
        })
        .flat_map(|(source, target, _)| [source, target])
        .collect();
    ends.into_iter().collect()
}

/// The rivals that explain why `claim` is held down, by id; empty when its
/// alternative set does not (module docs). `contradicters` are the claims at
/// the other end of its negative edges, each with its interval and the edge's
/// factor.
pub(crate) fn competing_rivals(
    claim: Uuid,
    interval: &EpistemicInterval,
    contradicters: &[(Uuid, EpistemicInterval, f64)],
    sets: &AltSetMembership,
) -> Vec<Uuid> {
    let Some(set) = sets.get(&claim) else {
        return Vec::new();
    };
    if 1.0 - interval.pl <= MIN_TRANSMITTED_DISBELIEF {
        return Vec::new();
    }
    let bearing: BTreeSet<Uuid> = contradicters
        .iter()
        .filter(|(_, other, factor)| other.bel * factor > MIN_TRANSMITTED_DISBELIEF)
        .map(|(id, _, _)| *id)
        .collect();
    if bearing.iter().any(|id| !set.contains(id)) {
        return Vec::new();
    }
    bearing.into_iter().collect()
}

/// [`compute_cdst_cohomology`], with every supporting edge whose shortfall is
/// competition inside its target's alternative set taken out of the
/// obstructions, the H1 sums and the counts by kind, and returned separately,
/// largest shortfall first.
///
/// `edge_count` still counts every edge scanned, so it equals `h0`, the
/// obstructions and the competition list together. With no alternative set
/// the result is [`compute_cdst_cohomology`]'s. `profile` must be the one the
/// obstructions were computed with.
#[must_use]
pub fn compute_cdst_cohomology_with_alternatives(
    obstructions: Vec<CdstSheafObstruction>,
    threshold: f64,
    profile: &RestrictionProfile,
    sets: &AltSetMembership,
) -> (CdstSheafCohomology, Vec<EdgeCompetition>) {
    let edge_count = obstructions.len();
    let mut contradicters: HashMap<Uuid, Vec<(Uuid, EpistemicInterval, f64)>> = HashMap::new();
    for o in &obstructions {
        if let RestrictionKind::Negative(factor) =
            restriction_kind_with_profile(&o.relationship, profile)
        {
            contradicters.entry(o.target_id).or_default().push((
                o.source_id,
                o.source_interval,
                factor,
            ));
            contradicters.entry(o.source_id).or_default().push((
                o.target_id,
                o.target_interval,
                factor,
            ));
        }
    }

    let mut kept = Vec::with_capacity(edge_count);
    let mut competition = Vec::new();
    for o in obstructions {
        let positive = matches!(
            restriction_kind_with_profile(&o.relationship, profile),
            RestrictionKind::Positive(_)
        );
        let from_rival = sets
            .get(&o.target_id)
            .is_some_and(|set| set.contains(&o.source_id));
        let rival_ids = if positive && !from_rival && o.interval_inconsistency > threshold {
            contradicters.get(&o.target_id).map_or_else(Vec::new, |c| {
                competing_rivals(o.target_id, &o.target_interval, c, sets)
            })
        } else {
            Vec::new()
        };
        if rival_ids.is_empty() {
            kept.push(o);
        } else {
            competition.push(EdgeCompetition {
                source_id: o.source_id,
                target_id: o.target_id,
                relationship: o.relationship,
                shortfall: o.interval_inconsistency,
                rival_ids,
            });
        }
    }
    competition.sort_by(|a, b| {
        b.shortfall
            .total_cmp(&a.shortfall)
            .then((a.target_id, a.source_id).cmp(&(b.target_id, b.source_id)))
    });

    let mut cohomology = compute_cdst_cohomology(kept, threshold);
    cohomology.edge_count = edge_count;
    if edge_count > 0 {
        cohomology.h1_normalized = cohomology.h1 / edge_count as f64;
    }
    (cohomology, competition)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdst_sheaf::{
        build_cdst_sections, build_cdst_sections_with_alternatives,
        compute_cdst_edge_inconsistency, NeighborRow,
    };

    const ROUTE: Uuid = Uuid::from_u128(1);
    const RIVAL: Uuid = Uuid::from_u128(2);
    const EVIDENCE: Uuid = Uuid::from_u128(3);
    const OUTSIDER: Uuid = Uuid::from_u128(4);

    type Edge = (Uuid, Uuid, &'static str);

    /// Evidence for the route, and a rival route contradicting it.
    const RIVALRY: [Edge; 2] = [(EVIDENCE, ROUTE, "supports"), (RIVAL, ROUTE, "contradicts")];

    fn iv(bel: f64, pl: f64) -> EpistemicInterval {
        EpistemicInterval::new(bel, pl, 0.0)
    }

    /// The route is held down (Bel 0.1, Pl 0.6) under evidence whose floor
    /// is 0.8 * 0.9 = 0.72, a shortfall of 0.62.
    fn beliefs() -> HashMap<Uuid, EpistemicInterval> {
        HashMap::from([
            (ROUTE, iv(0.1, 0.6)),
            (RIVAL, iv(0.4, 0.7)),
            (EVIDENCE, iv(0.9, 0.9)),
            (OUTSIDER, iv(0.4, 0.7)),
        ])
    }

    fn sets(ids: &[Uuid]) -> AltSetMembership {
        ids.iter()
            .map(|id| (*id, ids.iter().copied().filter(|o| o != id).collect()))
            .collect()
    }

    fn scan(
        edges: &[Edge],
        beliefs: &HashMap<Uuid, EpistemicInterval>,
        sets: &AltSetMembership,
    ) -> (CdstSheafCohomology, Vec<EdgeCompetition>) {
        let profile = RestrictionProfile::scientific();
        let obstructions = edges
            .iter()
            .map(|(s, t, rel)| {
                compute_cdst_edge_inconsistency(*s, *t, beliefs[s], beliefs[t], rel, &profile)
            })
            .collect();
        compute_cdst_cohomology_with_alternatives(obstructions, 0.05, &profile, sets)
    }

    fn rows(edges: &[Edge], beliefs: &HashMap<Uuid, EpistemicInterval>) -> Vec<NeighborRow> {
        let row = |claim: Uuid, neighbor: Uuid, rel: &str, outgoing| NeighborRow {
            claim_id: claim,
            local: beliefs[&claim],
            neighbor_id: neighbor,
            neighbor: beliefs[&neighbor],
            relationship: rel.to_string(),
            outgoing,
        };
        edges
            .iter()
            .flat_map(|(s, t, rel)| [row(*s, *t, rel, true), row(*t, *s, rel, false)])
            .collect()
    }

    /// The route's radius and its competition entry in the node scan.
    fn node_scan(
        edges: &[Edge],
        beliefs: &HashMap<Uuid, EpistemicInterval>,
        sets: &AltSetMembership,
    ) -> (f64, Option<NodeCompetition>) {
        let (sections, competition) = build_cdst_sections_with_alternatives(
            &rows(edges, beliefs),
            &RestrictionProfile::scientific(),
            sets,
        );
        let radius = sections
            .iter()
            .find(|s| s.node_id == ROUTE)
            .expect("the route has a section")
            .consistency_radius;
        (radius, competition.into_iter().find(|c| c.node_id == ROUTE))
    }

    /// Both scans still report the route's shortfall as an inconsistency.
    fn assert_still_reported(
        why: &str,
        edges: &[Edge],
        beliefs: &HashMap<Uuid, EpistemicInterval>,
        sets: &AltSetMembership,
    ) {
        let (c, competition) = scan(edges, beliefs, sets);
        assert!(competition.is_empty(), "{why}: {competition:?}");
        assert!(
            c.obstructions
                .iter()
                .any(|o| o.target_id == ROUTE && o.interval_inconsistency > 0.5),
            "{why}: the edge scan must report the shortfall"
        );
        let (radius, node) = node_scan(edges, beliefs, sets);
        assert_eq!(node, None, "{why}");
        assert!(radius > 0.5, "{why}: radius {radius}");
    }

    #[test]
    fn a_shortfall_its_rivals_explain_is_competition_not_an_obstruction() {
        let set = sets(&[ROUTE, RIVAL]);
        let (c, competition) = scan(&RIVALRY, &beliefs(), &set);
        assert!(c.obstructions.is_empty(), "{:?}", c.obstructions);
        assert_eq!((c.edge_count, c.h0), (2, 1));
        assert!(c.h1.abs() < 1e-12, "h1 {}", c.h1);
        assert_eq!(competition.len(), 1);
        assert_eq!(
            (competition[0].source_id, competition[0].target_id),
            (EVIDENCE, ROUTE)
        );
        assert_eq!(competition[0].rival_ids, vec![RIVAL]);
        assert!((competition[0].shortfall - 0.62).abs() < 1e-9);

        let (radius, node) = node_scan(&RIVALRY, &beliefs(), &set);
        assert!(radius.abs() < 1e-12, "radius {radius}");
        let node = node.expect("the node scan names the competition");
        assert_eq!(node.rival_ids, vec![RIVAL]);
        assert!((node.shortfall - 0.62).abs() < 1e-9);
    }

    /// Mutual exclusion is symmetric, so an edge the route points at its
    /// rival counts as one from it, in either case.
    #[test]
    fn the_rivals_contradiction_counts_in_either_direction() {
        let edges = [(EVIDENCE, ROUTE, "SUPPORTS"), (ROUTE, RIVAL, "CONTRADICTS")];
        let set = sets(&[ROUTE, RIVAL]);
        assert_eq!(scan(&edges, &beliefs(), &set).1.len(), 1);
        assert!(node_scan(&edges, &beliefs(), &set).1.is_some());
    }

    #[test]
    fn a_shortfall_the_set_does_not_explain_is_still_reported() {
        let set = sets(&[ROUTE, RIVAL]);
        assert_still_reported("no alternative set", &RIVALRY, &beliefs(), &sets(&[]));
        assert_still_reported(
            "the contradicter is no alternative",
            &RIVALRY,
            &beliefs(),
            &sets(&[ROUTE, OUTSIDER]),
        );
        assert_still_reported("no rival contradicts it", &RIVALRY[..1], &beliefs(), &set);
        assert_still_reported(
            "a claim outside the set contradicts it too",
            &[RIVALRY[0], RIVALRY[1], (OUTSIDER, ROUTE, "refutes")],
            &beliefs(),
            &set,
        );
        let mut weak = beliefs();
        weak.insert(RIVAL, iv(0.05, 1.0));
        assert_still_reported("the rival transmits next to nothing", &RIVALRY, &weak, &set);
        let mut stale = beliefs();
        stale.insert(ROUTE, iv(0.1, 1.0));
        assert_still_reported("nothing speaks against the route", &RIVALRY, &stale, &set);
        assert_still_reported(
            "the supporter is itself an alternative",
            &RIVALRY,
            &beliefs(),
            &sets(&[ROUTE, RIVAL, EVIDENCE]),
        );
    }

    /// An outside contradicter nothing believes is no dispute.
    #[test]
    fn a_disbelieved_outside_contradicter_does_not_count() {
        let edges = [RIVALRY[0], RIVALRY[1], (OUTSIDER, ROUTE, "contradicts")];
        let mut b = beliefs();
        b.insert(OUTSIDER, iv(0.0, 0.3));
        let (_, competition) = scan(&edges, &b, &sets(&[ROUTE, RIVAL]));
        assert_eq!(competition.len(), 1);
        assert_eq!(competition[0].rival_ids, vec![RIVAL]);
    }

    /// Only a supporter's floor is set aside, not a frame's disagreement.
    #[test]
    fn a_frame_edge_into_a_contested_claim_is_still_an_obstruction() {
        let edges = [RIVALRY[0], RIVALRY[1], (OUTSIDER, ROUTE, "frame_validates")];
        let (c, competition) = scan(&edges, &beliefs(), &sets(&[ROUTE, RIVAL]));
        assert_eq!(competition.len(), 1);
        assert_eq!(competition[0].source_id, EVIDENCE);
        assert_eq!(c.obstructions.len(), 1);
        assert_eq!(c.obstructions[0].relationship, "frame_validates");
    }

    /// `corroborates` floors both ends of the edge for the node scan, while
    /// the edge scan scores the stored target only.
    #[test]
    fn a_corroborating_edge_competes_at_the_end_each_scan_scores() {
        let set = sets(&[ROUTE, RIVAL]);
        let into = [(EVIDENCE, ROUTE, "corroborates"), RIVALRY[1]];
        assert_eq!(scan(&into, &beliefs(), &set).1.len(), 1);
        let (radius, node) = node_scan(&into, &beliefs(), &set);
        assert!(radius.abs() < 1e-12 && node.is_some(), "radius {radius}");

        let out_of = [(ROUTE, EVIDENCE, "corroborates"), RIVALRY[1]];
        let (c, competition) = scan(&out_of, &beliefs(), &set);
        assert!(c.obstructions.is_empty() && competition.is_empty());
        let (radius, node) = node_scan(&out_of, &beliefs(), &set);
        assert!(radius.abs() < 1e-12 && node.is_some(), "radius {radius}");

        // The contested end being the source excuses nothing at the target.
        let mut b = beliefs();
        b.insert(ROUTE, iv(0.5, 0.6));
        b.insert(EVIDENCE, iv(0.1, 0.9));
        let (c, competition) = scan(&out_of, &b, &set);
        assert!(competition.is_empty());
        assert!(c.obstructions.iter().any(|o| o.target_id == EVIDENCE));
    }

    /// Two believed rivals that contradict each other are a finding.
    #[test]
    fn a_contradiction_between_believed_rivals_is_still_an_obstruction() {
        let mut b = beliefs();
        b.insert(ROUTE, iv(0.9, 0.9));
        b.insert(RIVAL, iv(0.9, 0.9));
        let set = sets(&[ROUTE, RIVAL]);
        let (c, competition) = scan(&RIVALRY, &b, &set);
        assert!(competition.is_empty());
        assert_eq!(c.obstructions.len(), 1);
        assert_eq!(c.obstructions[0].relationship, "contradicts");
        assert!(node_scan(&RIVALRY, &b, &set).0 > 0.5);
    }

    /// A rival's own support is not set aside by the node scan: its floor
    /// is scored beside the competition the other supporters lose to.
    #[test]
    fn only_supporters_outside_the_set_are_set_aside() {
        let third = Uuid::from_u128(5);
        let mut b = beliefs();
        b.insert(third, iv(0.5, 0.6));
        let edges = [RIVALRY[0], RIVALRY[1], (third, ROUTE, "supports")];
        let (radius, node) = node_scan(&edges, &b, &sets(&[ROUTE, RIVAL, third]));
        assert!((radius - 0.3).abs() < 1e-9, "0.8 * 0.5 - 0.1, got {radius}");
        assert!((node.expect("competition").shortfall - 0.62).abs() < 1e-9);
    }

    #[test]
    fn without_alternative_sets_the_scans_are_unchanged() {
        let b = beliefs();
        let edges = [RIVALRY[0], RIVALRY[1], (OUTSIDER, ROUTE, "frame_validates")];
        let profile = RestrictionProfile::scientific();
        let obstructions: Vec<_> = edges
            .iter()
            .map(|(s, t, rel)| compute_cdst_edge_inconsistency(*s, *t, b[s], b[t], rel, &profile))
            .collect();
        let plain = compute_cdst_cohomology(obstructions.clone(), 0.05);
        let (aware, competition) =
            compute_cdst_cohomology_with_alternatives(obstructions, 0.05, &profile, &sets(&[]));
        assert!(competition.is_empty());
        assert_eq!(format!("{plain:?}"), format!("{aware:?}"));
        let rows = rows(&edges, &b);
        let (sections, nodes) = build_cdst_sections_with_alternatives(&rows, &profile, &sets(&[]));
        assert!(nodes.is_empty());
        assert_eq!(
            format!("{:?}", build_cdst_sections(&rows, &profile)),
            format!("{sections:?}")
        );
    }

    #[test]
    fn only_the_ends_of_negative_edges_need_their_sets() {
        let edges = [
            (EVIDENCE, ROUTE, "supports"),
            (RIVAL, ROUTE, "CONTRADICTS"),
            (OUTSIDER, RIVAL, "refutes"),
        ];
        assert_eq!(contradicted_claims(edges), vec![ROUTE, RIVAL, OUTSIDER]);
    }
}
