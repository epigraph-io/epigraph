//! Agent assessments grouped by the model family behind them (backlog
//! c308b118): a CANDIDATE fold, for measurement only.
//!
//! **No served path calls this module.** Every read and every cache write
//! folds with [`crate::source_dependence::combine_with_owner_dependence`],
//! which knows a BBA's source and the human its agent acts for, not its model.
//! The read-only `model_dependence_census` binary folds the same inputs both
//! ways to report what grouping by model would change.
//!
//! # The candidate rule
//!
//! It adds one partition after the same-source and same-human rules:
//!
//! * Only a BBA that is an agent's own number
//!   ([`crate::calibration::AGENT_ASSESSMENT_EVIDENCE_TYPE`]) is grouped. Any
//!   other BBA (measurement, edge factor, dataset, check) folds as it does
//!   today, except inside a same-human group, below.
//! * Assessments of one model family are dependent: each unit's own fold is
//!   one input of Denoeux's cautious rule, and only the reductions of
//!   different families meet under Dempster's rule.
//! * An assessment whose family is unknown is dependent on every other
//!   assessment on the claim, so one such BBA puts all of them in one group.
//!
//! A unit is one agent's assessments, or one same-human sibling group already
//! reduced by the served rule. Such a group can also hold BBAs that are not
//! assessments. They cannot be taken out again without losing the same-human
//! rule, so the whole reduction joins the model group, which can only count
//! that evidence for less. [`ModelFold::mixed_owner_units`] counts these.
//!
//! [`AssessmentScope`] says what happens WITHIN one agent, where the served
//! fold lets distinct sources reinforce.

use std::collections::{BTreeSet, HashMap, HashSet};

use uuid::Uuid;

use epigraph_ds::{DsError, FocalElement, MassFunction};

use crate::source_dependence::{
    cautious_reduce, combine_with_owner_dependence, combine_with_source_dependence,
    dempster_across_items, owner_dependence_inputs, same_source_slots, simple_support_focus,
    BbaSource, SourceKey,
};

/// Whether a BBA is an agent's own number, and whose model gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Testimony {
    /// Not an agent assessment: never grouped by model.
    NotAssessment,
    /// An agent assessment, with its model family (`None` = unknown).
    Assessment(Option<String>),
}

/// How far the dependence of one model's assessments reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentScope {
    /// Between agents only: one agent's assessments from distinct sources
    /// reinforce each other as they do today, and agents of one family do not.
    AcrossAgents,
    /// Every assessment of one family, one agent's own included.
    EveryAssessment,
}

/// The candidate fold of a claim's BBAs.
#[derive(Debug, Clone)]
pub struct ModelFold {
    pub combined: MassFunction,
    /// Dependent groups reduced by the model rule: groups of units, and under
    /// [`AssessmentScope::EveryAssessment`] each agent whose own assessments
    /// were reduced. 0 means `combined` IS the served fold.
    pub reduced_groups: usize,
    /// Groups the cautious rule is not defined on (total conflict, or a frame
    /// above its size limit), folded as independent as the served rule does.
    pub undefined_groups: usize,
    /// Same-human units that joined a model group while also holding a BBA
    /// that is not an assessment.
    pub mixed_owner_units: usize,
}

type Item = (BbaSource, Testimony, MassFunction);

/// The families of one unit's assessments (`None` = an unknown one).
type Families = BTreeSet<Option<String>>;

/// One input of the model partition.
struct Unit {
    families: Families,
    members: Vec<MassFunction>,
    mixed_owner: bool,
    /// Positions of its BBAs in the list outside the same-human groups
    /// (empty for a same-human unit).
    rest: Vec<usize>,
}

/// Fold already-discounted BBAs under the candidate rule. With no group to
/// reduce it returns the served fold itself.
///
/// It reports no conflict value: how the served conflict would count a model
/// group is part of the rule's rollout, not of this measurement.
///
/// # Errors
/// Propagates `DsError` from the cautious or Dempster folds, including the
/// error of an empty `items`.
pub fn fold_with_model_dependence(
    items: Vec<Item>,
    scope: AssessmentScope,
    conflict_threshold: f64,
) -> Result<ModelFold, DsError> {
    let served: Vec<(BbaSource, MassFunction)> = items
        .iter()
        .map(|(s, _, m)| (s.clone(), m.clone()))
        .collect();
    let mut reduced_groups = 0;
    let mut undefined_groups = 0;
    let items = match scope {
        AssessmentScope::AcrossAgents => items,
        AssessmentScope::EveryAssessment => {
            reduce_within_agents(items, &mut reduced_groups, &mut undefined_groups)?
        }
    };

    let (rest, owner_groups) = split_owner_groups(items);
    let mut inputs_after_rest: Vec<MassFunction> = Vec::new();
    let mut units = agent_units(&rest, conflict_threshold)?;
    for group in owner_groups {
        let families = families_of(&group);
        let mixed = group.iter().any(|(_, t, _)| *t == Testimony::NotAssessment);
        let rows = group.into_iter().map(|(s, _, m)| (s, m)).collect();
        let reduced = owner_dependence_inputs(rows, conflict_threshold)?.inputs;
        if families.is_empty() {
            inputs_after_rest.extend(reduced);
        } else {
            units.push(Unit {
                families,
                members: reduced,
                mixed_owner: mixed,
                rest: Vec::new(),
            });
        }
    }

    let mut absorbed: HashSet<usize> = HashSet::new();
    let mut mixed_owner_units = 0;
    for group in dependent_groups(units) {
        if group.len() > 1 {
            let members: Vec<MassFunction> = group.iter().flat_map(|u| u.members.clone()).collect();
            if let Some((reduced, _)) = cautious_reduce(&members)? {
                reduced_groups += 1;
                mixed_owner_units += group.iter().filter(|u| u.mixed_owner).count();
                absorbed.extend(group.iter().flat_map(|u| u.rest.iter().copied()));
                inputs_after_rest.push(reduced);
                continue;
            }
            undefined_groups += 1;
        }
        // Not reduced: an agent's BBAs stay in `rest`, a same-human unit is
        // the served rule's own input.
        for unit in group.into_iter().filter(|u| u.rest.is_empty()) {
            inputs_after_rest.extend(unit.members);
        }
    }

    let combined = if reduced_groups == 0 {
        combine_with_owner_dependence(served, conflict_threshold)?.0
    } else {
        let left: Vec<(Option<SourceKey>, MassFunction)> = rest
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !absorbed.contains(i))
            .map(|(_, (s, _, m))| (s.source, m))
            .collect();
        let mut inputs = same_source_slots(left)?;
        inputs.extend(inputs_after_rest);
        dempster_across_items(inputs, conflict_threshold)?.0
    };
    Ok(ModelFold {
        combined,
        reduced_groups,
        undefined_groups,
        mixed_owner_units,
    })
}

fn families_of(items: &[Item]) -> Families {
    items
        .iter()
        .filter_map(|(_, t, _)| match t {
            Testimony::Assessment(f) => Some(f.clone()),
            Testimony::NotAssessment => None,
        })
        .collect()
}

/// The same-source slot of a BBA ([`same_source_slots`]), if it has one.
fn slot_of(source: &BbaSource, m: &MassFunction) -> Option<(SourceKey, FocalElement)> {
    Some((source.source.clone()?, simple_support_focus(m)?))
}

/// The positions in `items` of each agent's assessments, in first-appearance
/// order. A BBA that is not an assessment but repeats the source of one (the
/// served rule folds the two as one) goes with it. An assessment that names no
/// agent stands alone.
fn assessments_by_agent(items: &[Item]) -> Vec<Vec<usize>> {
    let slots: HashSet<(SourceKey, FocalElement)> = items
        .iter()
        .filter(|(_, t, _)| *t != Testimony::NotAssessment)
        .filter_map(|(s, _, m)| slot_of(s, m))
        .collect();
    let mut out: Vec<Vec<usize>> = Vec::new();
    let mut place: HashMap<Uuid, usize> = HashMap::new();
    for (i, (source, testimony, m)) in items.iter().enumerate() {
        let joins = *testimony != Testimony::NotAssessment
            || slot_of(source, m).is_some_and(|k| slots.contains(&k));
        if !joins {
            continue;
        }
        match source.agent_id {
            Some(agent) => {
                let at = *place.entry(agent).or_insert_with(|| {
                    out.push(Vec::new());
                    out.len() - 1
                });
                out[at].push(i);
            }
            None => out.push(vec![i]),
        }
    }
    out
}

/// Replace each agent's assessments by their one cautious reduction
/// ([`AssessmentScope::EveryAssessment`]): an agent is one model, so they are
/// one family. An agent with a single assessment slot is left as it is.
fn reduce_within_agents(
    items: Vec<Item>,
    reduced_groups: &mut usize,
    undefined_groups: &mut usize,
) -> Result<Vec<Item>, DsError> {
    let mut replaced: HashMap<usize, Item> = HashMap::new();
    let mut absorbed: HashSet<usize> = HashSet::new();
    for at in assessments_by_agent(&items) {
        let rows: Vec<Item> = at.iter().map(|&i| items[i].clone()).collect();
        let slots = same_source_slots(
            rows.iter()
                .map(|(s, _, m)| (s.source.clone(), m.clone()))
                .collect(),
        )?;
        if slots.len() <= 1 {
            continue;
        }
        let Some((reduced, _)) = cautious_reduce(&slots)? else {
            *undefined_groups += 1;
            continue;
        };
        *reduced_groups += 1;
        // One agent's assessments carry one family: its own.
        let family = families_of(&rows).into_iter().next().flatten();
        let source = BbaSource {
            source: None,
            ..rows[0].0.clone()
        };
        absorbed.extend(at.iter().copied());
        replaced.insert(at[0], (source, Testimony::Assessment(family), reduced));
    }
    Ok(items
        .into_iter()
        .enumerate()
        .filter_map(|(i, item)| match replaced.remove(&i) {
            Some(reduced) => Some(reduced),
            None => (!absorbed.contains(&i)).then_some(item),
        })
        .collect())
}

/// Split off each owner that at least two distinct agents speak for, as the
/// served same-human rule does; everything else keeps its order.
fn split_owner_groups(items: Vec<Item>) -> (Vec<Item>, Vec<Vec<Item>>) {
    let mut agents: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    for (s, _, _) in &items {
        if let (Some(owner), Some(agent)) = (s.owner_id, s.agent_id) {
            agents.entry(owner).or_default().insert(agent);
        }
    }
    let mut rest = Vec::new();
    let mut groups: Vec<Vec<Item>> = Vec::new();
    let mut place: HashMap<Uuid, usize> = HashMap::new();
    for item in items {
        let owner = item
            .0
            .owner_id
            .filter(|o| item.0.agent_id.is_some() && agents.get(o).is_some_and(|a| a.len() > 1));
        match owner {
            Some(owner) => {
                let at = *place.entry(owner).or_insert_with(|| {
                    groups.push(Vec::new());
                    groups.len() - 1
                });
                groups[at].push(item);
            }
            None => rest.push(item),
        }
    }
    (rest, groups)
}

/// One unit per agent with an assessment outside the same-human groups: the
/// agent's own fold of its assessments, under the served rules.
fn agent_units(rest: &[Item], conflict_threshold: f64) -> Result<Vec<Unit>, DsError> {
    assessments_by_agent(rest)
        .into_iter()
        .map(|at| {
            let rows: Vec<Item> = at.iter().map(|&i| rest[i].clone()).collect();
            let families = families_of(&rows);
            let (fold, _) = combine_with_source_dependence(
                rows.into_iter().map(|(s, _, m)| (s.source, m)).collect(),
                conflict_threshold,
            )?;
            Ok(Unit {
                families,
                members: vec![fold],
                mixed_owner: false,
                rest: at,
            })
        })
        .collect()
}

/// Group units that share a family. One unknown family links them all.
fn dependent_groups(units: Vec<Unit>) -> Vec<Vec<Unit>> {
    if units.iter().any(|u| u.families.contains(&None)) {
        return vec![units];
    }
    let mut groups: Vec<(Families, Vec<Unit>)> = Vec::new();
    for unit in units {
        // A unit can carry several families (agents of one human on different
        // models), so it can join groups that were apart until now.
        let (linked, mut apart): (Vec<_>, Vec<_>) = groups
            .into_iter()
            .partition(|(families, _)| !families.is_disjoint(&unit.families));
        let mut families = unit.families.clone();
        let mut members = Vec::new();
        for (f, m) in linked {
            families.extend(f);
            members.extend(m);
        }
        members.push(unit);
        apart.push((families, members));
        groups = apart;
    }
    groups.into_iter().map(|(_, members)| members).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_ds::{combination, measures, FrameOfDiscernment};

    const K: f64 = 0.9;
    use AssessmentScope::{AcrossAgents, EveryAssessment};

    fn support(idx: usize, mass: f64) -> MassFunction {
        let frame =
            FrameOfDiscernment::new("binary_truth", vec!["TRUE".into(), "FALSE".into()]).unwrap();
        MassFunction::simple(frame, BTreeSet::from([idx]), mass).unwrap()
    }

    fn by(agent: u128, owner: u128, url: Option<&str>) -> BbaSource {
        let agent_id = Uuid::from_u128(agent);
        BbaSource {
            agent_id: Some(agent_id),
            owner_id: Some(Uuid::from_u128(owner)),
            source: url.map(|u| SourceKey {
                agent_id,
                source_url: u.to_string(),
            }),
        }
    }

    fn says(family: &str) -> Testimony {
        Testimony::Assessment(Some(family.to_string()))
    }

    fn bel(items: &[Item], scope: AssessmentScope) -> (f64, ModelFold) {
        let fold = fold_with_model_dependence(items.to_vec(), scope, K).unwrap();
        let target = FocalElement::positive(BTreeSet::from([0]));
        (measures::belief(&fold.combined, &target), fold)
    }

    fn served_bel(items: &[Item]) -> f64 {
        let items = items.iter().map(|(s, _, m)| (s.clone(), m.clone()));
        let (m, _) = combine_with_owner_dependence(items.collect(), K).unwrap();
        measures::belief(&m, &FocalElement::positive(BTreeSet::from([0])))
    }

    fn near(got: f64, want: f64) {
        assert!((got - want).abs() < 1e-9, "got {got}, want {want}");
    }

    #[test]
    fn three_agents_of_one_family_are_worth_one() {
        let items: Vec<Item> = (1..=3)
            .map(|a| (by(a, a, None), says("claude"), support(0, 0.8)))
            .collect();
        near(served_bel(&items), 1.0 - 0.2_f64.powi(3));
        for scope in [AcrossAgents, EveryAssessment] {
            let (b, fold) = bel(&items, scope);
            near(b, 0.8);
            assert_eq!(fold.reduced_groups, 1);
        }
    }

    #[test]
    fn two_families_still_reinforce_and_keep_the_served_value() {
        let items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.8)),
            (by(2, 2, None), says("gpt"), support(0, 0.8)),
        ];
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, 0.96);
        assert_eq!(fold.reduced_groups, 0);
        // A second claude agent adds nothing to that.
        let mut three = items;
        three.push((by(3, 3, None), says("claude"), support(0, 0.5)));
        near(served_bel(&three), 0.98);
        near(bel(&three, AcrossAgents).0, 0.96);
    }

    #[test]
    fn an_unknown_model_is_dependent_on_every_assessment() {
        let items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.8)),
            (by(2, 2, None), says("gpt"), support(0, 0.8)),
            (by(3, 3, None), Testimony::Assessment(None), support(0, 0.3)),
        ];
        near(bel(&items, AcrossAgents).0, 0.8);
    }

    #[test]
    fn other_evidence_still_reinforces() {
        let mut items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.8)),
            (by(2, 2, None), says("claude"), support(0, 0.8)),
            (by(3, 3, None), Testimony::NotAssessment, support(0, 0.5)),
            // The first agent's own measurement is not an assessment either.
            (by(1, 1, None), Testimony::NotAssessment, support(0, 0.5)),
        ];
        near(bel(&items, AcrossAgents).0, 1.0 - 0.2 * 0.5 * 0.5);
        // With no two assessments left, nothing is grouped.
        items.remove(1);
        assert_eq!(bel(&items, AcrossAgents).1.reduced_groups, 0);
    }

    #[test]
    fn one_agents_own_sources_reinforce_only_across_agents() {
        let items = vec![
            (by(1, 1, Some("https://a")), says("claude"), support(0, 0.8)),
            (by(1, 1, Some("https://b")), says("claude"), support(0, 0.5)),
        ];
        near(bel(&items, AcrossAgents).0, 0.9);
        assert_eq!(bel(&items, AcrossAgents).1.reduced_groups, 0);
        near(bel(&items, EveryAssessment).0, 0.8);
        // Beside a second agent of the family: the first agent's fold is one
        // input, and the stronger input wins.
        let mut two = items;
        two.push((by(2, 2, None), says("claude"), support(0, 0.85)));
        near(bel(&two, AcrossAgents).0, 0.9);
        near(bel(&two, EveryAssessment).0, 0.85);
    }

    #[test]
    fn a_repeat_of_an_assessed_source_is_not_split_from_it() {
        // Served, the two rows on https://a are one slot of 0.8. Taking only
        // the assessment into the group would count the source twice.
        let items = vec![
            (by(1, 1, Some("https://a")), says("claude"), support(0, 0.8)),
            (
                by(1, 1, Some("https://a")),
                Testimony::NotAssessment,
                support(0, 0.7),
            ),
            (by(2, 2, None), says("claude"), support(0, 0.6)),
        ];
        near(bel(&items, AcrossAgents).0, 0.8);
    }

    #[test]
    fn a_same_human_group_joins_its_family_whole() {
        // Agents 1 and 2 act for one human; agent 3 for another.
        let items = vec![
            (by(1, 9, None), says("claude"), support(0, 0.8)),
            (by(1, 9, None), Testimony::NotAssessment, support(0, 0.5)),
            (by(2, 9, None), says("claude"), support(0, 0.6)),
            (by(3, 3, None), says("claude"), support(0, 0.7)),
        ];
        // The human's unit is max(1 - 0.2 * 0.5, 0.6) = 0.9.
        near(served_bel(&items), 1.0 - 0.1 * 0.3);
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, 0.9);
        assert_eq!((fold.reduced_groups, fold.mixed_owner_units), (1, 1));
        // Alone, the unit is the served rule's own.
        let (alone, fold) = bel(&items[..3], AcrossAgents);
        near(alone, served_bel(&items[..3]));
        assert_eq!(fold.reduced_groups, 0);
    }

    #[test]
    fn a_human_with_agents_on_two_families_links_them() {
        let items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.4)),
            (by(2, 2, None), says("gpt"), support(0, 0.6)),
            (by(3, 9, None), says("claude"), support(0, 0.7)),
            (by(4, 9, None), says("gpt"), support(0, 0.8)),
        ];
        near(bel(&items, AcrossAgents).0, 0.8);
        // Without that human, the two families are apart.
        near(bel(&items[..2], AcrossAgents).0, 0.76);
        assert_eq!(bel(&items[..2], AcrossAgents).1.reduced_groups, 0);
    }

    #[test]
    fn a_disagreement_within_a_family_stays_a_conflict() {
        // On a support and a refutation the cautious rule is the conjunctive
        // rule, so the group is worth exactly Dempster's fold of the two.
        let items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.8)),
            (by(2, 2, None), says("claude"), support(1, 0.5)),
        ];
        let (dempster, _) =
            combination::combine_multiple(&[support(0, 0.8), support(1, 0.5)], K).unwrap();
        let (b, fold) = bel(&items, AcrossAgents);
        near(
            b,
            measures::belief(&dempster, &FocalElement::positive(BTreeSet::from([0]))),
        );
        assert_eq!(fold.reduced_groups, 1);
    }

    #[test]
    fn a_group_the_cautious_rule_cannot_take_folds_as_served() {
        // Nine hypotheses: above the cautious rule's size limit.
        let names = (0..9).map(|i| format!("h{i}")).collect();
        let frame = FrameOfDiscernment::new("nine", names).unwrap();
        let m = MassFunction::simple(frame, BTreeSet::from([0]), 0.8).unwrap();
        let items = vec![
            (by(1, 1, None), says("claude"), m.clone()),
            (by(2, 2, None), says("claude"), m),
        ];
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, served_bel(&items));
        near(b, 0.96);
        assert_eq!((fold.reduced_groups, fold.undefined_groups), (0, 1));
    }
}
