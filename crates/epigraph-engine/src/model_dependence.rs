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
//!   other BBA (measurement, edge factor, dataset, check) counts exactly as
//!   it does today.
//! * Assessments of one model family are dependent: they are combined by
//!   Denoeux's cautious rule, and only different families meet under
//!   Dempster's rule.
//! * An assessment whose family is unknown is dependent on every other
//!   assessment on the claim, so one such BBA puts all of them in one group.
//!
//! What is grouped is a SPEAKER: a human with every agent acting for it, or
//! an agent that acts for none. The served rules fold a speaker's BBAs to one,
//! and that fold can hold evidence that is not an assessment. So a group
//! combines cautiously only what each speaker's assessments add beyond its
//! other evidence, which itself counts in full
//! ([`epigraph_ds::combination::cautious_beyond`]). A speaker alone in its
//! family keeps its served fold.
//!
//! [`AssessmentScope`] says what happens WITHIN one agent, where the served
//! fold lets distinct sources reinforce.

use std::collections::{BTreeSet, HashMap};

use uuid::Uuid;

use epigraph_ds::{combination, DsError, MassFunction};

use crate::source_dependence::{
    cautious_reduce, combine_with_owner_dependence, dempster_across_items, regularized,
    simple_support_focus, BbaSource, MAX_CAUTIOUS_HYPOTHESES,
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
    /// Groups of two or more speakers reduced by the model rule.
    pub model_groups: usize,
    /// Agents whose own assessments were reduced
    /// ([`AssessmentScope::EveryAssessment`] only). With no reduction of
    /// either kind `combined` IS the served fold.
    pub agent_groups: usize,
    /// Reductions the cautious rule is not defined on (total conflict, or a
    /// frame above its size limit), folded as independent as the served rule
    /// does.
    pub undefined_groups: usize,
    /// A reduced group holds an assessment of unknown family.
    pub linked_by_unknown: bool,
    /// A reduced group holds a human whose agents run on several families,
    /// so all of those families are in one group.
    pub linked_by_human: bool,
}

type Item = (BbaSource, Testimony, MassFunction);

/// The families of one unit's assessments (`None` = an unknown one).
type Families = BTreeSet<Option<String>>;

/// One input of a cautious reduction.
struct Unit {
    families: Families,
    /// Everything this unit says.
    whole: MassFunction,
    /// The part that is not an assessment, if any.
    other_evidence: Option<MassFunction>,
}

/// Fold already-discounted BBAs under the candidate rule. With nothing to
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
    let mut fold = ModelFold {
        combined: served_fold(&items, conflict_threshold)?,
        model_groups: 0,
        agent_groups: 0,
        undefined_groups: 0,
        linked_by_unknown: false,
        linked_by_human: false,
    };
    let mut inputs: Vec<MassFunction> = Vec::new();
    let mut units: Vec<Unit> = Vec::new();
    for rows in split_by(&items, |s| s.owner_id.or(s.agent_id)) {
        let families = families_of(&rows);
        if families.is_empty() {
            inputs.push(served_fold(&rows, conflict_threshold)?);
            continue;
        }
        let whole = match scope {
            AssessmentScope::AcrossAgents => served_fold(&rows, conflict_threshold)?,
            AssessmentScope::EveryAssessment => {
                speaker_reduced_within_agents(&rows, conflict_threshold, &mut fold)?
            }
        };
        units.push(Unit {
            families,
            whole,
            other_evidence: other_evidence(&rows, conflict_threshold)?,
        });
    }

    for group in dependent_groups(units) {
        if group.len() > 1 {
            if let Some(reduced) = reduce_units(&group)? {
                fold.model_groups += 1;
                fold.linked_by_unknown |= group.iter().any(|u| u.families.contains(&None));
                fold.linked_by_human |= group.iter().any(|u| u.families.len() > 1);
                inputs.push(reduced);
                continue;
            }
            fold.undefined_groups += 1;
        }
        inputs.extend(group.into_iter().map(|u| u.whole));
    }

    if fold.model_groups + fold.agent_groups > 0 {
        fold.combined = dempster_across_items(inputs, conflict_threshold)?.0;
    }
    Ok(fold)
}

/// The served fold of `rows`.
fn served_fold(rows: &[Item], conflict_threshold: f64) -> Result<MassFunction, DsError> {
    let rows = rows.iter().map(|(s, _, m)| (s.clone(), m.clone()));
    Ok(combine_with_owner_dependence(rows.collect(), conflict_threshold)?.0)
}

/// The served fold of those `rows` that are not assessments, if there are any.
fn other_evidence(rows: &[Item], conflict_threshold: f64) -> Result<Option<MassFunction>, DsError> {
    let rows: Vec<Item> = rows
        .iter()
        .filter(|(_, t, _)| *t == Testimony::NotAssessment)
        .cloned()
        .collect();
    if rows.is_empty() {
        return Ok(None);
    }
    served_fold(&rows, conflict_threshold).map(Some)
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

/// `items` split by `key`, in first-appearance order. One without a key
/// stands alone.
fn split_by(items: &[Item], key: impl Fn(&BbaSource) -> Option<Uuid>) -> Vec<Vec<Item>> {
    let mut out: Vec<Vec<Item>> = Vec::new();
    let mut place: HashMap<Uuid, usize> = HashMap::new();
    for item in items {
        let at = match key(&item.0) {
            Some(key) => *place.entry(key).or_insert(out.len()),
            None => out.len(),
        };
        if at == out.len() {
            out.push(Vec::new());
        }
        out[at].push(item.clone());
    }
    out
}

/// One speaker's fold under [`AssessmentScope::EveryAssessment`]: the served
/// same-human rule over each agent's [`agent_reduced`].
fn speaker_reduced_within_agents(
    rows: &[Item],
    conflict_threshold: f64,
    fold: &mut ModelFold,
) -> Result<MassFunction, DsError> {
    let mut agents = Vec::new();
    for rows in split_by(rows, |s| s.agent_id) {
        agents.push(agent_reduced(&rows, conflict_threshold, fold)?);
    }
    if agents.len() > 1 {
        if let Some((reduced, _)) = cautious_reduce(&agents)? {
            return Ok(reduced);
        }
    }
    Ok(dempster_across_items(agents, conflict_threshold)?.0)
}

/// One agent's BBAs with its assessments from distinct sources folded as
/// dependent. The BBAs the served rule folds as one source stay one input.
fn agent_reduced(
    rows: &[Item],
    conflict_threshold: f64,
    fold: &mut ModelFold,
) -> Result<MassFunction, DsError> {
    let mut slots: Vec<(Option<_>, Vec<Item>)> = Vec::new();
    for item in rows {
        // The same-source key of the served rule.
        let slot = item.0.source.clone().zip(simple_support_focus(&item.2));
        match slots.iter_mut().find(|(s, _)| s.is_some() && *s == slot) {
            Some((_, rows)) => rows.push(item.clone()),
            None => slots.push((slot, vec![item.clone()])),
        }
    }
    let mut inputs = Vec::new();
    let mut units = Vec::new();
    for (_, rows) in slots {
        let families = families_of(&rows);
        let whole = served_fold(&rows, conflict_threshold)?;
        if families.is_empty() {
            inputs.push(whole);
        } else {
            units.push(Unit {
                families,
                whole,
                other_evidence: other_evidence(&rows, conflict_threshold)?,
            });
        }
    }
    if units.len() > 1 {
        if let Some(reduced) = reduce_units(&units)? {
            fold.agent_groups += 1;
            inputs.push(reduced);
            return Ok(dempster_across_items(inputs, conflict_threshold)?.0);
        }
        fold.undefined_groups += 1;
    }
    served_fold(rows, conflict_threshold)
}

/// The units' other evidence in full, and the cautious combination of what
/// their assessments add to it. `None` where the served cautious rule is not
/// defined either; dogmatic inputs are regularised as it regularises them.
fn reduce_units(units: &[Unit]) -> Result<Option<MassFunction>, DsError> {
    let mut parts: Vec<(MassFunction, Option<MassFunction>)> = units
        .iter()
        .map(|u| (u.whole.clone(), u.other_evidence.clone()))
        .collect();
    let masses = || {
        units
            .iter()
            .flat_map(|u| std::iter::once(&u.whole).chain(&u.other_evidence))
    };
    if masses().any(|m| m.frame().hypothesis_count() > MAX_CAUTIOUS_HYPOTHESES) {
        return Ok(None);
    }
    if let Some(reduced) = combination::cautious_beyond(&parts)? {
        return Ok(Some(reduced));
    }
    let open = !masses().all(MassFunction::is_classical);
    for (whole, other) in &mut parts {
        *whole = regularized(whole, open);
        *other = other.as_ref().map(|m| regularized(m, open));
    }
    combination::cautious_beyond(&parts)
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
    use crate::source_dependence::SourceKey;
    use epigraph_ds::{measures, FocalElement, FrameOfDiscernment};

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
            assert_eq!(fold.model_groups, 1);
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
        assert_eq!(fold.model_groups, 0);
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
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, 0.8);
        assert!(fold.linked_by_unknown && !fold.linked_by_human);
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
        assert_eq!(bel(&items, AcrossAgents).1.model_groups, 0);
    }

    #[test]
    fn one_agents_own_sources_reinforce_only_across_agents() {
        let items = vec![
            (by(1, 1, Some("https://a")), says("claude"), support(0, 0.8)),
            (by(1, 1, Some("https://b")), says("claude"), support(0, 0.5)),
        ];
        near(bel(&items, AcrossAgents).0, 0.9);
        assert_eq!(bel(&items, AcrossAgents).1.model_groups, 0);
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
        // Served, the two rows on https://a are one slot of 0.8. The row that
        // is not an assessment counts in full (0.7), and the assessment only
        // for what it adds to it: 1 - 0.2 / 0.3, less than agent 2's 0.6.
        let items = vec![
            (by(1, 1, Some("https://a")), says("claude"), support(0, 0.8)),
            (
                by(1, 1, Some("https://a")),
                Testimony::NotAssessment,
                support(0, 0.7),
            ),
            (by(2, 2, None), says("claude"), support(0, 0.6)),
        ];
        near(served_bel(&items), 0.92);
        for scope in [AcrossAgents, EveryAssessment] {
            near(bel(&items, scope).0, 1.0 - 0.3 * 0.4);
        }
    }

    #[test]
    fn a_humans_other_evidence_counts_in_full() {
        // Per human: one agent's assessment, another agent's measurement.
        let humans = |assessed: f64, measured: f64| -> Vec<Item> {
            (1..=3)
                .flat_map(|h| {
                    [
                        (by(h, 10 * h, None), says("claude"), support(0, assessed)),
                        (
                            by(h + 5, 10 * h, None),
                            Testimony::NotAssessment,
                            support(0, measured),
                        ),
                    ]
                })
                .collect()
        };
        // An assessment weaker than its human's measurement adds nothing
        // today, so grouping it changes nothing.
        let weak = humans(0.06, 0.48);
        near(served_bel(&weak), 1.0 - 0.52_f64.powi(3));
        near(bel(&weak, AcrossAgents).0, served_bel(&weak));
        // A stronger one adds 0.2 / 0.5 to it: once, not three times.
        let strong = humans(0.8, 0.5);
        near(served_bel(&strong), 1.0 - 0.2_f64.powi(3));
        let (b, fold) = bel(&strong, AcrossAgents);
        near(b, 1.0 - 0.5_f64.powi(3) * 0.4);
        assert_eq!(fold.model_groups, 1);
        assert!(!fold.linked_by_unknown && !fold.linked_by_human);
    }

    #[test]
    fn a_same_human_group_joins_its_family() {
        // Agents 1 and 2 act for one human; agent 3 for another.
        let items = vec![
            (by(1, 9, None), says("claude"), support(0, 0.8)),
            (by(1, 9, None), Testimony::NotAssessment, support(0, 0.5)),
            (by(2, 9, None), says("claude"), support(0, 0.6)),
            (by(3, 3, None), says("claude"), support(0, 0.7)),
        ];
        // The human's fold is max(1 - 0.2 * 0.5, 0.6) = 0.9, of which its
        // assessments add 0.8 to the other evidence: more than agent 3's 0.7.
        near(served_bel(&items), 1.0 - 0.1 * 0.3);
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, 0.9);
        assert_eq!(fold.model_groups, 1);
        // Alone, the unit is the served rule's own.
        let (alone, fold) = bel(&items[..3], AcrossAgents);
        near(alone, served_bel(&items[..3]));
        assert_eq!(fold.model_groups, 0);
    }

    #[test]
    fn a_human_with_agents_on_two_families_links_them() {
        let items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.4)),
            (by(2, 2, None), says("gpt"), support(0, 0.6)),
            (by(3, 9, None), says("claude"), support(0, 0.7)),
            (by(4, 9, None), says("gpt"), support(0, 0.8)),
        ];
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, 0.8);
        assert!(fold.linked_by_human && !fold.linked_by_unknown);
        // Without that human, the two families are apart.
        near(bel(&items[..2], AcrossAgents).0, 0.76);
        assert_eq!(bel(&items[..2], AcrossAgents).1.model_groups, 0);
    }

    #[test]
    fn a_chain_of_humans_links_every_family_along_it() {
        // One human on claude and gpt, one on gpt and gemini, and an agent on
        // claude: the last joins the group through the first's family.
        let items = vec![
            (by(1, 8, None), says("claude"), support(0, 0.4)),
            (by(2, 8, None), says("gpt"), support(0, 0.4)),
            (by(3, 9, None), says("gpt"), support(0, 0.5)),
            (by(4, 9, None), says("gemini"), support(0, 0.5)),
            (by(5, 5, None), says("claude"), support(0, 0.6)),
        ];
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, 0.6);
        assert_eq!(fold.model_groups, 1);
    }

    #[test]
    fn a_disagreement_within_a_family_stays_a_conflict() {
        // On a support and a refutation the cautious rule is the conjunctive
        // rule, so the group is worth exactly the served fold of the two.
        let items = vec![
            (by(1, 1, None), says("claude"), support(0, 0.8)),
            (by(2, 2, None), says("claude"), support(1, 0.5)),
        ];
        let (b, fold) = bel(&items, AcrossAgents);
        near(b, served_bel(&items));
        assert_eq!(fold.model_groups, 1);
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
        assert_eq!((fold.model_groups, fold.undefined_groups), (0, 1));
    }

    /// A small deterministic generator.
    fn below(state: &mut u64, n: u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*state >> 33) % n
    }

    /// A random BBA: who says it, what about, how strongly.
    #[derive(Clone, PartialEq)]
    struct Row {
        agent: u64,
        human: u64,
        family: Option<u64>,
        assessment: bool,
        source: u64,
        hypothesis: usize,
        weight: f64,
    }

    fn split<'a, K: PartialEq>(rows: &[&'a Row], key: impl Fn(&Row) -> K) -> Vec<Vec<&'a Row>> {
        let mut out: Vec<(K, Vec<&Row>)> = Vec::new();
        for &row in rows {
            let k = key(row);
            match out.iter_mut().find(|(have, _)| *have == k) {
                Some((_, rows)) => rows.push(row),
                None => out.push((k, vec![row])),
            }
        }
        out.into_iter().map(|(_, rows)| rows).collect()
    }

    /// The rule on simple supports, written apart from the code under test in
    /// canonical weights per hypothesis: `min` is the cautious rule and the
    /// product Dempster's. Returns Bel on hypothesis 0.
    fn reference(rows: &[Row], scope: AssessmentScope) -> f64 {
        let min = |v: &mut dyn Iterator<Item = f64>| v.fold(1.0, f64::min);
        let weight = |h: usize| -> f64 {
            // One source's weight, then one agent's, then one human's.
            let slot = |rows: &[&Row]| {
                min(&mut rows.iter().filter(|r| r.hypothesis == h).map(|r| r.weight))
            };
            let others = |rows: &[&'_ Row]| -> Vec<Row> {
                rows.iter()
                    .filter(|r| !r.assessment)
                    .map(|&r| r.clone())
                    .collect()
            };
            let served = |rows: &[&Row]| -> f64 {
                split(rows, |r| r.source).iter().map(|s| slot(s)).product()
            };
            let agent = |rows: &[&Row]| -> f64 {
                if scope == AcrossAgents {
                    return served(rows);
                }
                let slots = split(rows, |r| r.source);
                let distinct = |s: &Vec<&Row>| slot(&others(s).iter().collect::<Vec<_>>());
                let apart: f64 = slots.iter().map(distinct).product();
                apart * min(&mut slots.iter().map(|s| slot(s) / distinct(s)))
            };
            let mut groups: Vec<(BTreeSet<Option<u64>>, f64)> = Vec::new();
            let mut total = 1.0;
            let all: Vec<&Row> = rows.iter().collect();
            for speaker in split(&all, |r| r.human) {
                let whole = min(&mut split(&speaker, |r| r.agent).iter().map(|a| agent(a)));
                let other = others(&speaker);
                let other: Vec<&Row> = other.iter().collect();
                let other = min(&mut split(&other, |r| r.agent).iter().map(|a| served(a)));
                total *= other;
                let mut families: BTreeSet<Option<u64>> = speaker
                    .iter()
                    .filter(|r| r.assessment)
                    .map(|r| r.family)
                    .collect();
                if families.is_empty() {
                    continue;
                }
                let mut added = whole / other;
                groups.retain(|(have, w)| {
                    let apart = have.is_disjoint(&families)
                        && !have.contains(&None)
                        && !families.contains(&None);
                    if !apart {
                        families.extend(have.iter().copied());
                        added = added.min(*w);
                    }
                    apart
                });
                groups.push((families, added));
            }
            total * groups.iter().map(|(_, w)| w).product::<f64>()
        };
        let (t, f) = (weight(0), weight(1));
        (1.0 - t) * f / (1.0 - (1.0 - t) * (1.0 - f))
    }

    #[test]
    fn random_claims_match_the_rule_written_in_weights() {
        let mut state = 20_261_225;
        let mut grouped = 0;
        for case in 0..2000 {
            let rows: Vec<Row> = (0..2 + below(&mut state, 7))
                .map(|n| {
                    let agent = 1 + below(&mut state, 6);
                    Row {
                        agent,
                        // Agents 1 to 3 act for one human, the rest for none.
                        human: if agent <= 3 { 100 } else { agent },
                        // Agent 6's model is unknown, in half of the claims.
                        family: (agent != 6 || case % 2 == 0).then_some(agent % 3),
                        assessment: below(&mut state, 3) > 0,
                        // Some rows of an agent share a source; it is on one
                        // hypothesis, so that a slot is one focal set.
                        source: match below(&mut state, 3) {
                            shared @ (0 | 1) => 1000 * agent + shared,
                            _ => 1_000_000 + n,
                        },
                        hypothesis: 0,
                        weight: (5 + below(&mut state, 90)) as f64 / 100.0,
                    }
                })
                .map(|r| Row {
                    hypothesis: usize::from(r.source % 2 == 1),
                    ..r
                })
                .collect();
            let items: Vec<Item> = rows
                .iter()
                .map(|r| {
                    let url = format!("https://{}", r.source);
                    let testimony = if r.assessment {
                        Testimony::Assessment(r.family.map(|f| f.to_string()))
                    } else {
                        Testimony::NotAssessment
                    };
                    (
                        by(r.agent.into(), r.human.into(), Some(&url)),
                        testimony,
                        support(r.hypothesis, 1.0 - r.weight),
                    )
                })
                .collect();
            for scope in [AcrossAgents, EveryAssessment] {
                let (b, fold) = bel(&items, scope);
                near(b, reference(&rows, scope));
                grouped += usize::from(fold.model_groups > 0);
            }
        }
        assert!(grouped > 1000, "only {grouped} folds grouped anything");
    }
}
