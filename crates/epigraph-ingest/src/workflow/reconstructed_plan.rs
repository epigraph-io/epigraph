//! The order of a plan whose `executes` edges carry no `plan_index` at all,
//! derived from the plan's own structure edges.
//!
//! A workflow stored without `plan_index` on its edges has no stored order, so
//! [`super::frozen_plan::assemble`] lists no items for it. Its order can still
//! be read from the edges the ingest writes beside the membership:
//! `phase_follows` orders the phases, `step_follows` the steps of one phase,
//! and `decomposes_to` places each step under its phase and each operation
//! under its step. This module does that and nothing more:
//!
//! * it is a READING, not a frozen plan: no `plan_index`, no digest, and it is
//!   kept apart from `FrozenPlan::items`, so nothing that recomputes a digest
//!   from the items can mistake one for the other;
//! * it never guesses. An order that is not the only one the edges allow (a
//!   fork, a break, a cycle, a step under two phases) is reported as
//!   unresolved, with the reasons and no items at all;
//! * a retracted `phase_follows` or `step_follows` edge never orders anything,
//!   but one that says the opposite of the derived order makes the plan
//!   unresolved. Steps are shared by the generations of one `canonical_name`,
//!   so what is left after a retraction can be another generation's order. The
//!   price is that a wrong pair, retracted on purpose, reads the same;
//! * an operation whose only steps are retired members of the plan
//!   (`delete_step` retires a step's `executes` edge and leaves its
//!   operations') is left out;
//! * the operations of one step have no order edges among them. They are
//!   listed under their step in claim-id order and marked
//!   [`ReconstructedItem::order_established`]` = false`;
//! * with a target the caller cannot read, nothing is ordered: the caller gets
//!   the count the indexed read gives and one reason. Reasons never name a
//!   claim.
//!
//! A resolved reading is not a proof that the plan is complete: an item whose
//! edge the caller cannot see is not counted, and when what is left still has
//! one order, nothing here shows that it is missing. An operation's
//! `order_established` has the same limit: a sibling whose edge the caller
//! cannot see does not count.
//!
//! A plan of several phases is usually not resolved after `add_step` appends
//! to it: the step goes under the oldest phase but is chained after the last
//! step.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::frozen_plan::{content_hash_ok, hex, json_u32, ExecutesEdge, PlanClaim};

const PHASE: u32 = 1;
const STEP: u32 = 2;
const OPERATION: u32 = 3;

/// Which structure edge a [`StructureEdge`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructureKind {
    DecomposesTo,
    StepFollows,
    PhaseFollows,
}

impl StructureKind {
    /// The kind of an `edges.relationship` value, `None` for any other edge.
    #[must_use]
    pub fn from_relationship(relationship: &str) -> Option<Self> {
        match relationship {
            "decomposes_to" => Some(Self::DecomposesTo),
            "step_follows" => Some(Self::StepFollows),
            "phase_follows" => Some(Self::PhaseFollows),
            _ => None,
        }
    }
}

/// One structure edge between two readable members of the plan (a retired
/// member can be the source of a `decomposes_to` edge). The repository read
/// names the member for a `decomposes_to` edge that an `evolve_step` moved
/// onto a later version of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureEdge {
    pub source: Uuid,
    pub target: Uuid,
    pub kind: StructureKind,
    /// Out of force. Such an edge orders nothing and can only contradict.
    pub retracted: bool,
}

/// Why no order was derived. A class, never a claim id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedReason {
    /// The caller sees an edge whose target it cannot read (`hidden_count`).
    HiddenItems,
    /// One claim is the target of two live `executes` edges.
    RepeatedClaim,
    /// An item has no level 0 to 3, or its edge and its claim disagree on it.
    LevelUnknown,
    /// A structure edge joins levels it cannot join.
    LevelMismatch,
    /// More than one thesis.
    SeveralTheses,
    /// No phase at all.
    NoPhase,
    /// A phase outside the thesis, a step under no phase or an operation
    /// under no step, among the items the caller can read.
    MissingParent,
    /// A step under more than one phase.
    SeveralParents,
    /// `phase_follows` does not give the phases exactly one order (a phase
    /// that follows itself included).
    PhaseOrderNotUnique,
    /// `step_follows` does not give the steps of a phase exactly one order (a
    /// step that follows itself, one repeated in a row, included).
    StepOrderNotUnique,
    /// A `step_follows` pair runs from a later phase to an earlier one.
    StepOrderContradictsPhases,
    /// A retracted `phase_follows` or `step_follows` pair says the opposite of
    /// the order the edges in force give.
    RetractedOrderContradicts,
}

/// One item of a [`ReconstructedPlan`]. It has no `plan_index`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconstructedItem {
    pub level: u32,
    pub claim_id: Uuid,
    /// The plan's items that decompose to this one, in id order. An operation
    /// under several steps is listed once, under the first of them. Claims are
    /// shared by the generations of one `canonical_name`, so a parent can be
    /// one that only another generation gave this item.
    pub parent_claim_ids: Vec<Uuid>,
    /// False for an operation that shares its step with another operation or
    /// sits under several steps: its place in the list is not the plan's. A
    /// sibling whose edge the caller cannot see is not counted.
    pub order_established: bool,
    pub content: String,
    pub phase: Option<serde_json::Value>,
    /// Lowercase hex of the stored `claims.content_hash`.
    pub content_hash: String,
    pub content_hash_ok: bool,
    pub visibility: String,
    pub owner_group_id: Uuid,
    pub truth_value: f64,
    pub is_current: bool,
    pub heads_diverged: bool,
}

/// The reading of a wholly unindexed plan (see the module docs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconstructedPlan {
    /// The structure gives the phases, and the steps of every phase, exactly
    /// one order.
    pub resolved: bool,
    /// Why not. Empty exactly when `resolved`.
    pub unresolved_reasons: Vec<UnresolvedReason>,
    /// Depth first: the thesis, then each phase, its steps, and each step's
    /// operations. Empty unless `resolved`.
    pub items: Vec<ReconstructedItem>,
    /// Items with `order_established = false`.
    pub unordered_operations: u64,
}

/// Whether a plan is one this module reads: no `executes` edge the caller sees
/// (retracted ones and ones with an unreadable target included) carries a
/// `plan_index` key, whatever its value, and at least one live target is
/// readable. One indexed edge makes the plan a mixed one, and a `plan_index`
/// that is not an integer is a rewritten edge: neither is reconstructed.
#[must_use]
pub fn is_wholly_unindexed(edges: &[ExecutesEdge]) -> bool {
    edges.iter().any(|e| !e.retracted && e.target.is_some())
        && edges
            .iter()
            .all(|e| e.properties.get("plan_index").is_none())
}

/// The item's level: the edge's when it has one, else the claim's. `None` when
/// neither has a valid one, when either is malformed, or when they differ.
fn level_of(edge: &serde_json::Value, claim: &serde_json::Value) -> Option<u32> {
    let level = match (edge.get("level"), claim.get("level")) {
        (Some(e), Some(c)) => json_u32(Some(e)).filter(|e| Some(*e) == json_u32(Some(c))),
        (e, c) => json_u32(e.or(c)),
    }?;
    (level <= OPERATION).then_some(level)
}

/// `members` in the only order `follows` allows, or `None` when it allows
/// several or none. A pair implied by a longer path changes nothing.
fn only_order(members: &BTreeSet<Uuid>, follows: &[(Uuid, Uuid)]) -> Option<Vec<Uuid>> {
    let pairs: BTreeSet<(Uuid, Uuid)> = follows
        .iter()
        .copied()
        .filter(|(a, b)| members.contains(a) && members.contains(b))
        .collect();
    let mut waiting: HashMap<Uuid, usize> = members.iter().map(|m| (*m, 0)).collect();
    let mut next: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (a, b) in pairs {
        *waiting.entry(b).or_default() += 1;
        next.entry(a).or_default().push(b);
    }
    let mut ready: Vec<Uuid> = members
        .iter()
        .copied()
        .filter(|m| waiting[m] == 0)
        .collect();
    let mut order = Vec::with_capacity(members.len());
    while let Some(id) = ready.pop() {
        if !ready.is_empty() {
            return None;
        }
        order.push(id);
        for b in next.get(&id).into_iter().flatten() {
            if let Some(n) = waiting.get_mut(b) {
                *n -= 1;
                if *n == 0 {
                    ready.push(*b);
                }
            }
        }
    }
    (order.len() == members.len()).then_some(order)
}

/// Read the order of a wholly unindexed plan. `edges` are the caller's visible
/// `executes` edges, `structure` the structure edges among their readable
/// targets, retired ones included.
#[must_use]
pub fn reconstruct(
    canonical_name: &str,
    edges: &[ExecutesEdge],
    structure: &[StructureEdge],
) -> ReconstructedPlan {
    match resolve(canonical_name, edges, structure) {
        Ok(items) => ReconstructedPlan {
            resolved: true,
            unresolved_reasons: Vec::new(),
            unordered_operations: items.iter().filter(|i| !i.order_established).count() as u64,
            items,
        },
        Err(reasons) => ReconstructedPlan {
            resolved: false,
            unresolved_reasons: reasons.into_iter().collect(),
            items: Vec::new(),
            unordered_operations: 0,
        },
    }
}

fn resolve(
    canonical_name: &str,
    edges: &[ExecutesEdge],
    structure: &[StructureEdge],
) -> Result<Vec<ReconstructedItem>, BTreeSet<UnresolvedReason>> {
    let live = || edges.iter().filter(|e| !e.retracted);
    // First and alone: any further reason would say something about where the
    // unreadable item sits.
    if live().any(|e| e.target.is_none()) {
        return Err(BTreeSet::from([UnresolvedReason::HiddenItems]));
    }

    let mut reasons = BTreeSet::new();
    let mut claims: HashMap<Uuid, &PlanClaim> = HashMap::new();
    let mut levels: HashMap<Uuid, u32> = HashMap::new();
    let mut by_level: [BTreeSet<Uuid>; 4] = Default::default();
    let mut retired_steps: HashSet<Uuid> = edges
        .iter()
        .filter(|e| e.retracted)
        .filter(|e| {
            let claim = e.target.as_ref();
            claim.and_then(|c| level_of(&e.properties, &c.properties)) == Some(STEP)
        })
        .map(|e| e.target_id)
        .collect();
    for edge in live() {
        retired_steps.remove(&edge.target_id);
        let Some(claim) = &edge.target else { continue };
        if claims.insert(edge.target_id, claim).is_some() {
            reasons.insert(UnresolvedReason::RepeatedClaim);
        }
        match level_of(&edge.properties, &claim.properties) {
            Some(level) => {
                levels.insert(edge.target_id, level);
                by_level[level as usize].insert(edge.target_id);
            }
            None => {
                reasons.insert(UnresolvedReason::LevelUnknown);
            }
        }
    }
    // Without every level the checks below would report consequences.
    if !reasons.is_empty() {
        return Err(reasons);
    }

    let mut parents: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
    let mut children: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
    let mut phase_pairs = Vec::new();
    let mut step_pairs = Vec::new();
    let mut retracted_pairs = Vec::new();
    let mut under_retired: BTreeSet<Uuid> = BTreeSet::new();
    for e in structure {
        if e.kind == StructureKind::DecomposesTo && retired_steps.contains(&e.source) {
            under_retired.insert(e.target);
            continue;
        }
        let (Some(from), Some(to)) = (levels.get(&e.source), levels.get(&e.target)) else {
            continue; // not between two members
        };
        if e.retracted {
            retracted_pairs.push((e.source, e.target));
            continue;
        }
        match (e.kind, *from, *to) {
            (StructureKind::DecomposesTo, from, to) if to == from + 1 => {
                parents.entry(e.target).or_default().insert(e.source);
                children.entry(e.source).or_default().insert(e.target);
            }
            (StructureKind::PhaseFollows, PHASE, PHASE) => phase_pairs.push((e.source, e.target)),
            (StructureKind::StepFollows, STEP, STEP) => step_pairs.push((e.source, e.target)),
            _ => {
                reasons.insert(UnresolvedReason::LevelMismatch);
            }
        }
    }

    let parent_count = |id: &Uuid| parents.get(id).map_or(0, BTreeSet::len);
    // What `delete_step` leaves of a step: its operations, still members.
    by_level[OPERATION as usize].retain(|o| parent_count(o) > 0 || !under_retired.contains(o));
    let [theses, phases, steps, operations] = &by_level;
    if theses.len() > 1 {
        reasons.insert(UnresolvedReason::SeveralTheses);
    }
    if phases.is_empty() {
        reasons.insert(UnresolvedReason::NoPhase);
    }
    if (!theses.is_empty() && phases.iter().any(|p| parent_count(p) == 0))
        || steps.iter().chain(operations).any(|c| parent_count(c) == 0)
    {
        reasons.insert(UnresolvedReason::MissingParent);
    }
    if steps.iter().any(|s| parent_count(s) > 1) {
        reasons.insert(UnresolvedReason::SeveralParents);
    }

    let phase_order = only_order(phases, &phase_pairs);
    if phase_order.is_none() {
        reasons.insert(UnresolvedReason::PhaseOrderNotUnique);
    }
    let mut step_order: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    for phase in phases {
        let Some(under) = children.get(phase) else {
            continue; // a phase without steps
        };
        match only_order(under, &step_pairs) {
            Some(order) => {
                step_order.insert(*phase, order);
            }
            None => {
                reasons.insert(UnresolvedReason::StepOrderNotUnique);
            }
        }
    }
    let phase_order = phase_order.unwrap_or_default();
    let phase_rank: HashMap<Uuid, usize> = phase_order
        .iter()
        .enumerate()
        .flat_map(|(i, p)| children.get(p).into_iter().flatten().map(move |s| (*s, i)))
        .collect();
    if step_pairs
        .iter()
        .any(|(a, b)| phase_rank.get(a) > phase_rank.get(b))
    {
        reasons.insert(UnresolvedReason::StepOrderContradictsPhases);
    }
    if !reasons.is_empty() {
        return Err(reasons);
    }
    let rank: HashMap<Uuid, usize> = phase_order
        .iter()
        .flat_map(|p| std::iter::once(p).chain(step_order.get(p).into_iter().flatten()))
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    if retracted_pairs
        .iter()
        .any(|(a, b)| rank.get(a) > rank.get(b))
    {
        return Err(BTreeSet::from([
            UnresolvedReason::RetractedOrderContradicts,
        ]));
    }

    let item = |id: Uuid| {
        let claim = claims[&id];
        let level = levels[&id];
        let siblings = |p: &Uuid| children.get(p).map_or(0, BTreeSet::len);
        ReconstructedItem {
            level,
            claim_id: id,
            order_established: level != OPERATION
                || (parent_count(&id) == 1 && parents[&id].iter().all(|p| siblings(p) == 1)),
            parent_claim_ids: parents.get(&id).into_iter().flatten().copied().collect(),
            content: claim.content.clone(),
            phase: claim.properties.get("phase").cloned(),
            content_hash: hex(&claim.content_hash),
            content_hash_ok: content_hash_ok(
                canonical_name,
                &claim.content,
                &claim.content_hash,
                &claim.properties,
            ),
            visibility: claim.visibility.clone(),
            owner_group_id: claim.owner_group_id,
            truth_value: claim.truth_value,
            is_current: claim.is_current,
            heads_diverged: claim.heads_diverged,
        }
    };
    let mut items: Vec<ReconstructedItem> = theses.iter().map(|t| item(*t)).collect();
    let mut listed: HashSet<Uuid> = HashSet::new();
    for phase in phase_order {
        items.push(item(phase));
        for step in step_order.get(&phase).into_iter().flatten() {
            items.push(item(*step));
            for operation in children.get(step).into_iter().flatten() {
                if listed.insert(*operation) {
                    items.push(item(*operation));
                }
            }
        }
    }
    Ok(items)
}
