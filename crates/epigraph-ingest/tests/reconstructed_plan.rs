//! A plan none of whose `executes` edges carries a `plan_index`: the order
//! read from its structure edges, or the reasons there is none, and never a
//! digest or an item of the frozen plan.
//!
//! Ids are chosen AGAINST plan order (a later step has a smaller id), so a
//! reading that fell back to id order anywhere it claims an order fails here.

use epigraph_ingest::common::ids::content_hash;
use epigraph_ingest::workflow::frozen_plan::{
    assemble, ExecutesEdge, FrozenPlan, FrozenPlanInput, PlanClaim,
};
use epigraph_ingest::workflow::reconstructed_plan::{
    ReconstructedPlan, StructureEdge, StructureKind, UnresolvedReason,
};
use serde_json::{json, Value};
use uuid::Uuid;

const THESIS: u128 = 0xf0;
const P1: u128 = 0xe2;
const P2: u128 = 0xe1;
const S1: u128 = 0xd4;
const S2: u128 = 0xd3;
const S3: u128 = 0xd2;
const S4: u128 = 0xd1;
const OP_A: u128 = 0xc3;
const OP_B: u128 = 0xc2;
const OP_C: u128 = 0xc1;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// A live, readable edge as the ingest wrote it before `plan_index`.
fn edge(n: u128, level: u32) -> ExecutesEdge {
    let content = format!("text {n:x}");
    ExecutesEdge {
        properties: json!({ "level": level }),
        retracted: false,
        target_id: id(n),
        target: Some(PlanClaim {
            content_hash: content_hash(&content).to_vec(),
            content,
            properties: json!({"level": level, "phase": "a phase"}),
            visibility: "public".to_string(),
            owner_group_id: id(0xb2),
            truth_value: 0.8,
            is_current: true,
            heads_diverged: false,
        }),
    }
}

/// thesis; P1: S1 (A, B), S2, S3; P2: S4 (C).
fn edges() -> Vec<ExecutesEdge> {
    [
        (OP_C, 3),
        (S4, 2),
        (P2, 1),
        (S3, 2),
        (S2, 2),
        (OP_B, 3),
        (OP_A, 3),
        (S1, 2),
        (P1, 1),
        (THESIS, 0),
    ]
    .map(|(n, l)| edge(n, l))
    .into()
}

use StructureKind::{DecomposesTo as D, PhaseFollows as P, StepFollows as S};

fn pair(source: u128, target: u128, kind: StructureKind) -> StructureEdge {
    StructureEdge {
        source: id(source),
        target: id(target),
        kind,
        retracted: false,
    }
}

fn withdrawn(source: u128, target: u128, kind: StructureKind) -> StructureEdge {
    StructureEdge {
        retracted: true,
        ..pair(source, target, kind)
    }
}

fn structure() -> Vec<StructureEdge> {
    vec![
        pair(THESIS, P1, D),
        pair(THESIS, P2, D),
        pair(P1, S1, D),
        pair(P1, S2, D),
        pair(P1, S3, D),
        pair(P2, S4, D),
        pair(S1, OP_A, D),
        pair(S1, OP_B, D),
        pair(S4, OP_C, D),
        pair(S1, S2, S),
        pair(S2, S3, S),
        pair(P1, P2, P),
    ]
}

fn without(gone: &[StructureEdge]) -> Vec<StructureEdge> {
    let kept: Vec<_> = structure()
        .into_iter()
        .filter(|e| !gone.contains(e))
        .collect();
    assert_eq!(kept.len() + gone.len(), structure().len(), "calibration");
    kept
}

fn with(more: &[StructureEdge]) -> Vec<StructureEdge> {
    let mut all = structure();
    all.extend_from_slice(more);
    all
}

fn plan(edges: Vec<ExecutesEdge>, structure: Vec<StructureEdge>) -> FrozenPlan {
    let p = assemble(FrozenPlanInput {
        workflow_id: id(1),
        canonical_name: "acme-unindexed".to_string(),
        generation: 0,
        goal: "goal".to_string(),
        parent_id: None,
        truth_value: 1.0,
        retired: false,
        submitter: None,
        owner_group_id: id(0xb2),
        edges,
        chain_order: Vec::new(),
        structure,
    });
    assert_eq!(p.digest_echo, None, "no plan here has a digest");
    p
}

fn read(edges: Vec<ExecutesEdge>, structure: Vec<StructureEdge>) -> ReconstructedPlan {
    let p = plan(edges, structure);
    assert!(p.items.is_empty(), "a reading is never a frozen item");
    p.reconstructed.expect("a wholly unindexed plan is read")
}

fn ids(r: &ReconstructedPlan) -> Vec<Uuid> {
    r.items.iter().map(|i| i.claim_id).collect()
}

fn unresolved(r: &ReconstructedPlan) -> &[UnresolvedReason] {
    assert!(!r.resolved);
    assert!(r.items.is_empty(), "nothing is listed: {:?}", ids(r));
    assert_eq!(r.unordered_operations, 0);
    &r.unresolved_reasons
}

#[test]
fn the_structure_orders_phases_and_steps_and_marks_sibling_operations() {
    let p = plan(edges(), structure());
    assert_eq!(p.unindexed_edges, 10, "the count is unchanged");
    let r = p.reconstructed.expect("read");
    assert!(r.resolved, "{:?}", r.unresolved_reasons);
    assert!(r.unresolved_reasons.is_empty());
    // A and B are listed in id order (B first), which is not claimed to be
    // the plan's.
    let want = [THESIS, P1, S1, OP_B, OP_A, S2, S3, P2, S4, OP_C].map(id);
    assert_eq!(ids(&r), want);
    let unordered: Vec<Uuid> = r
        .items
        .iter()
        .filter(|i| !i.order_established)
        .map(|i| i.claim_id)
        .collect();
    assert_eq!(unordered, [OP_B, OP_A].map(id), "C is alone under its step");
    assert_eq!(r.unordered_operations, 2);
    assert_eq!(r.items[2].parent_claim_ids, [id(P1)]);
    assert_eq!(r.items[2].level, 2);
    assert!(r.items[2].content_hash_ok);

    let body = serde_json::to_value(&r).expect("serialize");
    for item in body["items"].as_array().expect("items") {
        assert!(item.get("plan_index").is_none(), "{item}");
    }
}

/// `add_step` keeps `S1 -> S3` when it puts `S2` between them and another
/// generation still executes both; the longer path decides.
#[test]
fn a_pair_implied_by_a_longer_path_changes_nothing() {
    let r = read(edges(), with(&[pair(S1, S3, S), pair(S1, S2, S)]));
    assert_eq!(ids(&r), ids(&read(edges(), structure())));
    assert!(r.resolved);
}

#[test]
fn an_order_the_edges_do_not_fix_is_reported_and_nothing_is_listed() {
    use UnresolvedReason as R;
    let cases: Vec<(&str, Vec<StructureEdge>, R)> = vec![
        (
            "a fork: S1 before S2 and S3",
            {
                let mut s = without(&[pair(S2, S3, S)]);
                s.push(pair(S1, S3, S));
                s
            },
            R::StepOrderNotUnique,
        ),
        (
            "a break: S3 unlinked",
            without(&[pair(S2, S3, S)]),
            R::StepOrderNotUnique,
        ),
        (
            "a cycle through every step",
            with(&[pair(S3, S1, S)]),
            R::StepOrderNotUnique,
        ),
        (
            "a cycle after the head",
            with(&[pair(S3, S2, S)]),
            R::StepOrderNotUnique,
        ),
        (
            "phases unlinked",
            without(&[pair(P1, P2, P)]),
            R::PhaseOrderNotUnique,
        ),
        (
            "phases in a cycle",
            with(&[pair(P2, P1, P)]),
            R::PhaseOrderNotUnique,
        ),
        (
            "S4 (phase 2) before S3 (phase 1)",
            with(&[pair(S4, S3, S)]),
            R::StepOrderContradictsPhases,
        ),
        (
            "S4 under both phases, after S3",
            with(&[pair(P1, S4, D), pair(S3, S4, S)]),
            R::SeveralParents,
        ),
        (
            "S4 under no phase",
            without(&[pair(P2, S4, D)]),
            R::MissingParent,
        ),
        (
            "an operation under no step",
            without(&[pair(S4, OP_C, D)]),
            R::MissingParent,
        ),
        (
            "a phase outside the thesis",
            without(&[pair(THESIS, P2, D)]),
            R::MissingParent,
        ),
        (
            "a step decomposing to its phase",
            with(&[pair(S1, P1, D)]),
            R::LevelMismatch,
        ),
        (
            "a step after a phase",
            with(&[pair(P1, S1, S)]),
            R::LevelMismatch,
        ),
        // The edges table refuses a row from a claim to itself, so these two
        // hold the module's rule, not a stored plan's.
        (
            "a step repeated in a row",
            with(&[pair(S2, S2, S)]),
            R::StepOrderNotUnique,
        ),
        (
            "a phase repeated in a row",
            with(&[pair(P2, P2, P)]),
            R::PhaseOrderNotUnique,
        ),
        (
            "a retracted pair against the order of a phase",
            with(&[withdrawn(S3, S1, S)]),
            R::RetractedOrderContradicts,
        ),
        (
            "a retracted pair against the order of the phases",
            with(&[withdrawn(P2, P1, P)]),
            R::RetractedOrderContradicts,
        ),
        (
            "a retracted pair from a later phase's step to an earlier one's",
            with(&[withdrawn(S4, S1, S)]),
            R::RetractedOrderContradicts,
        ),
        (
            "a retracted pair does not fill a break",
            {
                let mut s = without(&[pair(S2, S3, S)]);
                s.push(withdrawn(S2, S3, S));
                s
            },
            R::StepOrderNotUnique,
        ),
    ];
    for (name, structure, want) in cases {
        let r = read(edges(), structure);
        assert_eq!(unresolved(&r), [want], "{name}");
    }
}

/// A pair from an earlier phase's step to a later one's says nothing new. (It
/// is not what `add_step` appends to a plan of several phases: that step goes
/// under the FIRST phase, after the last step, and is not resolved.)
#[test]
fn a_step_pair_across_phases_that_agrees_with_them_is_accepted() {
    let r = read(edges(), with(&[pair(S3, S4, S)]));
    assert!(r.resolved, "{:?}", r.unresolved_reasons);
}

#[test]
fn a_step_under_the_first_phase_after_the_last_step_is_not_resolved() {
    const NEW: u128 = 0xd0;
    let mut e = edges();
    e.push(edge(NEW, 2));
    let r = read(e, with(&[pair(P1, NEW, D), pair(S4, NEW, S)]));
    assert_eq!(
        unresolved(&r),
        [
            UnresolvedReason::StepOrderNotUnique,
            UnresolvedReason::StepOrderContradictsPhases
        ]
    );
}

#[test]
fn a_retracted_pair_that_agrees_with_the_order_changes_nothing() {
    let agreeing = [
        withdrawn(S1, S3, S),
        withdrawn(S1, S2, S),
        withdrawn(S3, S4, S),
        withdrawn(P1, P2, P),
    ];
    let r = read(edges(), with(&agreeing));
    assert_eq!(r, read(edges(), structure()));
    assert!(r.resolved);
}

#[test]
fn an_operation_under_two_steps_is_listed_once_and_not_ordered() {
    let r = read(edges(), with(&[pair(S2, OP_C, D)]));
    assert!(r.resolved, "{:?}", r.unresolved_reasons);
    let want = [THESIS, P1, S1, OP_B, OP_A, S2, OP_C, S3, P2, S4].map(id);
    assert_eq!(ids(&r), want);
    let shared = r
        .items
        .iter()
        .find(|i| i.claim_id == id(OP_C))
        .expect("listed");
    assert_eq!(shared.parent_claim_ids, [S4, S2].map(id), "in id order");
    assert!(!shared.order_established);
    assert_eq!(r.unordered_operations, 3);
}

#[test]
fn levels_come_from_the_edge_or_the_claim_and_must_agree() {
    let resolved = |change: &dyn Fn(&mut ExecutesEdge)| {
        let mut e = edges();
        change(&mut e[1]); // S4
        read(e, structure())
    };
    let claim_level = |e: &mut ExecutesEdge, v: Value| {
        e.target.as_mut().expect("readable").properties = v;
    };
    assert!(resolved(&|e| e.properties = json!({})).resolved, "claim's");
    assert!(resolved(&|e| claim_level(e, json!({}))).resolved, "edge's");
    for (name, r) in [
        ("differ", resolved(&|e| e.properties = json!({"level": 1}))),
        (
            "no int",
            resolved(&|e| e.properties = json!({"level": "2"})),
        ),
        (
            "neither",
            resolved(&|e| {
                e.properties = json!({});
                claim_level(e, json!({}));
            }),
        ),
        (
            "too deep",
            resolved(&|e| {
                e.properties = json!({"level": 4});
                claim_level(e, json!({"level": 4}));
            }),
        ),
    ] {
        assert_eq!(unresolved(&r), [UnresolvedReason::LevelUnknown], "{name}");
    }
}

#[test]
fn a_repeated_claim_a_second_thesis_and_a_plan_without_phases_are_reported() {
    let mut twice = edges();
    twice.push(edge(S1, 2));
    assert_eq!(
        unresolved(&read(twice, structure())),
        [UnresolvedReason::RepeatedClaim]
    );
    let mut theses = edges();
    theses.push(edge(0xf1, 0));
    assert_eq!(
        unresolved(&read(theses, structure())),
        [UnresolvedReason::SeveralTheses]
    );
    // One step alone has only one order, and still is no plan.
    assert_eq!(
        unresolved(&read(vec![edge(S1, 2)], Vec::new())),
        [UnresolvedReason::NoPhase, UnresolvedReason::MissingParent]
    );
}

#[test]
fn a_retracted_edge_is_counted_and_not_listed() {
    let mut e = edges();
    e[3].retracted = true; // S3, the last step of phase 1
    let p = plan(e, structure());
    assert_eq!((p.retracted_edges, p.unindexed_edges), (1, 9));
    let r = p.reconstructed.expect("read");
    assert!(r.resolved, "{:?}", r.unresolved_reasons);
    assert!(!ids(&r).contains(&id(S3)));
}

/// `delete_step` leaves a step's operations live. Those of a retired step are
/// left out; one that also sits under a live step stays, and an operation no
/// step ever held is still a hole.
#[test]
fn the_operations_of_a_retired_step_are_left_out() {
    let mut e = edges();
    e[7].retracted = true; // S1, with A and B
    let p = plan(e.clone(), structure());
    assert_eq!((p.retracted_edges, p.unindexed_edges), (1, 9));
    let r = p.reconstructed.expect("read");
    assert!(r.resolved, "{:?}", r.unresolved_reasons);
    assert_eq!(ids(&r), [THESIS, P1, S2, S3, P2, S4, OP_C].map(id));
    assert_eq!(r.unordered_operations, 0);

    let r = read(e.clone(), with(&[pair(S3, OP_A, D)]));
    assert_eq!(ids(&r), [THESIS, P1, S2, S3, OP_A, P2, S4, OP_C].map(id));
    assert_eq!(r.items[4].parent_claim_ids, [id(S3)], "live parents only");

    let r = read(e.clone(), without(&[pair(S1, OP_A, D)]));
    assert_eq!(unresolved(&r), [UnresolvedReason::MissingParent]);

    // Put back by a second edge to the same claim: an ordinary live step.
    e.push(edge(S1, 2));
    assert_eq!(read(e, structure()), read(edges(), structure()));
}

/// The count is the indexed read's, and nothing says where the item sits:
/// hiding any item of the plan gives the same body.
#[test]
fn an_unreadable_target_is_counted_and_nothing_else_is_said() {
    let bodies: Vec<Value> = [S2, P1, OP_A]
        .into_iter()
        .map(|gone| {
            let mut e = edges();
            let hidden = e.iter_mut().find(|e| e.target_id == id(gone)).unwrap();
            hidden.target = None;
            let near = structure()
                .into_iter()
                .filter(|s| s.source != id(gone) && s.target != id(gone))
                .collect();
            let p = plan(e, near);
            assert_eq!((p.hidden_count, p.unindexed_edges), (1, 9));
            assert_eq!(
                unresolved(p.reconstructed.as_ref().expect("read")),
                [UnresolvedReason::HiddenItems]
            );
            serde_json::to_value(&p).expect("serialize")
        })
        .collect();
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(bodies[0], bodies[2]);
}

/// One edge with a `plan_index` key, readable or not, live or not, integer or
/// not, keeps the body the read had before: no `reconstructed` key at all.
#[test]
fn a_plan_with_any_indexed_edge_is_not_reconstructed() {
    let indexed = |change: &dyn Fn(&mut ExecutesEdge)| {
        let mut e = edges();
        e[9].properties = json!({"level": 0, "plan_index": 0});
        change(&mut e[9]);
        serde_json::to_value(plan(e, structure())).expect("serialize")
    };
    for (name, body) in [
        ("live", indexed(&|_| {})),
        ("unreadable", indexed(&|e| e.target = None)),
        ("retracted", indexed(&|e| e.retracted = true)),
        (
            "rewritten",
            indexed(&|e| e.properties = json!({"level": 0, "plan_index": "0"})),
        ),
    ] {
        assert!(body.get("reconstructed").is_none(), "{name}: {body}");
        assert!(body["unindexed_edges"].as_u64().unwrap() >= 9, "{name}");
    }
}

#[test]
fn a_plan_with_no_live_readable_edge_is_not_reconstructed() {
    let mut e = edges();
    for edge in &mut e {
        edge.target = None;
    }
    assert!(plan(e, Vec::new()).reconstructed.is_none());
}
