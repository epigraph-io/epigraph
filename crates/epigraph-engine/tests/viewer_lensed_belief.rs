//! The viewer lens of a claim's belief (backlog c08ba5fa):
//! `belief_query::viewer_lensed_belief_conn`.
//!
//! The shared cache (`claims.belief`, `ds_combined_beliefs`) folds only the
//! inputs EVERY reader of the claim may read, so a co-owned edge (readable
//! only from inside both of its groups) never reaches it, and a public claim
//! whose only input is such an edge caches the vacuous value. The lens folds
//! on read what one viewer may read, and writes nothing.
//!
//! One fixture, three readers of the same public claim:
//! * a viewer inside BOTH of the edge's groups folds the edge (non-vacuous);
//! * a viewer inside only the co-owner group has no lens, as on a claim with
//!   no input at all;
//! * neither read changes a byte of the shared cache.
//!
//! The batch form (`viewer_lensed_belief_batch_conn`, a recall page) is held
//! to the single form, claim by claim, on a page that mixes every shape the
//! single form treats differently.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/statement_log.rs"]
mod statement_log;

use epigraph_db::visibility::Viewer;
use epigraph_db::{FrameRepository, MassFunctionRepository, PgPool};
use epigraph_engine::belief_modes::BeliefModes;
use epigraph_engine::belief_query::{
    viewer_lensed_belief_batch_conn, viewer_lensed_belief_conn, BeliefInterval,
};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_atom_cache, CacheWriteCause,
    EdgeFactorOutcome, LegacyFold,
};
use uuid::Uuid;

struct Fixture {
    target: Uuid,
    /// Inside the edge's owner group AND its co-owner group.
    both: Viewer,
    /// Inside the co-owner group only.
    co_owner_only: Viewer,
    public: Viewer,
    /// The edge's owner group: `both` is in it, the others are not.
    owner_group: Uuid,
}

/// A public `target` whose only input is a `supports` edge from a public,
/// believed source, wired while public and then narrowed to
/// owner = `both`'s personal group, co-owner = a team both viewers are in.
/// The shared cache is then recomputed as an ordinary recompute would.
async fn co_owned_input(pool: &PgPool) -> Fixture {
    let public = fixture::public_viewer(pool).await;
    let (both, owner_group) = fixture::seed_human_operator(pool, "lens-both").await;
    let (co_only, _) = fixture::seed_human_operator(pool, "lens-co-only").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "lens-author").await;
    let team = fixture::verb_team_group(pool, "Synthetic Lens Team", both).await;
    fixture::verb_team_group_add(pool, team, co_only, "reader").await;

    let mut conn = pool.acquire().await.expect("acquire");
    ensure_binary_frame(&mut conn, &public)
        .await
        .expect("binary_truth");

    let target = fixture::seed_public_claim(pool, author, "lens target").await;
    let source = fixture::seed_public_claim(pool, author, "lens source").await;
    sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
        .bind(source)
        .execute(pool)
        .await
        .expect("believe the source");

    let edge = fixture::seed_edge(pool, source, target).await;
    let out = auto_wire_ds_for_edge(&mut conn, &public, edge, author, source, target, "supports")
        .await
        .expect("wire the edge factor");
    assert_eq!(out, EdgeFactorOutcome::Wired, "PREMISE: the edge wires");

    let n = sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = $3 \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(owner_group)
    .bind(team)
    .execute(pool)
    .await
    .expect("co-own the edge")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: the edge is co-owned");

    recompute_atom_cache(
        &mut conn,
        &public,
        target,
        CacheWriteCause::Organic,
        LegacyFold::OwnerFrame,
    )
    .await
    .expect("recompute the shared cache");

    Fixture {
        target,
        both: Viewer::resolve(pool, both).await.expect("resolve both"),
        co_owner_only: Viewer::resolve(pool, co_only)
            .await
            .expect("resolve co-owner only"),
        public,
        owner_group,
    }
}

/// Every byte of the claim's shared cache: the whole `claims` row and every
/// `ds_combined_beliefs` row of the claim, as text.
async fn shared_cache(pool: &PgPool, claim: Uuid) -> (String, String) {
    let row: String = sqlx::query_scalar("SELECT to_jsonb(c)::text FROM claims c WHERE c.id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claims row");
    let combined: String = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]'::jsonb)::text \
           FROM ds_combined_beliefs d WHERE d.claim_id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the ds_combined_beliefs rows");
    (row, combined)
}

async fn lens(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> Option<(Uuid, BeliefInterval)> {
    let mut conn = pool.acquire().await.expect("acquire");
    viewer_lensed_belief_conn(
        &mut conn,
        viewer,
        claim,
        epigraph_engine::atom_items::modes(),
    )
    .await
    .expect("the lens reads")
}

async fn shared_belief(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT belief FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claims.belief")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_inside_both_groups_folds_the_co_owned_input(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let shared = shared_belief(&pool, f.target).await;
    assert!(
        shared.unwrap_or(0.0) == 0.0,
        "PREMISE: the co-owned input never reaches the shared cache, got {shared:?}"
    );

    let (_, seen) = lens(&pool, &f.both, f.target)
        .await
        .expect("the claim has a cache-owner frame the viewer can see");
    assert_ne!(
        seen,
        BeliefInterval::empty_frame(2),
        "the co-owned input is folded for a viewer inside both of its groups"
    );
    assert!(
        seen.belief > 0.0,
        "a supporting input lifts the lensed belief, got {seen:?}"
    );
}

/// Every answer the lens has for `claim`: the single form's and the batch's
/// entry, under each atom-fold mode.
async fn every_lens(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> Vec<String> {
    let mut out = Vec::new();
    for fold in ["legacy", "aef", "aef_standalone"] {
        let m = modes(fold);
        let mut conn = pool.acquire().await.expect("acquire");
        let single = viewer_lensed_belief_conn(&mut conn, viewer, claim, &m)
            .await
            .map_err(|e| e.to_string());
        let page = batch(pool, viewer, &[claim], &m).await;
        out.push(format!("{fold}: {single:?} / {:?}", page.get(&claim)));
    }
    out
}

/// A claim whose inputs the viewer may not read answers exactly as a claim
/// with no input: no lens, and no frame. Two such claims: one holding a
/// co-owned edge's input, one an input citing evidence narrowed to a group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_with_only_unreadable_inputs_answers_as_a_claim_with_none(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "none-author").await;
    let binary = binary_truth(&pool).await;
    let bare = fixture::seed_public_claim(&pool, author, "no input").await;
    let cites = fixture::seed_public_claim(&pool, author, "cites narrowed evidence").await;
    narrowed_input(&pool, cites, binary, f.owner_group).await;

    for claim in [f.target, cites] {
        assert!(
            lens(&pool, &f.both, claim)
                .await
                .is_some_and(|(_, i)| i.belief > 0.0),
            "PREMISE: {claim} holds an input its audience folds"
        );
        for (who, viewer) in [("co-owner only", &f.co_owner_only), ("public", &f.public)] {
            assert_eq!(
                every_lens(&pool, viewer, claim).await,
                every_lens(&pool, viewer, bare).await,
                "{who}: {claim}"
            );
            assert_eq!(lens(&pool, viewer, claim).await, None, "{who}: {claim}");
        }
    }
}

/// An input the viewer may not read changes nothing about the lens of the
/// inputs it may, whether it sits on the same frame or on the recorded owner
/// frame of the shared cache.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_input_does_not_move_the_lens_of_the_readable_ones(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "some-author").await;
    let binary = binary_truth(&pool).await;
    let other = FrameRepository::create(
        &pool,
        "lens_other",
        None,
        &["A".to_string(), "B".to_string()],
    )
    .await
    .expect("frame")
    .id;
    let mut claims = Vec::new();
    for what in ["alone", "same frame", "recorded frame"] {
        let id = fixture::seed_public_claim(&pool, author, what).await;
        let masses = serde_json::json!({"0": 0.3, "0,1": 0.7});
        store(&pool, id, binary, None, None, masses).await;
        claims.push(id);
    }
    let [alone, same_frame, recorded] = claims[..] else {
        unreachable!()
    };
    narrowed_input(&pool, same_frame, binary, f.owner_group).await;
    narrowed_input(&pool, recorded, other, f.owner_group).await;
    sqlx::query("UPDATE claims SET belief_frame_id = $2 WHERE id = $1")
        .bind(recorded)
        .bind(other)
        .execute(&pool)
        .await
        .expect("record the owner frame");

    for (who, viewer) in [("co-owner only", &f.co_owner_only), ("public", &f.public)] {
        let want = every_lens(&pool, viewer, alone).await;
        let (frame, seen) = lens(&pool, viewer, alone).await.expect("a lens");
        assert_eq!(frame, binary, "{who}");
        assert!((seen.belief - 0.3).abs() < 1e-9, "{who}: {seen:?}");
        for claim in [same_frame, recorded] {
            assert_eq!(every_lens(&pool, viewer, claim).await, want, "{who}");
        }
    }
    let (frame, seen) = lens(&pool, &f.both, same_frame).await.expect("a lens");
    assert_eq!(frame, binary);
    assert!(
        seen.belief > 0.3 + 1e-9,
        "its audience folds both: {seen:?}"
    );
    let (frame, _) = lens(&pool, &f.both, recorded).await.expect("a lens");
    assert_eq!(frame, other, "its audience keeps the recorded owner frame");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_lens_never_writes_the_shared_cache(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let before = shared_cache(&pool, f.target).await;
    for viewer in [&f.both, &f.co_owner_only, &f.public] {
        lens(&pool, viewer, f.target).await;
    }
    assert_eq!(
        shared_cache(&pool, f.target).await,
        before,
        "claims and ds_combined_beliefs are byte-identical after the lens reads"
    );
}

// ── the batch form ──────────────────────────────────────────────────────────

fn modes(fold: &str) -> BeliefModes {
    let read = BeliefModes::from_lookup(|k| (k == "EPIGRAPH_ATOM_FOLD").then(|| fold.to_string()));
    assert!(read.unrecognised.is_empty(), "{fold} is a fold mode");
    read.modes
}

async fn binary_truth(pool: &PgPool) -> Uuid {
    FrameRepository::get_by_name(pool, &fixture::public_viewer(pool).await, "binary_truth")
        .await
        .expect("frame lookup")
        .expect("binary_truth")
        .id
}

/// One BBA on `(claim, frame)` of reliability 1, from a fresh agent.
async fn store(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    method: Option<&str>,
    evidence: Option<Uuid>,
    masses: serde_json::Value,
) {
    let (agent, _) = fixture::seed_agent_with_group(pool, &format!("bba {}", Uuid::new_v4())).await;
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(agent),
        // An attribution is keyed on its evidence's perspective.
        method.and(evidence),
        &masses,
        None,
        method,
        Some(1.0),
        None,
        "unknown",
        evidence,
    )
    .await
    .expect("store a BBA");
}

/// An input on `(claim, frame)` citing evidence narrowed to `group`.
async fn narrowed_input(pool: &PgPool, claim: Uuid, frame: Uuid, group: Uuid) {
    let ev = fixture::seed_evidence(pool, claim, "document").await;
    let masses = serde_json::json!({"0": 0.5, "0,1": 0.5});
    store(pool, claim, frame, None, Some(ev), masses).await;
    let n =
        sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(ev)
            .bind(group)
            .execute(pool)
            .await
            .expect("narrow the evidence")
            .rows_affected();
    assert_eq!(n, 1, "PREMISE: the evidence is narrowed");
}

/// A page of every shape the single form treats differently, beside the
/// co-owned `Fixture::target`.
struct Page {
    /// Three hypotheses, the claim at index 2: its own frame and hypothesis.
    other_frame: Uuid,
    /// A decomposed-from atom with a plain and an `attributed_v1` row: the
    /// AEF folds both, the legacy fold only the plain one.
    leaf: Uuid,
    /// A decomposed claim: no cache-owner frame.
    compound: Uuid,
    /// No BBA at all: no cache-owner frame.
    bare: Uuid,
    /// Its stored BBA has a mass that is not a number: the legacy
    /// fold refuses it.
    malformed: Uuid,
}

async fn page(pool: &PgPool) -> Page {
    let (author, _) = fixture::seed_agent_with_group(pool, "page-author").await;
    let binary = binary_truth(pool).await;
    let claim = |what: &'static str| fixture::seed_public_claim(pool, author, what);
    let p = Page {
        other_frame: claim("page: other frame").await,
        leaf: claim("page: leaf").await,
        compound: claim("page: compound").await,
        bare: claim("page: bare").await,
        malformed: claim("page: malformed").await,
    };

    let three = FrameRepository::create(
        pool,
        "lens_page_three",
        None,
        &["A".to_string(), "B".to_string(), "C".to_string()],
    )
    .await
    .expect("frame")
    .id;
    FrameRepository::assign_claim(pool, p.other_frame, three, Some(2))
        .await
        .expect("assign");
    let c = serde_json::json!({"2": 0.6, "0,1,2": 0.4});
    store(pool, p.other_frame, three, None, None, c).await;

    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(p.compound)
    .bind(p.leaf)
    .execute(pool)
    .await
    .expect("decompose");
    let half = serde_json::json!({"0": 0.5, "0,1": 0.5});
    store(pool, p.leaf, binary, None, None, half.clone()).await;
    let ev = fixture::seed_evidence(pool, p.leaf, "document").await;
    sqlx::query("INSERT INTO perspectives (id, name) VALUES ($1, 'attribution_source')")
        .bind(ev)
        .execute(pool)
        .await
        .expect("attribution perspective");
    store(
        pool,
        p.leaf,
        binary,
        Some("attributed_v1"),
        Some(ev),
        half.clone(),
    )
    .await;
    store(pool, p.compound, binary, None, None, half).await;

    let bad = serde_json::json!({"0": "not a number", "0,1": 0.5});
    store(pool, p.malformed, binary, None, None, bad).await;
    p
}

/// The batch's entries by claim, a refused fold as its message. Panics on a
/// claim listed twice.
async fn batch(
    pool: &PgPool,
    viewer: &Viewer,
    ids: &[Uuid],
    m: &BeliefModes,
) -> std::collections::HashMap<Uuid, Result<(Uuid, BeliefInterval), String>> {
    let mut conn = pool.acquire().await.expect("acquire");
    let mut out = std::collections::HashMap::new();
    for c in viewer_lensed_belief_batch_conn(&mut conn, viewer, ids, m)
        .await
        .expect("the batch reads")
    {
        let value = c
            .interval
            .map(|i| (c.frame_id, i))
            .map_err(|e| e.to_string());
        assert!(
            out.insert(c.claim_id, value).is_none(),
            "{} has one entry",
            c.claim_id
        );
    }
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_batch_serves_each_claim_its_single_lens(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let p = page(&pool).await;
    // `target` twice: a page may name a claim more than once.
    let ids = [
        f.target,
        p.other_frame,
        p.leaf,
        p.compound,
        p.bare,
        p.malformed,
        f.target,
    ];

    let mut leaf_belief = std::collections::HashMap::new();
    for fold in ["legacy", "aef", "aef_standalone"] {
        let m = modes(fold);
        for (who, viewer) in [
            ("both", &f.both),
            ("co-owner only", &f.co_owner_only),
            ("public", &f.public),
        ] {
            let got = batch(&pool, viewer, &ids, &m).await;
            for id in ids {
                let mut conn = pool.acquire().await.expect("acquire");
                let single = viewer_lensed_belief_conn(&mut conn, viewer, id, &m)
                    .await
                    .map_err(|e| e.to_string())
                    .transpose();
                assert_eq!(got.get(&id), single.as_ref(), "{fold}, {who}, {id}");
            }

            // The page is not vacuously equal: each shape is what it says.
            let belief = |id: &Uuid| got[id].as_ref().expect("folds").1.belief;
            assert_eq!(
                got.contains_key(&f.target),
                who == "both",
                "{fold}, {who}: the co-owned input is folded only inside both groups"
            );
            assert!(who != "both" || belief(&f.target) > 0.0, "{fold}, {who}");
            assert!(
                (belief(&p.other_frame) - 0.6).abs() < 1e-9,
                "{fold}, {who}: the claim's own hypothesis on its own frame"
            );
            if fold == "legacy" {
                // Its refusal is its own: every other claim above folded.
                assert!(got[&p.malformed].is_err(), "{who}: malformed");
            }
            assert!(!got.contains_key(&p.compound), "{fold}, {who}: compound");
            assert!(!got.contains_key(&p.bare), "{fold}, {who}: no input");
            leaf_belief.insert(fold, belief(&p.leaf));
        }
    }
    assert!(
        leaf_belief["aef"] > leaf_belief["legacy"],
        "PREMISE: the page reaches both folds, got {leaf_belief:?}"
    );
}

/// On a page, a claim folds only its rows on its own lens frame, at the
/// hypothesis its assignment on THAT frame names, and only when the viewer
/// may read that assignment.
#[sqlx::test(migrations = "../../migrations")]
async fn the_batch_folds_each_claim_on_its_own_frame_and_a_readable_assignment(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "frame-author").await;
    let binary = binary_truth(&pool).await;
    let names = ["A".to_string(), "B".to_string()];
    let other = FrameRepository::create(&pool, "lens_second", None, &names)
        .await
        .expect("frame")
        .id;
    let claim = |what: &'static str| fixture::seed_public_claim(&pool, author, what);
    let two_frames = claim("rows on two frames").await;
    let assigned_elsewhere = claim("assigned on the other frame").await;
    let narrowed = claim("assignment narrowed to a group").await;
    let ids = [two_frames, assigned_elsewhere, narrowed];

    let masses = serde_json::json!({"0": 0.3, "1": 0.2, "0,1": 0.5});
    for id in ids {
        store(&pool, id, binary, None, None, masses.clone()).await;
    }
    let elsewhere = serde_json::json!({"0": 0.6, "0,1": 0.4});
    store(&pool, two_frames, other, None, None, elsewhere).await;
    for (id, frame) in [(assigned_elsewhere, other), (narrowed, binary)] {
        FrameRepository::assign_claim(&pool, id, frame, Some(1))
            .await
            .expect("assign");
    }
    let n = sqlx::query(
        "UPDATE claim_frames SET visibility = 'group', owner_group_id = $2 WHERE claim_id = $1",
    )
    .bind(narrowed)
    .bind(f.owner_group)
    .execute(&pool)
    .await
    .expect("narrow the assignment")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: the assignment is narrowed");

    for fold in ["legacy", "aef", "aef_standalone"] {
        let m = modes(fold);
        for (who, viewer) in [("both", &f.both), ("public", &f.public)] {
            let got = batch(&pool, viewer, &ids, &m).await;
            for id in ids {
                let mut conn = pool.acquire().await.expect("acquire");
                let single = viewer_lensed_belief_conn(&mut conn, viewer, id, &m)
                    .await
                    .map_err(|e| e.to_string())
                    .transpose();
                assert_eq!(got.get(&id), single.as_ref(), "{fold}, {who}, {id}");
            }
            if fold != "legacy" {
                continue;
            }
            // The equality above is not two copies of one mistake.
            let narrowed_belief = if who == "both" { 0.2 } else { 0.3 };
            for (id, want) in [
                (two_frames, 0.3),
                (assigned_elsewhere, 0.3),
                (narrowed, narrowed_belief),
            ] {
                let (frame, seen) = got[&id].as_ref().expect("folds");
                assert_eq!(*frame, binary, "{who}, {id}");
                assert!(
                    (seen.belief - want).abs() < 1e-9,
                    "{who}, {id}: want {want}, got {seen:?}"
                );
            }
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_batch_never_writes_and_its_statements_do_not_grow_with_the_page(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let p = page(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "more-author").await;
    let binary = binary_truth(&pool).await;
    let mut long = vec![f.target, p.other_frame, p.leaf];
    for _ in 0..5 {
        let id = fixture::seed_public_claim(&pool, author, "page: more").await;
        let masses = serde_json::json!({"0": 0.3, "0,1": 0.7});
        store(&pool, id, binary, None, None, masses).await;
        long.push(id);
    }
    let mut before = Vec::new();
    for id in &long {
        before.push(shared_cache(&pool, *id).await);
    }

    for fold in ["legacy", "aef_standalone"] {
        let m = modes(fold);
        let mut counts = Vec::new();
        for ids in [&long[..3], &long[..]] {
            let (got, log) = statement_log::capture(batch(&pool, &f.both, ids, &m)).await;
            assert_eq!(got.len(), ids.len(), "{fold}: every claim is folded");
            assert!(!log.is_empty(), "PREMISE: the capture sees the statements");
            for s in &log {
                // Past the `--` lines a statement may open with.
                let verb = s
                    .text()
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with("--"))
                    .unwrap_or_default()
                    .to_uppercase();
                assert!(
                    verb.starts_with("SELECT") || verb.starts_with("WITH"),
                    "{fold}: a read issues only reads: {}",
                    s.normalized()
                );
            }
            counts.push((log.len(), statement_log::describe(&log)));
        }
        assert_eq!(
            counts[0].0, counts[1].0,
            "{fold}: 3 claims:\n{}\n8 claims on the same two frames:\n{}",
            counts[0].1, counts[1].1
        );
    }

    for (id, was) in long.iter().zip(before) {
        assert_eq!(
            shared_cache(&pool, *id).await,
            was,
            "claims and ds_combined_beliefs are byte-identical after the batch"
        );
    }
}
