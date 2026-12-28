//! `batch_link_epistemic` (backlog 2ab4d695): many `link_epistemic` edges in
//! one call, validated first, with one belief recompute per touched target.
//!
//! The contract under test, each against a fresh migrated database:
//!
//! * PARITY: a 500-edge batch leaves the same edges, mass functions and
//!   cached beliefs as the same 500 `link_epistemic` calls made one by one,
//!   including rows whose source is a target an earlier row wired (a chain).
//! * ONE RECOMPUTE per touched target, plus one for a target a later row
//!   reads as its source.
//! * `dry_run` writes nothing; `all_or_nothing` rolls every row back when a
//!   late write fails, and refuses an invalid batch with nothing written;
//!   `per_edge` keeps the rows that succeed.
//! * Validation rejects each class of bad row with `link_epistemic`'s text,
//!   and the two tools accept and refuse the same relationship spellings
//!   (they share ONE check, `check_link_request`).
//! * A refold the database refuses drops no row: `per_edge` keeps the edge
//!   and names the target `refold_failed`; `all_or_nothing` rolls back.
//! * Rows are written in target-id order and reported in input order, so two
//!   batches over the same targets in opposite orders both complete.
//! * An HTTP caller writes with its own identity and reads through its own
//!   viewer; an `existing` re-hit and a `warn`-mode compound row report what
//!   `link_epistemic` reports.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use std::collections::{BTreeMap, HashMap, HashSet};

use common::{
    build_scoped_test_server, first_text, personal_group_of, seed_agent, seed_caller, seed_claim,
    seed_claim_with_belief, stamp_group_private,
};
use epigraph_engine::belief_modes::ContradictCompoundGuard;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::batch_link_epistemic::batch_link_epistemic;
use epigraph_mcp::tools::link_epistemic::do_link_epistemic;
use epigraph_mcp::types::{
    BatchLinkEpistemicEdge, BatchLinkEpistemicParams, BatchLinkMode, LinkEpistemicParams,
};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

const TOL: f64 = 1e-9;

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await)
}

fn edge(source: Uuid, target: Uuid, relationship: &str) -> BatchLinkEpistemicEdge {
    BatchLinkEpistemicEdge {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: relationship.to_string(),
        properties: None,
    }
}

fn link(source: Uuid, target: Uuid, relationship: &str) -> LinkEpistemicParams {
    LinkEpistemicParams {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: relationship.to_string(),
        properties: None,
    }
}

fn batch(
    edges: Vec<BatchLinkEpistemicEdge>,
    mode: BatchLinkMode,
    dry_run: bool,
) -> BatchLinkEpistemicParams {
    BatchLinkEpistemicParams {
        edges,
        mode: Some(mode),
        dry_run: Some(dry_run),
    }
}

async fn run(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: BatchLinkEpistemicParams,
) -> Value {
    first_text(
        &batch_link_epistemic(server, viewer, params, None)
            .await
            .expect("batch_link_epistemic"),
    )
}

fn statuses(resp: &Value) -> Vec<String> {
    resp["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| r["status"].as_str().expect("status").to_string())
        .collect()
}

/// The cached `(belief, plausibility, pignistic_prob)` of a claim.
async fn cache(pool: &PgPool, id: Uuid) -> (Option<f64>, Option<f64>, Option<f64>) {
    sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read cache")
}

fn close(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => (x - y).abs() <= TOL,
        _ => false,
    }
}

/// Edges between claims of `ids`, any relationship.
async fn edges_among(pool: &PgPool, ids: &[Uuid]) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = ANY($1) AND target_id = ANY($1)",
    )
    .bind(ids)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

/// Edge-slot mass functions on claims of `ids`.
async fn edge_bbas_on(pool: &PgPool, ids: &[Uuid]) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND claim_id = ANY($1)",
    )
    .bind(ids)
    .fetch_one(pool)
    .await
    .expect("count edge BBAs")
}

/// `edge.added` events naming a claim of `ids` as either end.
async fn edge_added_among(pool: &PgPool, ids: &[Uuid]) -> i64 {
    let ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
    sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'edge.added' \
          AND (payload->>'source_id' = ANY($1) OR payload->>'target_id' = ANY($1))",
    )
    .bind(&ids)
    .fetch_one(pool)
    .await
    .expect("count edge.added")
}

/// One edge-slot mass function: the edge's source and relationship, then the
/// row's masses, source strength and evidence type.
type BbaRow = (Uuid, String, Value, Option<f64>, Option<String>);

/// The edge-slot mass functions stored on `claim`, keyed by the edge's
/// `(source position, relationship)` so two isomorphic claim sets compare.
async fn bbas_by_edge(
    pool: &PgPool,
    claim: Uuid,
    position: &HashMap<Uuid, usize>,
) -> BTreeMap<(usize, String), (Value, Option<f64>, Option<String>)> {
    let rows: Vec<BbaRow> = sqlx::query_as(
        "SELECT e.source_id, e.relationship, mf.masses, mf.source_strength, mf.evidence_type \
           FROM mass_functions mf JOIN edges e ON e.id = mf.slot_id \
          WHERE mf.slot_kind = 'edge' AND mf.claim_id = $1",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read edge BBAs");
    rows.into_iter()
        .map(|(s, rel, masses, strength, et)| ((position[&s], rel), (masses, strength, et)))
        .collect()
}

fn masses_close(a: &Value, b: &Value) -> bool {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else {
        return a == b;
    };
    a.len() == b.len()
        && a.iter().all(|(k, x)| {
            b.get(k).is_some_and(|y| match (x.as_f64(), y.as_f64()) {
                (Some(x), Some(y)) => (x - y).abs() <= TOL,
                _ => x == y,
            })
        })
}

/// One isomorphic claim set: believed sources, factorless sources, targets.
struct Set {
    believed: Vec<Uuid>,
    factorless: Vec<Uuid>,
    targets: Vec<Uuid>,
}

impl Set {
    fn all(&self) -> Vec<Uuid> {
        self.believed
            .iter()
            .chain(&self.factorless)
            .chain(&self.targets)
            .copied()
            .collect()
    }
    /// Claim at a position of `all()`.
    fn at(&self, pos: usize) -> Uuid {
        self.all()[pos]
    }
}

const N_BELIEVED: usize = 40;
const N_FACTORLESS: usize = 5;
const N_TARGETS: usize = 30;

async fn seed_set(pool: &PgPool, tag: &str) -> Set {
    let mut believed = Vec::new();
    for k in 0..N_BELIEVED {
        let bel = 0.2 + 0.7 * ((k % 8) as f64) / 7.0;
        let pl = (bel + 0.05 * ((k % 3) as f64)).min(1.0);
        believed.push(seed_claim_with_belief(pool, bel, pl, Some((bel + pl) / 2.0)).await);
    }
    let mut factorless = Vec::new();
    for k in 0..N_FACTORLESS {
        factorless.push(seed_claim(pool, &format!("{tag} factorless source {k}"), 0.5).await);
    }
    let mut targets = Vec::new();
    for k in 0..N_TARGETS {
        targets.push(seed_claim(pool, &format!("{tag} target {k}"), 0.5).await);
    }
    Set {
        believed,
        factorless,
        targets,
    }
}

const RELATIONSHIPS: &[&str] = &[
    "supports",
    "contradicts",
    "corroborates",
    "elaborates",
    "refutes",
    "generalizes",
    "specializes",
    "cites",
    "qualifies",
    "supports",
];

/// 500 rows over positions of a [`Set`]: no repeats, no self-loops, no
/// symmetric reversals. About one row in five takes a TARGET as its source,
/// so a later row reads a cache an earlier row wired (the chain case).
fn parity_rows() -> Vec<(usize, usize, &'static str)> {
    let n_sources = N_BELIEVED + N_FACTORLESS;
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let mut x: u64 = 0x2ab4_d695;
    let mut next = || {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (x >> 33) as usize
    };
    while rows.len() < 500 {
        let rel = RELATIONSHIPS[next() % RELATIONSHIPS.len()];
        let target = n_sources + next() % N_TARGETS;
        let source = if next() % 5 == 0 {
            n_sources + next() % N_TARGETS
        } else {
            next() % n_sources
        };
        if source == target {
            continue;
        }
        let key = if matches!(rel, "contradicts" | "corroborates") {
            (source.min(target), source.max(target), rel)
        } else {
            (source, target, rel)
        };
        if seen.insert(key) {
            rows.push((source, target, rel));
        }
    }
    rows
}

// ── parity ──────────────────────────────────────────────────────────────────

/// DONE criterion of 2ab4d695: a 500-edge batch equals 500 sequential
/// `link_epistemic` calls, in edges, mass functions and beliefs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_500_edge_batch_equals_500_sequential_link_epistemic_calls(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let seq = seed_set(&pool, "sequential").await;
    let bat = seed_set(&pool, "batch").await;
    let rows = parity_rows();
    assert!(
        rows.iter().any(|(s, _, _)| *s >= N_BELIEVED + N_FACTORLESS),
        "CALIBRATION: the fixture must hold chain rows (a target as a later source)"
    );

    for (s, t, rel) in &rows {
        do_link_epistemic(&server, &viewer, link(seq.at(*s), seq.at(*t), rel), None)
            .await
            .unwrap_or_else(|e| panic!("sequential link_epistemic {s}->{t} {rel}: {e:?}"));
    }
    let edges: Vec<_> = rows
        .iter()
        .map(|(s, t, rel)| edge(bat.at(*s), bat.at(*t), rel))
        .collect();
    let resp = run(
        &server,
        &viewer,
        batch(edges, BatchLinkMode::PerEdge, false),
    )
    .await;
    assert_eq!(resp["committed"], true);
    assert_eq!(resp["totals"]["created"], 500, "{}", resp["totals"]);
    assert!(statuses(&resp).iter().all(|s| s == "created"));

    let (seq_all, bat_all) = (seq.all(), bat.all());
    assert_eq!(
        edges_among(&pool, &seq_all).await,
        edges_among(&pool, &bat_all).await,
        "edge count"
    );
    assert_eq!(edges_among(&pool, &bat_all).await, 500);
    let seq_bbas = edge_bbas_on(&pool, &seq_all).await;
    assert!(
        seq_bbas > 100,
        "CALIBRATION: most rows wire a BBA, got {seq_bbas}"
    );
    assert_eq!(
        seq_bbas,
        edge_bbas_on(&pool, &bat_all).await,
        "edge BBA count"
    );
    assert_eq!(
        edge_added_among(&pool, &seq_all).await,
        edge_added_among(&pool, &bat_all).await,
        "edge.added count"
    );

    let seq_pos: HashMap<Uuid, usize> = seq_all.iter().enumerate().map(|(i, u)| (*u, i)).collect();
    let bat_pos: HashMap<Uuid, usize> = bat_all.iter().enumerate().map(|(i, u)| (*u, i)).collect();
    let mut wired_targets = 0;
    for pos in 0..seq_all.len() {
        let (a, b) = (seq.at(pos), bat.at(pos));
        let (ca, cb) = (cache(&pool, a).await, cache(&pool, b).await);
        assert!(
            close(ca.0, cb.0) && close(ca.1, cb.1) && close(ca.2, cb.2),
            "claim at position {pos}: sequential cache {ca:?} != batch cache {cb:?}"
        );
        let (ma, mb) = (
            bbas_by_edge(&pool, a, &seq_pos).await,
            bbas_by_edge(&pool, b, &bat_pos).await,
        );
        assert_eq!(
            ma.keys().collect::<Vec<_>>(),
            mb.keys().collect::<Vec<_>>(),
            "claim at position {pos}: which edges carry a BBA"
        );
        for (k, (va, sa, ea)) in &ma {
            let (vb, sb, eb) = &mb[k];
            assert!(
                masses_close(va, vb) && close(*sa, *sb) && ea == eb,
                "claim at position {pos}, edge {k:?}: {va} {sa:?} {ea:?} != {vb} {sb:?} {eb:?}"
            );
        }
        if !ma.is_empty() {
            wired_targets += 1;
        }
    }
    assert!(
        wired_targets >= 20,
        "CALIBRATION: {wired_targets} wired targets"
    );
}

// ── one recompute per target ────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn many_edges_into_one_target_recompute_it_once(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let target = seed_claim(&pool, "many-into-one target", 0.5).await;
    let mut edges = Vec::new();
    for k in 0..6 {
        let bel = 0.5 + 0.08 * f64::from(k);
        let s = seed_claim_with_belief(&pool, bel, bel, Some(bel)).await;
        edges.push(edge(
            s,
            target,
            if k == 3 { "contradicts" } else { "supports" },
        ));
    }
    let resp = run(
        &server,
        &viewer,
        batch(edges, BatchLinkMode::PerEdge, false),
    )
    .await;
    assert_eq!(resp["totals"]["belief_wired"], 6, "{resp}");
    assert_eq!(
        resp["totals"]["refolds"], 1,
        "one recompute for one target: {resp}"
    );
    let reported = &resp["targets"][0];
    assert_eq!(reported["claim_id"], target.to_string());
    let (bel, pl, betp) = cache(&pool, target).await;
    assert!(betp.is_some(), "the target's cache was refolded");
    assert!(close(reported["belief"]["belief"].as_f64(), bel));
    assert!(close(reported["belief"]["plausibility"].as_f64(), pl));
    assert!(close(reported["belief"]["pignistic_prob"].as_f64(), betp));
}

/// A batch waits for another writer of one of its links before it writes any of
/// them, so it holds no claim meanwhile.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_that_waits_for_a_link_holds_no_claim(pool: PgPool) {
    let server = server(&pool).await;
    let s = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let mut targets = [
        seed_claim(&pool, "waiting batch target one", 0.5).await,
        seed_claim(&pool, "waiting batch target two", 0.5).await,
    ];
    targets.sort_unstable();
    let mut other = pool.begin().await.expect("begin");
    let (stored, _) = epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
        &mut other, None, s, "claim", targets[1], "claim", "supports", None, None, None,
    )
    .await
    .expect("the other writer's link");

    let call = {
        let (server, pool) = (server.clone(), pool.clone());
        let rows = targets.iter().map(|t| edge(s, *t, "supports")).collect();
        tokio::spawn(async move {
            let viewer = fixture::public_viewer(&pool).await;
            run(&server, &viewer, batch(rows, BatchLinkMode::PerEdge, false)).await
        })
    };
    for tick in 0.. {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(&pool)
        .await
        .expect("read the waits");
        if waiting {
            break;
        }
        assert!(!call.is_finished() && tick < 1200, "the batch did not wait");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let free: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM claims WHERE id = $1 FOR NO KEY UPDATE SKIP LOCKED")
            .bind(targets[0])
            .fetch_all(&pool)
            .await
            .expect("probe the claim");
    assert_eq!(free, [targets[0]], "the batch wrote before it waited");
    other.commit().await.expect("commit the other writer");

    let resp = call.await.expect("the batch");
    assert_eq!(statuses(&resp), ["created", "existing"], "{resp}");
    assert_eq!(
        resp["results"][1]["edge_id"],
        stored.id.to_string(),
        "{resp}"
    );
}

/// `contradicts` and `corroborates` are one fact about a pair of claims. Two
/// calls that state it at the same time, from either end, by either tool, store
/// one link and one mass function, as they do one after the other.
#[sqlx::test(migrations = "../../migrations")]
async fn a_symmetric_link_made_twice_at_once_is_stored_and_counted_once(pool: PgPool) {
    let server = server(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let make = |by_batch: bool, source: Uuid, target: Uuid, relationship: &'static str| {
        let (server, viewer) = (&server, &viewer);
        async move {
            if by_batch {
                let rows = vec![edge(source, target, relationship)];
                let resp = run(server, viewer, batch(rows, BatchLinkMode::PerEdge, false)).await;
                resp["results"][0]["status"] == "created"
            } else {
                let result =
                    do_link_epistemic(server, viewer, link(source, target, relationship), None)
                        .await
                        .expect("link_epistemic");
                first_text(&result)["was_created"] == true
            }
        }
    };
    for (first_batch, second_batch, reversed) in [
        (false, false, false),
        (false, false, true),
        (true, false, false),
        (true, true, true),
    ] {
        for relationship in ["contradicts", "corroborates"] {
            for round in 0..3 {
                let case = format!(
                    "{relationship}, batches: {first_batch} {second_batch}, \
                     reversed: {reversed}, round {round}"
                );
                let a = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
                let b = seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await;
                let (s, t) = if reversed { (b, a) } else { (a, b) };
                let (one, two) = tokio::join!(
                    make(first_batch, a, b, relationship),
                    make(second_batch, s, t, relationship)
                );
                assert!(one != two, "{case}: one call creates the link");
                assert_eq!(edges_among(&pool, &[a, b]).await, 1, "{case}");
                assert_eq!(edge_bbas_on(&pool, &[a, b]).await, 1, "{case}");
            }
        }
    }
}

/// S -> T1, then T1 -> T2: T1 is refolded before the second row reads it, and
/// not again at the end; T2 once at the end. Two recomputes, and T1's wire
/// into T2 sees T1's belief (it is not `source_has_no_belief`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_refolds_the_middle_claim_before_it_is_read(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let s = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let t1 = seed_claim(&pool, "chain middle", 0.5).await;
    let t2 = seed_claim(&pool, "chain end", 0.5).await;
    let resp = run(
        &server,
        &viewer,
        batch(
            vec![edge(s, t1, "supports"), edge(t1, t2, "supports")],
            BatchLinkMode::PerEdge,
            false,
        ),
    )
    .await;
    assert_eq!(resp["results"][1]["belief_wired"], true, "{resp}");
    assert_eq!(resp["totals"]["refolds"], 2, "{resp}");
}

// ── dry_run ─────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn dry_run_reports_the_batch_and_writes_nothing(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let s1 = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let s2 = seed_claim_with_belief(&pool, 0.7, 0.8, Some(0.75)).await;
    let t = seed_claim(&pool, "dry run target", 0.5).await;
    let ids = [s1, s2, t];
    let before = cache(&pool, t).await;

    let resp = run(
        &server,
        &viewer,
        batch(
            vec![edge(s1, t, "supports"), edge(s2, t, "corroborates")],
            BatchLinkMode::PerEdge,
            true,
        ),
    )
    .await;
    assert_eq!(resp["dry_run"], true);
    assert_eq!(resp["committed"], false);
    assert_eq!(
        resp["totals"]["created"], 2,
        "the dry run reports the writes: {resp}"
    );
    assert_eq!(resp["totals"]["belief_wired"], 2, "{resp}");
    assert!(
        resp["targets"][0]["belief"]["pignistic_prob"]
            .as_f64()
            .is_some(),
        "the dry run reports the belief the batch would leave: {resp}"
    );

    assert_eq!(edges_among(&pool, &ids).await, 0, "no edge written");
    assert_eq!(
        edge_bbas_on(&pool, &ids).await,
        0,
        "no mass function written"
    );
    assert_eq!(
        edge_added_among(&pool, &ids).await,
        0,
        "no edge.added written"
    );
    assert_eq!(
        cache(&pool, t).await,
        before,
        "the target's cache is unchanged"
    );
}

// ── modes ───────────────────────────────────────────────────────────────────

/// A late row the DATABASE refuses (a `shifted_to` reversal of an edge that
/// already exists, which validation cannot see): `all_or_nothing` rolls back
/// the rows already written; `per_edge` keeps them and reports the failure.
#[sqlx::test(migrations = "../../migrations")]
async fn all_or_nothing_rolls_back_every_row_when_a_late_write_fails(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let s1 = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let s2 = seed_claim_with_belief(&pool, 0.8, 0.9, Some(0.85)).await;
    let t1 = seed_claim(&pool, "rollback target one", 0.5).await;
    let t2 = seed_claim(&pool, "rollback target two", 0.5).await;
    let earlier = seed_claim(&pool, "earlier value", 0.5).await;
    let later = seed_claim(&pool, "later value", 0.5).await;
    do_link_epistemic(&server, &viewer, link(earlier, later, "shifted_to"), None)
        .await
        .expect("the existing shifted_to edge");
    let written = [s1, s2, t1, t2];
    let rows = || {
        vec![
            edge(s1, t1, "supports"),
            edge(s2, t2, "supports"),
            edge(later, earlier, "shifted_to"),
        ]
    };

    let err = batch_link_epistemic(
        &server,
        &viewer,
        batch(rows(), BatchLinkMode::AllOrNothing, false),
        None,
    )
    .await
    .expect_err("all_or_nothing refuses the batch");
    assert!(err.message.contains("edge 2"), "{}", err.message);
    assert_eq!(err.data.as_ref().unwrap()["failed_index"], 2);
    assert_eq!(
        edges_among(&pool, &written).await,
        0,
        "rows 0 and 1 rolled back"
    );
    assert_eq!(edge_bbas_on(&pool, &written).await, 0);
    assert_eq!(edge_added_among(&pool, &written).await, 0);
    assert_eq!(
        cache(&pool, t1).await.2,
        None,
        "t1's cache was not refolded"
    );

    let resp = run(
        &server,
        &viewer,
        batch(rows(), BatchLinkMode::PerEdge, false),
    )
    .await;
    assert_eq!(statuses(&resp), ["created", "created", "failed"], "{resp}");
    assert_eq!(resp["committed"], true);
    assert_eq!(edges_among(&pool, &written).await, 2);
    assert_eq!(edge_bbas_on(&pool, &written).await, 2);
    assert!(cache(&pool, t1).await.2.is_some());
}

// ── validation ──────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn validation_rejects_each_bad_row_before_anything_is_written(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool)
        .await
        .with_contradict_compound_guard(ContradictCompoundGuard::Refuse);
    let s = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let t = seed_claim(&pool, "validation target", 0.5).await;
    let u = seed_claim(&pool, "validation other", 0.5).await;
    let compound = seed_claim(
        &pool,
        "the catalyst raised the yield, but it shortened the column life.",
        0.5,
    )
    .await;
    let hidden = seed_claim(&pool, "someone else's private claim", 0.5).await;
    let stranger = seed_agent(&pool).await;
    stamp_group_private(&pool, hidden, personal_group_of(&pool, stranger).await).await;
    let missing = Uuid::new_v4();

    let mut reserved = edge(s, u, "supports");
    reserved.properties = Some(serde_json::json!({"dedup": {"rule": "x"}}));
    let mut rows = vec![
        edge(s, t, "supports"),       // 0 valid
        edge(s, t, "supports"),       // 1 repeats 0
        edge(t, u, "contradicts"),    // 2 valid
        edge(u, t, "CONTRADICTS"),    // 3 the same edge as 2
        edge(s, s, "supports"),       // 4 self-loop
        edge(s, t, "supersedes"),     // 5 not on the allow-list
        edge(s, missing, "supports"), // 6 target missing
        edge(hidden, t, "supports"),  // 7 source unreadable
        edge(s, compound, "refutes"), // 8 refused compound target
        reserved,                     // 9 reserved property
        edge(t, u, "shifted_to"),     // 10 valid
        edge(u, t, "shifted_to"),     // 11 reverses 10
    ];
    rows.push(BatchLinkEpistemicEdge {
        source_claim_id: "not-a-uuid".into(),
        ..edge(s, t, "supports")
    }); // 12

    // all_or_nothing: refused, nothing written.
    let all = [s, t, u, compound, hidden];
    let err = batch_link_epistemic(
        &server,
        &viewer,
        batch(rows.clone(), BatchLinkMode::AllOrNothing, false),
        None,
    )
    .await
    .expect_err("an invalid all_or_nothing batch is refused");
    assert!(
        err.message.contains("nothing was written"),
        "{}",
        err.message
    );
    let rejected: Vec<u64> = err.data.as_ref().unwrap()["rejected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["index"].as_u64().unwrap())
        .collect();
    assert_eq!(rejected, [1, 3, 4, 5, 6, 7, 8, 9, 11, 12]);
    assert_eq!(edges_among(&pool, &all).await, 0);

    // per_edge: the three valid rows land, every other row is rejected with
    // the text link_epistemic gives the same request.
    let resp = run(
        &server,
        &viewer,
        batch(rows.clone(), BatchLinkMode::PerEdge, false),
    )
    .await;
    let st = statuses(&resp);
    for (i, s) in st.iter().enumerate() {
        let want = if [0, 2, 10].contains(&i) {
            "created"
        } else {
            "rejected"
        };
        assert_eq!(s, want, "row {i}: {}", resp["results"][i]);
    }
    assert_eq!(edges_among(&pool, &all).await, 3);
    let err_of = |i: usize| resp["results"][i]["error"].as_str().unwrap().to_string();
    assert!(err_of(1).contains("repeats row 0"));
    assert!(err_of(3).contains("repeats row 2"));
    assert!(err_of(11).contains("reverses row 10"));
    assert_eq!(
        resp["results"][8]["error_data"]["error"],
        "compound_contradiction_target"
    );
    for i in [4, 5, 6, 7, 8, 9, 12] {
        let r = &rows[i];
        let single = do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: r.source_claim_id.clone(),
                target_claim_id: r.target_claim_id.clone(),
                relationship: r.relationship.clone(),
                properties: r.properties.clone(),
            },
            None,
        )
        .await
        .expect_err("link_epistemic refuses the same request");
        assert_eq!(err_of(i), single.message, "row {i}");
    }
}

/// The batch and `link_epistemic` share ONE check, so they accept and refuse
/// exactly the same relationship spellings, with the same text. (When a
/// spelling is retired from `link_epistemic`, this keeps the batch from
/// accepting it.)
#[sqlx::test(migrations = "../../migrations")]
async fn batch_and_link_epistemic_accept_the_same_spellings(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    for spelling in [
        "supports",
        "SUPPORTS",
        "Contradicts",
        "corroborates",
        "elaborates",
        "ELABORATES",
        "cites",
        "CITES",
        "qualifies",
        "EQUIVALENT_TO",
        "equivalent_to",
        "Equivalent_To",
        "same_as",
        "SAME_MEANING_AS",
        "same_meaning_as",
        "shifted_to",
        "supersedes",
        "decomposes_to",
        "",
    ] {
        let (a1, b1) = (
            seed_claim(&pool, &format!("single {spelling} a"), 0.5).await,
            seed_claim(&pool, &format!("single {spelling} b"), 0.5).await,
        );
        let (a2, b2) = (
            seed_claim(&pool, &format!("batch {spelling} a"), 0.5).await,
            seed_claim(&pool, &format!("batch {spelling} b"), 0.5).await,
        );
        let single = do_link_epistemic(&server, &viewer, link(a1, b1, spelling), None).await;
        let resp = run(
            &server,
            &viewer,
            batch(vec![edge(a2, b2, spelling)], BatchLinkMode::PerEdge, false),
        )
        .await;
        let row = &resp["results"][0];
        match single {
            Ok(ok) => {
                assert_eq!(row["status"], "created", "{spelling:?}: {row}");
                assert_eq!(
                    row["relationship"],
                    first_text(&ok)["relationship"],
                    "{spelling:?}: the same stored spelling"
                );
            }
            Err(e) => {
                assert_eq!(row["status"], "rejected", "{spelling:?}: {row}");
                assert_eq!(row["error"].as_str(), Some(&*e.message), "{spelling:?}");
            }
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_empty_or_oversized_batch_is_refused(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let (a, b) = (
        seed_claim(&pool, "cap a", 0.5).await,
        seed_claim(&pool, "cap b", 0.5).await,
    );
    for n in [0, 1001] {
        let edges = (0..n).map(|_| edge(a, b, "supports")).collect();
        let err = batch_link_epistemic(
            &server,
            &viewer,
            batch(edges, BatchLinkMode::PerEdge, false),
            None,
        )
        .await
        .expect_err("refused");
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{n}");
    }
    assert_eq!(edges_among(&pool, &[a, b]).await, 0);
}

// ── a refold the database refuses ───────────────────────────────────────────

/// Make every cache write of `claim` fail, as a database fault during its
/// refold would. Nothing else in a link writes that claim's cache column.
async fn refuse_refolds_of(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "CREATE OR REPLACE FUNCTION test_refuse_refold() RETURNS trigger \
         LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'test: refold refused'; END$$",
    )
    .execute(pool)
    .await
    .expect("the refusing trigger function");
    sqlx::query(&format!(
        "CREATE TRIGGER test_refuse_refold BEFORE UPDATE OF pignistic_prob ON claims \
         FOR EACH ROW WHEN (NEW.id = '{claim}'::uuid) EXECUTE FUNCTION test_refuse_refold()"
    ))
    .execute(pool)
    .await
    .expect("the refusing trigger");
}

/// S -> T1, T1 -> T2, S -> T3 where T1's refold always fails. Row 1 reads T1
/// as its source while T1's refold is still due, and that refold fails: the
/// row is written anyway on T1's unchanged cache (as a sequential call would
/// read it, its predecessor's refold having rolled back), and T1's failure is
/// reported on T1's target entry, not hidden behind `committed: true`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_refold_drops_no_row_and_is_reported_on_its_target(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let s = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let t1 = seed_claim(&pool, "refold fault middle", 0.5).await;
    let t2 = seed_claim(&pool, "refold fault end", 0.5).await;
    let t3 = seed_claim(&pool, "refold fault bystander", 0.5).await;
    refuse_refolds_of(&pool, t1).await;
    let ids = [s, t1, t2, t3];
    let rows = || {
        vec![
            edge(s, t1, "supports"),
            edge(t1, t2, "supports"),
            edge(s, t3, "supports"),
        ]
    };

    batch_link_epistemic(
        &server,
        &viewer,
        batch(rows(), BatchLinkMode::AllOrNothing, false),
        None,
    )
    .await
    .expect_err("all_or_nothing refuses a batch whose refold fails");
    assert_eq!(
        edges_among(&pool, &ids).await,
        0,
        "all_or_nothing rolled back"
    );

    let resp = run(
        &server,
        &viewer,
        batch(rows(), BatchLinkMode::PerEdge, false),
    )
    .await;
    assert_eq!(
        statuses(&resp),
        ["created", "created", "created"],
        "a failed refold of its source must not drop row 1: {resp}"
    );
    assert_eq!(resp["committed"], true);
    assert_eq!(edges_among(&pool, &ids).await, 3);
    let entry = |id: Uuid| {
        resp["targets"]
            .as_array()
            .expect("targets")
            .iter()
            .find(|t| t["claim_id"] == id.to_string())
            .unwrap_or_else(|| panic!("target {id} reported: {resp}"))
            .clone()
    };
    assert_eq!(entry(t1)["refold_failed"], true, "{resp}");
    assert_eq!(entry(t3)["refold_failed"], false, "{resp}");
    assert_eq!(
        cache(&pool, t1).await.2,
        None,
        "CALIBRATION: the trigger refused T1's refold"
    );
    assert!(cache(&pool, t3).await.2.is_some(), "T3 refolded");
    assert_eq!(
        edge_bbas_on(&pool, &[t1]).await,
        1,
        "row 0's mass function is stored"
    );
}

// ── identity, viewer, re-hits, warn ─────────────────────────────────────────

/// An HTTP caller links two claims private to its own group: the edge is
/// written under the caller's identity (`owned_by_caller`). An outsider
/// sending the same row cannot read the source, which is reported exactly as
/// a missing claim, and nothing is written for it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_http_caller_links_its_private_claims_and_an_outsider_cannot(pool: PgPool) {
    let server = server(&pool).await;
    let (caller, token, caller_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let (_outsider, out_token, out_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, caller).await;
    let s = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let t = seed_claim(&pool, "the caller's private target", 0.5).await;
    stamp_group_private(&pool, s, group).await;
    stamp_group_private(&pool, t, group).await;
    let rows = || batch(vec![edge(s, t, "supports")], BatchLinkMode::PerEdge, false);

    let out = first_text(
        &batch_link_epistemic(&server, &out_viewer, rows(), Some(&out_token))
            .await
            .expect("the outsider's batch answers per row"),
    );
    assert_eq!(statuses(&out), ["rejected"], "{out}");
    assert_eq!(
        out["results"][0]["error"],
        format!("source_claim_id {s} not found"),
        "{out}"
    );
    assert_eq!(edges_among(&pool, &[s, t]).await, 0);

    let resp = first_text(
        &batch_link_epistemic(&server, &caller_viewer, rows(), Some(&token))
            .await
            .expect("the caller's batch"),
    );
    assert_eq!(statuses(&resp), ["created"], "{resp}");
    assert_eq!(resp["results"][0]["owned_by_caller"], true, "{resp}");
    assert_eq!(resp["results"][0]["belief_wired"], true, "{resp}");
    assert_eq!(edges_among(&pool, &[s, t]).await, 1);
}

/// A row naming an edge that already exists is `existing`, with the
/// `belief_wired` / `belief_wired_reason` a repeated `link_epistemic` call
/// reports, and it costs no recompute.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_re_hits_an_existing_edge_reports_what_link_epistemic_does(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool).await;
    let (s1, t1) = (
        seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await,
        seed_claim(&pool, "re-hit single target", 0.5).await,
    );
    let (s2, t2) = (
        seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await,
        seed_claim(&pool, "re-hit batch target", 0.5).await,
    );
    do_link_epistemic(&server, &viewer, link(s1, t1, "supports"), None)
        .await
        .expect("first single call");
    let again = first_text(
        &do_link_epistemic(&server, &viewer, link(s1, t1, "supports"), None)
            .await
            .expect("repeated single call"),
    );
    let rows = || {
        batch(
            vec![edge(s2, t2, "supports")],
            BatchLinkMode::PerEdge,
            false,
        )
    };
    let first = run(&server, &viewer, rows()).await;
    let resp = run(&server, &viewer, rows()).await;

    assert_eq!(statuses(&resp), ["existing"], "{resp}");
    let r = &resp["results"][0];
    assert_eq!(r["edge_id"], first["results"][0]["edge_id"], "{resp}");
    assert_eq!(
        r["belief_wired"], again["belief_wired"],
        "{resp} vs {again}"
    );
    assert_eq!(
        r["belief_wired_reason"], again["belief_wired_reason"],
        "{resp} vs {again}"
    );
    assert_eq!(resp["totals"]["existing"], 1);
    assert_eq!(resp["totals"]["refolds"], 0, "a re-hit refolds nothing");
    assert_eq!(
        edge_bbas_on(&pool, &[t2]).await,
        1,
        "no second mass function"
    );
}

/// Under the `warn` guard a contradiction onto a compound target is written
/// and the row carries `partial_contradiction_risk`, as `link_epistemic`'s
/// response does.
#[sqlx::test(migrations = "../../migrations")]
async fn warn_mode_writes_a_compound_contradiction_and_flags_the_row(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = server(&pool)
        .await
        .with_contradict_compound_guard(ContradictCompoundGuard::Warn);
    let s = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let compound = seed_claim(
        &pool,
        "warn row: the catalyst raised the yield, but it shortened the column life.",
        0.5,
    )
    .await;
    let resp = run(
        &server,
        &viewer,
        batch(
            vec![edge(s, compound, "contradicts")],
            BatchLinkMode::PerEdge,
            false,
        ),
    )
    .await;
    assert_eq!(statuses(&resp), ["created"], "{resp}");
    assert_eq!(
        resp["results"][0]["partial_contradiction_risk"]["conjuncts"], 2,
        "{resp}"
    );
    assert_eq!(edges_among(&pool, &[s, compound]).await, 1);
}

/// Two batches over the same targets, one in reverse, run at once: every row
/// of both is written and wired, in both modes. Rows are written in target-id
/// order, so neither batch holds a target the other's earlier row needs.
#[sqlx::test(migrations = "../../migrations")]
async fn overlapping_batches_in_opposite_orders_write_every_row(pool: PgPool) {
    const TARGETS: usize = 40;
    let server = server(&pool).await;
    for (mode, round) in [
        (BatchLinkMode::PerEdge, 0),
        (BatchLinkMode::AllOrNothing, 0),
        (BatchLinkMode::PerEdge, 1),
        (BatchLinkMode::AllOrNothing, 1),
    ] {
        let mut targets = Vec::with_capacity(TARGETS);
        for _ in 0..TARGETS {
            targets.push(seed_claim_with_belief(&pool, 0.2, 0.9, Some(0.6)).await);
        }
        let mut calls = Vec::new();
        for reversed in [false, true] {
            let source = seed_claim_with_belief(&pool, 0.8, 0.95, Some(0.6)).await;
            let mut order = targets.clone();
            if reversed {
                order.reverse();
            }
            let params = batch(
                order.iter().map(|t| edge(source, *t, "supports")).collect(),
                mode,
                false,
            );
            let (server, pool) = (server.clone(), pool.clone());
            calls.push(tokio::spawn(async move {
                let viewer = fixture::public_viewer(&pool).await;
                (order, run(&server, &viewer, params).await)
            }));
        }
        for call in calls {
            let (order, resp) = call.await.expect("the batch");
            let rows = resp["results"].as_array().expect("results");
            assert_eq!(rows.len(), TARGETS);
            for (i, (row, target)) in rows.iter().zip(&order).enumerate() {
                assert_eq!(row["index"], i, "{mode:?} {round}: {row}");
                assert_eq!(row["belief_target_claim_id"], target.to_string(), "{row}");
                assert_eq!(row["status"], "created", "{mode:?} {round}: {row}");
                assert_eq!(row["belief_wired"], true, "{mode:?} {round}: {row}");
            }
        }
        assert_eq!(
            edge_bbas_on(&pool, &targets).await,
            2 * TARGETS as i64,
            "{mode:?} {round}: one BBA per edge"
        );
    }
}

/// A batch holds every row's link locks before it holds a target's row: the
/// commit of a candidate claim holds that claim's link lock while it waits for
/// the claims its links target, so the other order could deadlock with it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_waits_for_its_link_locks_before_it_holds_a_target(pool: PgPool) {
    let server = server(&pool).await;
    let (_, _, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let free = seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await;
    let busy = seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await;
    let mut targets = [
        seed_claim(&pool, "first target", 0.5).await,
        seed_claim(&pool, "second target", 0.5).await,
    ];
    targets.sort();

    // The lock a commit of `busy` holds.
    let mut held = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('epigraph.link_endpoint'), hashtext($1::text))",
    )
    .bind(busy)
    .execute(&mut *held)
    .await
    .expect("hold the link lock");

    let rows = vec![
        edge(free, targets[0], "supports"),
        edge(busy, targets[1], "supports"),
    ];
    let batch = run(
        &server,
        &viewer,
        batch(rows, BatchLinkMode::AllOrNothing, false),
    );
    tokio::pin!(batch);
    let waiting = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event = 'advisory')",
        )
        .fetch_one(&pool)
        .await
        .expect("read the waits")
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = &mut batch => panic!("the batch did not wait for the link lock"),
        () = waiting => {}
    }
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(targets[0])
        .execute(&mut *held)
        .await
        .expect("the waiting batch holds no target's row");
    held.commit().await.expect("release");
    assert_eq!(statuses(&batch.await), ["created", "created"]);
}

/// A batch holds the pair lock of every symmetric row before it holds a
/// target's row (`EdgeRepository::lock_symmetric_pairs_conn` states the order):
/// while it waits for one, the other writer of that fact can lock any target.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_waits_for_its_symmetric_pairs_before_it_holds_a_target(pool: PgPool) {
    let server = server(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let free = seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await;
    let mut targets = [
        seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await,
        seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await,
    ];
    targets.sort();
    let busy = seed_claim_with_belief(&pool, 0.6, 0.8, Some(0.7)).await;
    // A symmetric link stored both ways round, neither counted yet.
    for (source, target) in [(busy, targets[1]), (targets[1], busy)] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'contradicts')",
        )
        .bind(source)
        .bind(target)
        .execute(&pool)
        .await
        .expect("store the link");
    }
    let mut held = pool.begin().await.expect("begin");
    epigraph_db::EdgeRepository::lock_symmetric_pairs_conn(
        &mut held,
        &[(targets[1], busy, "contradicts")],
    )
    .await
    .expect("hold the pair");

    let rows = vec![
        edge(free, targets[0], "supports"),
        edge(busy, targets[1], "contradicts"),
    ];
    let batch = run(
        &server,
        &viewer,
        batch(rows, BatchLinkMode::AllOrNothing, false),
    );
    tokio::pin!(batch);
    let waiting = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event = 'advisory')",
        )
        .fetch_one(&pool)
        .await
        .expect("read the waits")
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = &mut batch => panic!("the batch did not wait for the pair"),
        () = waiting => {}
    }
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) FOR UPDATE NOWAIT")
        .bind(targets)
        .execute(&mut *held)
        .await
        .expect("the waiting batch holds no target's row");
    held.commit().await.expect("release");
    assert_eq!(statuses(&batch.await), ["created", "existing"]);
    assert_eq!(edge_bbas_on(&pool, &[targets[1], busy]).await, 1);
}
