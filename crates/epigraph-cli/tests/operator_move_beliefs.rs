//! What claims count after `epigraph-operator restrict-claims`,
//! `regroup-claims` and their reversal, driven through the real binary.
//!
//! A claim's cached belief counts a BBA only while everyone who reads the claim
//! may read what the BBA comes from. These commands change who reads a claim, so
//! they change what it, and the claims it feeds, may count
//! (`epigraph_engine::visibility_act`, "The operator commands").
//!
//! Every BBA here supports `h0` and is stored undiscounted, so a claim that
//! counts masses `m1..mk` has the pignistic probability
//! `1 - (1 - m1)...(1 - mk) / 2`: the uncommitted mass is the product, and half
//! of it goes to `h0`. The expected numbers are worked out by that formula.

mod viewer_fixture;

use epigraph_db::MassFunctionRepository;
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief, EdgeFactorOutcome,
};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
/// Every claim's own evidence.
const OWN: f64 = 0.6;
/// What a claim alone with its own evidence shows: 1 - 0.4 / 2.
const ALONE: f64 = 0.8;
/// The same with one edge of mass 0.5 on top: 1 - 0.4 * 0.5 / 2.
const FED: f64 = 0.9;

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

struct World {
    pool: PgPool,
    frame: Uuid,
    operator: Uuid,
    /// The operator's group: `restrict-claims` moves to it, `regroup-claims`
    /// from it.
    home: Uuid,
    /// The other team, which `regroup-claims` moves to.
    team: Uuid,
    dir: PathBuf,
}

async fn world(pool: PgPool) -> World {
    let (operator, home) = fixture::seed_human_operator(&pool, "mover").await;
    let team: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ('receiving', 'did:epigraph:group:' || gen_random_uuid()::text, ''::bytea, \
                 'team', $1) RETURNING id",
    )
    .bind(operator)
    .fetch_one(&pool)
    .await
    .expect("seed the team");
    fixture::seed_membership(&pool, operator, team, "admin").await;
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &bypass)
        .await
        .expect("binary_truth");
    let dir = std::env::temp_dir().join(format!("operator-beliefs-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    World {
        pool,
        frame,
        operator,
        home,
        team,
        dir,
    }
}

/// Evidence of mass `m` on `claim` and its BBA.
async fn evidence(w: &World, claim: Uuid, m: f64) {
    let ev = fixture::seed_evidence(&w.pool, claim, "testimony").await;
    MassFunctionRepository::store_for_evidence(
        &w.pool,
        claim,
        w.frame,
        Some(w.operator),
        Some(ev),
        &serde_json::json!({"0": m, "0,1": 1.0 - m}),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(ev),
    )
    .await
    .expect("store a BBA");
}

/// Fold `claim`'s cache and copy it into `truth_value`, as a write of evidence
/// does.
async fn refold(w: &World, claim: Uuid) {
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    recompute_claim_cached_belief(
        &mut w.pool.acquire().await.expect("acquire"),
        &bypass,
        claim,
    )
    .await
    .expect("refold");
    sqlx::query("UPDATE claims SET truth_value = pignistic_prob WHERE id = $1")
        .bind(claim)
        .execute(&w.pool)
        .await
        .expect("mirror");
}

/// A claim with its own evidence: public, or the home group's.
async fn claim(w: &World, name: &str, public: bool) -> Uuid {
    let id = if public {
        fixture::seed_public_claim(&w.pool, w.operator, name).await
    } else {
        fixture::seed_group_claim(&w.pool, w.operator, w.home, name).await
    };
    evidence(w, id, OWN).await;
    refold(w, id).await;
    id
}

/// A `supports` edge and the BBA the engine derives for it from what `from`
/// shows now.
async fn derive(w: &World, from: Uuid, to: Uuid) -> Uuid {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&w.pool)
    .await
    .expect("supports");
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    let wired = auto_wire_ds_for_edge(&mut conn, &bypass, edge, w.operator, from, to, "supports")
        .await
        .expect("wire");
    assert_eq!(wired, EdgeFactorOutcome::Wired, "PREMISE");
    edge
}

/// [`derive`], with the BBA's mass set to `m` so that the sums stay simple.
async fn feed(w: &World, from: Uuid, to: Uuid, m: f64) {
    let edge = derive(w, from, to).await;
    let set = sqlx::query(
        "UPDATE mass_functions SET masses = $2, source_strength = 1.0, \
                evidence_type = NULL, locality_tag = 'unknown' \
          WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge)
    .bind(serde_json::json!({"0": m, "0,1": 1.0 - m}))
    .execute(&w.pool)
    .await
    .expect("set the edge's mass");
    assert_eq!(set.rows_affected(), 1, "PREMISE: the edge has one BBA");
    refold(w, to).await;
}

async fn betp(w: &World, claim: Uuid) -> f64 {
    sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&w.pool)
        .await
        .expect("the claim's pignistic probability")
}

async fn truth(w: &World, claim: Uuid) -> f64 {
    sqlx::query_scalar("SELECT truth_value FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&w.pool)
        .await
        .expect("the claim's truth_value")
}

async fn set_cache(w: &World, claim: Uuid, p: f64) {
    sqlx::query(
        "UPDATE claims SET pignistic_prob = $2, belief = $2 - 0.2, plausibility = $2 + 0.2 WHERE id = $1",
    )
    .bind(claim)
    .bind(p)
    .execute(&w.pool)
    .await
    .expect("set the cache");
}

async fn expect(w: &World, claim: Uuid, p: f64, what: &str) {
    let got = betp(w, claim).await;
    assert!(close(got, p), "{what}: expected {p}, got {got}");
}

/// Store the global fold a scoped read would have left on `claim`.
async fn store_global(w: &World, claim: Uuid) {
    sqlx::query(
        "INSERT INTO ds_combined_beliefs (frame_id, claim_id, scope_type, belief, plausibility, \
                                          pignistic_prob) \
         SELECT $1, id, 'global', belief, plausibility, pignistic_prob FROM claims WHERE id = $2",
    )
    .bind(w.frame)
    .bind(claim)
    .execute(&w.pool)
    .await
    .expect("store the global fold");
}

async fn stored_global(w: &World, claim: Uuid) -> Vec<f64> {
    sqlx::query_scalar("SELECT pignistic_prob FROM ds_combined_beliefs WHERE claim_id = $1")
        .bind(claim)
        .fetch_all(&w.pool)
        .await
        .expect("the stored fold")
}

async fn group_of(w: &World, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar(
        "SELECT CASE WHEN visibility = 'public' THEN NULL ELSE owner_group_id END \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&w.pool)
    .await
    .expect("the claim's readers")
}

/// Run the binary; whether it did all it was asked. Exit 3 is a claim it held.
async fn run_op(w: &World, args: &[&str]) -> bool {
    let url = fixture::database_url_for(&w.pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env("EPIGRAPH_OPERATOR_MAINTENANCE_DSN", &url)
        .output()
        .expect("spawn epigraph-operator");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        matches!(out.status.code(), Some(0 | 3)),
        "{args:?}: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out.status.success()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Move {
    /// Public claims to the home group.
    Restrict,
    /// The home group's claims to the team.
    Regroup,
}

impl Move {
    /// The group the command takes its claims from; none for public ones.
    fn from(self, w: &World) -> Option<Uuid> {
        match self {
            Self::Restrict => None,
            Self::Regroup => Some(w.home),
        }
    }

    /// The group the command puts its claims in.
    fn to(self, w: &World) -> Uuid {
        match self {
            Self::Restrict => w.home,
            Self::Regroup => w.team,
        }
    }
}

/// Move `claims`, `batch` at a time; returns the manifest its reversal takes.
async fn apply(w: &World, act: Move, claims: &[Uuid], batch: usize) -> PathBuf {
    let run = Uuid::new_v4();
    let ids = w.dir.join(format!("{run}.ids"));
    let list: Vec<String> = claims.iter().map(ToString::to_string).collect();
    std::fs::write(&ids, list.join("\n")).expect("ids file");
    let manifest = w.dir.join(format!("{run}.manifest"));
    let (home, team, operator) = (
        w.home.to_string(),
        w.team.to_string(),
        w.operator.to_string(),
    );
    let (count, batch) = (claims.len().to_string(), batch.to_string());
    let mut args = match act {
        Move::Restrict => vec!["restrict-claims", "--target-group", &home],
        Move::Regroup => vec![
            "regroup-claims",
            "--source-group",
            &home,
            "--target-group",
            &team,
        ],
    };
    args.extend([
        "--claims-file",
        ids.to_str().unwrap(),
        "--operator",
        &operator,
        "--manifest-out",
        manifest.to_str().unwrap(),
        "--batch-size",
        &batch,
        "--apply",
        "--confirm-count",
        &count,
        "--ruling",
        "test ruling",
        "--reason",
        "test",
    ]);
    assert!(run_op(w, &args).await, "PREMISE: nothing is held");
    for &c in claims {
        assert_eq!(group_of(w, c).await, Some(act.to(w)), "PREMISE: it moved");
    }
    manifest
}

/// Reverse `manifest`; whether every claim went back.
async fn reverse_what_may(w: &World, manifest: &Path) -> bool {
    run_op(
        w,
        &[
            "reown-reverse",
            "--manifest",
            manifest.to_str().unwrap(),
            "--apply",
        ],
    )
    .await
}

async fn reverse(w: &World, act: Move, manifest: &Path, claims: &[Uuid]) {
    assert!(reverse_what_may(w, manifest).await, "PREMISE: none is held");
    for &c in claims {
        assert_eq!(group_of(w, c).await, act.from(w), "PREMISE: it went back");
    }
}

/// The scheduled replay, once.
async fn replay(w: &World) {
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let report = epigraph_engine::admin_cascade::replay_deferred(
        &mut w.pool.acquire().await.expect("acquire"),
        &bypass,
        "test",
        1_000,
        5,
    )
    .await
    .expect("replay");
    assert_eq!(
        (report.failed, report.unreadable, report.stuck.len()),
        (0, 0, 0),
        "{report:?}"
    );
}

/// A claim that stays loses the evidence of one that moves out of its readers'
/// sight (0.9 to 0.8), and has it again after the reversal. The moved claim has
/// the same evidence for fewer readers, and keeps its number. The claim's stored
/// global fold follows, and its `truth_value` only where that showed the cache.
async fn a_feeder_leaves_and_comes_back(w: &World, act: Move) {
    let public = act == Move::Restrict;
    let moved = claim(w, "moves", public).await;
    let fed = claim(w, "fed", public).await;
    let by_hand = claim(w, "fed, truth set by hand", public).await;
    for to in [fed, by_hand] {
        feed(w, moved, to, 0.5).await;
        expect(w, to, FED, "PREMISE").await;
    }
    sqlx::query("UPDATE claims SET truth_value = 0.33 WHERE id = $1")
        .bind(by_hand)
        .execute(&w.pool)
        .await
        .expect("set by hand");
    store_global(w, fed).await;

    let manifest = apply(w, act, &[moved], 500).await;
    expect(w, fed, ALONE, "its feeder left").await;
    expect(w, by_hand, ALONE, "its feeder left").await;
    expect(w, moved, ALONE, "the moved claim").await;
    assert!(close(truth(w, fed).await, ALONE), "truth follows the cache");
    assert!(close(truth(w, by_hand).await, 0.33), "set by hand");
    let stored = stored_global(w, fed).await;
    assert!(
        stored.len() == 1 && close(stored[0], ALONE),
        "the stored fold: {stored:?}"
    );

    reverse(w, act, &manifest, &[moved]).await;
    expect(w, fed, FED, "its feeder is back").await;
    expect(w, by_hand, FED, "its feeder is back").await;
    expect(w, moved, ALONE, "the moved claim, back").await;
    assert!(close(truth(w, fed).await, FED), "truth follows the cache");
    assert!(close(truth(w, by_hand).await, 0.33), "set by hand");
    let stored = stored_global(w, fed).await;
    assert!(
        stored.len() == 1 && close(stored[0], FED),
        "the stored fold: {stored:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claim_stops_counting_a_restricted_one_until_it_is_back(pool: PgPool) {
    a_feeder_leaves_and_comes_back(&world(pool).await, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_group_claim_stops_counting_one_regrouped_away_until_it_is_back(pool: PgPool) {
    a_feeder_leaves_and_comes_back(&world(pool).await, Move::Regroup).await;
}

/// A regrouped claim has readers who may not read what stayed: two claims of the
/// old group that feed it, 0.5 each. It counted both,
/// 1 - 0.4 * 0.5 * 0.5 / 2 = 0.95, and then its own evidence only, 0.8.
#[sqlx::test(migrations = "../../migrations")]
async fn a_regrouped_claim_counts_only_what_its_new_readers_may_read(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", false).await;
    for n in 0..2 {
        let stays = claim(&w, &format!("stays {n}"), false).await;
        feed(&w, stays, moved, 0.5).await;
    }
    expect(&w, moved, 0.95, "PREMISE").await;

    let manifest = apply(&w, Move::Regroup, &[moved], 500).await;
    expect(&w, moved, ALONE, "for the new readers").await;
    reverse(&w, Move::Regroup, &manifest, &[moved]).await;
    expect(&w, moved, 0.95, "for the old readers").await;
}

/// Make `claim` a compound; its cache stays as written.
async fn make_compound(w: &World, compound: Uuid) {
    let part = claim(w, &format!("part of {compound}"), true).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(compound)
    .bind(part)
    .execute(&w.pool)
    .await
    .expect("decomposes_to");
}

/// A compound has no evidence of its own to fold. Where its cache counted the
/// restricted claim it goes to full ignorance (0.5); where it did not, or was
/// not a fold in the first place, it stays. The reversal lets it count more, and
/// a number folded without that stays too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_compound_that_counted_a_restricted_claim_goes_to_ignorance(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let counted = claim(&w, "compound, counted it", true).await;
    let by_other_means = claim(&w, "compound, not a fold", true).await;
    let later = claim(&w, "a compound after the move", true).await;
    for c in [counted, by_other_means, later] {
        feed(&w, moved, c, 0.5).await;
        expect(&w, c, FED, "PREMISE").await;
    }
    make_compound(&w, counted).await;
    make_compound(&w, by_other_means).await;
    set_cache(&w, by_other_means, 0.42).await;

    let manifest = apply(&w, Move::Restrict, &[moved], 500).await;
    expect(&w, counted, 0.5, "it counted the restricted claim").await;
    expect(&w, by_other_means, 0.42, "it was no fold").await;
    expect(&w, later, ALONE, "no compound yet").await;

    make_compound(&w, later).await;
    reverse(&w, Move::Restrict, &manifest, &[moved]).await;
    expect(&w, later, ALONE, "it counts nothing it may not").await;
}

/// A number no evidence explains, on a claim that was restricted: its readers
/// had it before, so the reversal gives it back as it was. One written while the
/// claim was restricted is not theirs: they get full ignorance.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_gives_back_the_number_the_readers_had_and_no_later_one(pool: PgPool) {
    let w = world(pool).await;
    let kept = fixture::seed_public_claim(&w.pool, w.operator, "kept").await;
    let written = fixture::seed_public_claim(&w.pool, w.operator, "written").await;
    set_cache(&w, kept, 0.42).await;
    set_cache(&w, written, 0.42).await;
    let manifest = apply(&w, Move::Restrict, &[kept, written], 500).await;
    expect(&w, kept, 0.42, "fewer readers").await;
    set_cache(&w, written, 0.77).await;
    reverse(&w, Move::Restrict, &manifest, &[kept, written]).await;
    expect(&w, kept, 0.42, "what its readers had").await;
    expect(&w, written, 0.5, "a number of the group's").await;
}

/// More claims further down than one batch refolds. Each is fed by a claim that
/// is fed by the restricted one. What each must show is what a claim shows that
/// is fed by one alone with its evidence. The batch refolds some; the rest, and
/// every stored fold, keep the earlier value until the replay.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_finishes_the_claims_further_down(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let fed = claim(&w, "fed", true).await;
    feed(&w, moved, fed, 0.5).await;
    let alone = claim(&w, "alone", true).await;
    let twin = claim(&w, "fed by the one alone", true).await;
    derive(&w, alone, twin).await;
    refold(&w, twin).await;
    let after = betp(&w, twin).await;
    let mut further = Vec::new();
    for n in 0..=epigraph_engine::retraction_cascade::MAX_ACT_DOWNSTREAM {
        let c = claim(&w, &format!("further {n}"), true).await;
        derive(&w, fed, c).await;
        refold(&w, c).await;
        store_global(&w, c).await;
        further.push(c);
    }
    let before = betp(&w, further[0]).await;
    assert!(before > after + 1e-6, "PREMISE: {before} and {after}");

    apply(&w, Move::Restrict, &[moved], 500).await;
    expect(&w, fed, ALONE, "next to the moved claim").await;
    let mut waiting = 0;
    for &c in &further {
        let p = betp(&w, c).await;
        assert!(close(p, before) || close(p, after), "neither value: {p}");
        waiting += usize::from(close(p, before));
    }
    assert!(waiting > 0, "PREMISE: more claims than a batch refolds");

    replay(&w).await;
    for &c in &further {
        expect(&w, c, after, "after the replay").await;
        let stored = stored_global(&w, c).await;
        assert!(
            stored.len() == 1 && close(stored[0], after),
            "its stored fold: {stored:?}"
        );
    }
}

struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from((self.0 >> 33) % n as u64).expect("small")
    }
}

/// Four claims feed three others. In a random order, some move and some go back,
/// one to three to a command, one or all to a batch, with a refold or a replay
/// here and there. After every step each claim shows what its readers may count
/// at that moment: its own evidence and the edges from public claims or claims of
/// its own group, by the formula above. A recompute from scratch agrees at the
/// end.
async fn any_order(w: &World, act: Move, seed: u64) {
    let mut rng = Lcg(seed);
    let public = act == Move::Restrict;
    let mut feeders = Vec::new();
    let mut held: Vec<(Uuid, Vec<(Uuid, f64)>)> = Vec::new();
    for n in 0..4 {
        feeders.push(claim(w, &format!("{act:?} {seed} feeder {n}"), public).await);
    }
    for n in 0..3 {
        let c = claim(w, &format!("{act:?} {seed} fed {n}"), public).await;
        let mut from = Vec::new();
        for (i, &f) in feeders.iter().enumerate() {
            if rng.below(4) > 0 {
                #[allow(clippy::cast_precision_loss)]
                let m = 0.2 + 0.1 * i as f64;
                feed(w, f, c, m).await;
                from.push((f, m));
            }
        }
        held.push((c, from));
    }
    let all: Vec<Uuid> = feeders
        .iter()
        .copied()
        .chain(held.iter().map(|h| h.0))
        .collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for step in 0..12 {
        let mut inside = Vec::new();
        for &c in &all {
            if group_of(w, c).await == act.from(w) {
                inside.push(c);
            }
        }
        let what = match rng.below(5) {
            0 | 1 if !inside.is_empty() => {
                let first = rng.below(inside.len());
                let n = 1 + rng.below(3);
                let some: Vec<Uuid> = inside.iter().copied().skip(first).take(n).collect();
                let batch = if rng.below(2) == 0 { 1 } else { 500 };
                let manifest = apply(w, act, &some, batch).await;
                out.push(manifest);
                "moved"
            }
            2 | 3 if !out.is_empty() => {
                // It holds a claim whose neighbour a later command moved.
                let manifest = out.remove(rng.below(out.len()));
                if !reverse_what_may(w, &manifest).await {
                    out.push(manifest);
                }
                "went back"
            }
            4 => {
                replay(w).await;
                "replayed"
            }
            _ => {
                let c = all[rng.below(all.len())];
                refold(w, c).await;
                "refolded"
            }
        };
        let label = format!("{act:?} seed {seed} step {step} ({what})");
        for (c, from) in &held {
            let readers = group_of(w, *c).await;
            let mut open = 1.0 - OWN;
            for (f, m) in from {
                let source = group_of(w, *f).await;
                if source.is_none() || source == readers {
                    open *= 1.0 - m;
                }
            }
            expect(w, *c, 1.0 - open / 2.0, &label).await;
        }
        for &f in &feeders {
            expect(w, f, ALONE, &label).await;
        }
    }
    for &c in &all {
        let stored = betp(w, c).await;
        refold(w, c).await;
        expect(w, c, stored, "a recompute from scratch").await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn any_order_of_restricting_and_reversing_gives_the_same_beliefs(pool: PgPool) {
    let w = world(pool).await;
    for seed in [5, 41, 2026] {
        any_order(&w, Move::Restrict, seed).await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn any_order_of_regrouping_and_reversing_gives_the_same_beliefs(pool: PgPool) {
    let w = world(pool).await;
    for seed in [5, 41, 2026] {
        any_order(&w, Move::Regroup, seed).await;
    }
}
