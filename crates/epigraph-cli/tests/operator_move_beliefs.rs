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

use epigraph_db::{MassFunctionRepository, ScopedBeliefRepository};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief, EdgeFactorOutcome,
};
use sqlx::{Connection, PgConnection, PgPool};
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

/// Run the binary; whether it did all it was asked, and what it said. Exit 3 is a
/// claim it held.
async fn run_op(w: &World, args: &[&str]) -> (bool, String) {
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
    (out.status.success(), stdout)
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

/// The arguments of `act` on `claims`, cut into batches of `batch`, and the
/// manifest it is to write.
fn args_of(w: &World, act: Move, claims: &[Uuid], batch: usize) -> (Vec<String>, PathBuf) {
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
    (args.into_iter().map(String::from).collect(), manifest)
}

/// Move `claims`, `batch` at a time; returns the manifest its reversal takes.
async fn apply(w: &World, act: Move, claims: &[Uuid], batch: usize) -> PathBuf {
    apply_said(w, act, claims, batch).await.0
}

/// [`apply`], with what the command printed.
async fn apply_said(w: &World, act: Move, claims: &[Uuid], batch: usize) -> (PathBuf, String) {
    let (args, manifest) = args_of(w, act, claims, batch);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (all, said) = run_op(w, &args).await;
    assert!(all, "PREMISE: nothing is held: {said}");
    for &c in claims {
        assert_eq!(group_of(w, c).await, Some(act.to(w)), "PREMISE: it moved");
    }
    (manifest, said)
}

/// Reverse `manifest`; whether every claim went back, and what the command said.
async fn reverse_what_may(w: &World, manifest: &Path) -> (bool, String) {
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
    assert!(
        reverse_what_may(w, manifest).await.0,
        "PREMISE: none is held"
    );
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

/// The successor of a superseded claim counts the support that moved to it, and
/// loses it and gets it back with its supporter as any claim does. The supporter
/// believes 0.6 and passes on 0.56 of it: 1 - (1 - 0.336) / 2 = 0.668. The old
/// rule left the successor with no number at all.
async fn support_that_moved_follows(w: &World, act: Move) {
    let public = act == Move::Restrict;
    let moved = claim(w, "supporter", public).await;
    let old = if public {
        fixture::seed_public_claim(&w.pool, w.operator, "superseded").await
    } else {
        fixture::seed_group_claim(&w.pool, w.operator, w.home, "superseded").await
    };
    derive(w, moved, old).await;
    let supported = 1.0 - (1.0 - PASSED_ON * OWN) / 2.0;
    expect(w, old, supported, "PREMISE").await;
    let (new, _) = epigraph_db::ClaimRepository::supersede(
        &w.pool,
        epigraph_core::ClaimId::from_uuid(old),
        "superseded, restated",
        epigraph_core::TruthValue::clamped(0.5),
        "restated",
        epigraph_db::SupersedeActor::new(w.operator, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    let report =
        epigraph_engine::retraction_cascade::cascade_after_supersede(&mut conn, &bypass, old, new)
            .await;
    assert!(report.errors.is_empty(), "{report:?}");
    drop(conn);
    expect(w, new, supported, "superseded").await;

    let manifest = apply(w, act, &[moved], 500).await;
    expect(w, new, 0.5, "its supporter left").await;
    replay(w).await;
    expect(w, new, 0.5, "after the replay").await;
    reverse(w, act, &manifest, &[moved]).await;
    expect(w, new, supported, "its supporter is back").await;
    replay(w).await;
    expect(w, new, supported, "after the second replay").await;
}

/// The successor itself moves, between the supporter it counts and a claim it
/// supports. Restricted, its readers may still read the public supporter, so it
/// keeps 0.668; regrouped, they may not, and it has nothing. The claim it
/// supports loses it either way. The reversal gives the successor its number
/// back.
async fn a_successor_that_moves(w: &World, act: Move) {
    let public = act == Move::Restrict;
    let seed = |name: &'static str| async move {
        if public {
            fixture::seed_public_claim(&w.pool, w.operator, name).await
        } else {
            fixture::seed_group_claim(&w.pool, w.operator, w.home, name).await
        }
    };
    let supporter = claim(w, "supporter of what is superseded", public).await;
    let (old, next) = (seed("superseded").await, seed("supported by it").await);
    derive(w, supporter, old).await;
    derive(w, old, next).await;
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let (new, _) = epigraph_db::ClaimRepository::supersede(
        &w.pool,
        epigraph_core::ClaimId::from_uuid(old),
        "superseded, restated",
        epigraph_core::TruthValue::clamped(0.5),
        "restated",
        epigraph_db::SupersedeActor::new(w.operator, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    let cascade = || async {
        let mut conn = w.pool.acquire().await.expect("acquire");
        let report = epigraph_engine::retraction_cascade::cascade_after_supersede(
            &mut conn, &bypass, old, new,
        )
        .await;
        assert!(report.errors.is_empty(), "{report:?}");
    };
    let supported = 1.0 - (1.0 - PASSED_ON * OWN) / 2.0;
    let passed_on = 1.0 - (1.0 - PASSED_ON * PASSED_ON * OWN) / 2.0;
    let away = if public { supported } else { 0.5 };
    cascade().await;
    expect(w, new, supported, "superseded").await;
    expect(w, next, passed_on, "superseded").await;

    let manifest = apply(w, act, &[new], 500).await;
    for when in ["moved", "after a replay"] {
        expect(w, new, away, when).await;
        expect(w, next, 0.5, when).await;
        replay(w).await;
    }
    reverse(w, act, &manifest, &[new]).await;
    for when in ["back", "back, after a replay"] {
        expect(w, new, supported, when).await;
        // Public again, it passes its support on: 0.59408.
        if public {
            expect(w, next, passed_on, when).await;
        }
        // The supersession's own cascade, run once more, changes nothing.
        cascade().await;
        replay(w).await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_successor_is_restricted_and_comes_back(pool: PgPool) {
    a_successor_that_moves(&world(pool).await, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_successor_is_regrouped_and_comes_back(pool: PgPool) {
    a_successor_that_moves(&world(pool).await, Move::Regroup).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_restriction_and_its_reversal_reach_a_successors_moved_support(pool: PgPool) {
    support_that_moved_follows(&world(pool).await, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_regroup_and_its_reversal_reach_a_successors_moved_support(pool: PgPool) {
    support_that_moved_follows(&world(pool).await, Move::Regroup).await;
}

/// A claim that only derives from the one that moves keeps its number through the
/// move, the reversal and the replay: 0.8 throughout.
async fn a_derivation_carries_nothing(w: &World, act: Move) {
    let public = act == Move::Restrict;
    let moved = claim(w, "source", public).await;
    let derived = claim(w, "derived", public).await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'derives_from') RETURNING id",
    )
    .bind(moved)
    .bind(derived)
    .fetch_one(&w.pool)
    .await
    .expect("derives_from");
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    let (by, rel) = (w.operator, "derives_from");
    let wired = auto_wire_ds_for_edge(&mut conn, &bypass, edge, by, moved, derived, rel).await;
    assert_eq!(wired, Ok(EdgeFactorOutcome::NonEpistemic));
    refold(w, derived).await;
    expect(w, derived, ALONE, "beside its source").await;
    let manifest = apply(w, act, &[moved], 500).await;
    expect(w, derived, ALONE, "its source left").await;
    replay(w).await;
    expect(w, derived, ALONE, "after the replay").await;
    reverse(w, act, &manifest, &[moved]).await;
    replay(w).await;
    expect(w, derived, ALONE, "its source is back").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_restriction_moves_no_claim_over_a_derivation(pool: PgPool) {
    a_derivation_carries_nothing(&world(pool).await, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_regroup_moves_no_claim_over_a_derivation(pool: PgPool) {
    a_derivation_carries_nothing(&world(pool).await, Move::Regroup).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claim_stops_counting_a_restricted_one_until_it_is_back(pool: PgPool) {
    a_feeder_leaves_and_comes_back(&world(pool).await, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_group_claim_stops_counting_one_regrouped_away_until_it_is_back(pool: PgPool) {
    a_feeder_leaves_and_comes_back(&world(pool).await, Move::Regroup).await;
}

/// How often a dry run, an apply and a reversal each say that 555 is not there.
async fn says_555_is_absent(w: &World, act: Move, times: usize) {
    let c = claim(w, "asked about", act == Move::Restrict).await;
    let (args, _) = args_of(w, act, &[c], 500);
    let dry: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--apply")
        .collect();
    let (_, dry) = run_op(w, &dry).await;
    let (manifest, applied) = apply_said(w, act, &[c], 500).await;
    let (_, reversed) = reverse_what_may(w, &manifest).await;
    for (what, said) in [("dry", dry), ("apply", applied), ("reverse", reversed)] {
        let lines = said.lines().filter(|l| l.contains("migration 555")).count();
        assert_eq!(lines, times, "{what}: {said}");
    }
}

/// The operator's commands are installed before the migrations: without 555 a
/// command, its follow-up, its reversal and the replay do what they did before it.
async fn without_555(w: &World, act: Move) {
    let undo = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/runbooks/555-undo.sql"
    );
    sqlx::raw_sql(&std::fs::read_to_string(undo).expect("555's undo"))
        .execute(&w.pool)
        .await
        .expect("undo 555");
    a_feeder_leaves_and_comes_back(w, act).await;
    replay(w).await;
    says_555_is_absent(w, act, 1).await;
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events e WHERE e.event_type = $1 AND NOT EXISTS ( \
           SELECT 1 FROM security_events a WHERE a.event_type = $2 AND a.success \
              AND a.details->'trigger'->>'subject_id' = e.id::text)",
    )
    .bind(epigraph_db::repos::admin_cascade::EVENT_OPERATOR_MOVED)
    .bind(epigraph_db::repos::admin_cascade::EVENT_APPLIED)
    .fetch_one(&w.pool)
    .await
    .expect("the batches' records");
    assert_eq!(open, 0, "every batch is followed up");
}

#[sqlx::test(migrations = "../../migrations")]
async fn with_555_no_command_says_that_it_is_absent(pool: PgPool) {
    let w = world(pool).await;
    says_555_is_absent(&w, Move::Restrict, 0).await;
    says_555_is_absent(&w, Move::Regroup, 0).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_restriction_and_its_reversal_work_without_555(pool: PgPool) {
    without_555(&world(pool).await, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_regroup_and_its_reversal_work_without_555(pool: PgPool) {
    without_555(&world(pool).await, Move::Regroup).await;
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
    store_global(&w, by_other_means).await;

    let manifest = apply(&w, Move::Restrict, &[moved], 500).await;
    expect(&w, counted, 0.5, "it counted the restricted claim").await;
    expect(&w, by_other_means, 0.42, "it was no fold").await;
    let stored = stored_global(&w, by_other_means).await;
    assert!(
        stored.len() == 1 && close(stored[0], ALONE),
        "its stored fold counts its own evidence only: {stored:?}"
    );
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

/// Claims further down, each fed by a claim that is fed by the restricted one.
/// What each must show is what a claim shows that is fed by one alone with its
/// evidence, and so must its stored fold. The command does it all.
#[sqlx::test(migrations = "../../migrations")]
async fn the_claims_further_down_follow(pool: PgPool) {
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
    for n in 0..5 {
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
    for &c in &further {
        expect(&w, c, after, "further down").await;
        assert!(close(truth(&w, c).await, after), "truth follows the cache");
        let stored = stored_global(&w, c).await;
        assert!(
            stored.len() == 1 && close(stored[0], after),
            "its stored fold: {stored:?}"
        );
    }
}

/// `n` more claims like `first`, each fed by the source of `edge`, copied in SQL.
async fn copy_fed(w: &World, first: Uuid, edge: Uuid, n: i32) -> Vec<Uuid> {
    let mut tx = w.pool.begin().await.expect("begin");
    sqlx::query(
        "CREATE TEMP TABLE fanout AS SELECT gen_random_uuid() AS c, gen_random_uuid() AS e \
           FROM generate_series(1, $1)",
    )
    .bind(n)
    .execute(&mut *tx)
    .await
    .expect("fanout");
    let copies = [
        (
            "claims",
            "jsonb_build_object('id', f.c, 'content', 'fed ' || f.c, \
                                'content_hash', sha256(f.c::text::bytea))",
            "t.id = $1",
            first,
        ),
        (
            "edges",
            "jsonb_build_object('id', f.e, 'target_id', f.c)",
            "t.id = $1",
            edge,
        ),
        (
            "mass_functions",
            "jsonb_build_object('id', gen_random_uuid(), 'claim_id', f.c, 'slot_id', f.e)",
            "t.slot_id = $1 AND t.slot_kind = 'edge'",
            edge,
        ),
    ];
    for (table, over, on, key) in copies {
        let cols: Vec<String> = sqlx::query_scalar(
            "SELECT quote_ident(attname) FROM pg_attribute \
              WHERE attrelid = $1::text::regclass AND attnum > 0 AND NOT attisdropped \
                AND attgenerated = '' AND attidentity <> 'a' ORDER BY attnum",
        )
        .bind(table)
        .fetch_all(&mut *tx)
        .await
        .expect("columns");
        sqlx::query(&format!(
            "INSERT INTO {table} ({}) SELECT r.{} FROM {table} t, fanout f, \
             LATERAL jsonb_populate_record(NULL::{table}, to_jsonb(t) || {over}) r WHERE {on}",
            cols.join(","),
            cols.join(",r.")
        ))
        .bind(key)
        .execute(&mut *tx)
        .await
        .expect(table);
    }
    let ids = sqlx::query_scalar("SELECT c FROM fanout")
        .fetch_all(&mut *tx)
        .await
        .expect("the copies");
    sqlx::query("DROP TABLE fanout")
        .execute(&mut *tx)
        .await
        .expect("drop");
    tx.commit().await.expect("commit");
    ids
}

/// Store on `claim` what community `scope` sets for the frame, as the submission
/// route does: its own masses, 0.31 for the claim. Returns the row, which is the
/// one the community had.
async fn store_override(w: &World, claim: Uuid, scope: Uuid) -> Uuid {
    store_scoped(w, claim, scope, "override", (0.2, 0.42, 0.31)).await
}

async fn store_scoped(
    w: &World,
    claim: Uuid,
    scope: Uuid,
    strategy: &str,
    (bel, pl, betp): (f64, f64, f64),
) -> Uuid {
    let (scope, strategy) = (Some(scope), Some(strategy));
    ScopedBeliefRepository::upsert(
        &w.pool,
        w.frame,
        claim,
        "community",
        scope,
        bel,
        pl,
        0.0,
        0.0,
        None,
        strategy,
        Some(betp),
    )
    .await
    .expect("store the community's row")
}

/// A community that sets its own masses for the frame.
async fn overriding_community(w: &World) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO communities (name, mass_override) \
         VALUES ('sets its own ' || gen_random_uuid(), \
                 jsonb_build_object($1::text, '{\"0\": 0.2, \"0,1\": 0.22, \"1\": 0.58}'::jsonb)) \
         RETURNING id",
    )
    .bind(w.frame.to_string())
    .fetch_one(&w.pool)
    .await
    .expect("seed the community")
}

/// Owner, visibility and value of the stored row `id`.
async fn stored_row(w: &World, id: Uuid) -> (Uuid, String, f64) {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, pignistic_prob FROM ds_combined_beliefs \
          WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("the stored row")
}

/// A community's masses stored on a claim after it moved are the community's, for
/// the readers the claim has now. The reversal does not give them to others: it
/// holds the claim, and names the row and the community. That is so whether the
/// community had no row before the move, a fold, or masses of its own, and also
/// where the move refolded the claim. With the row gone the claim goes back. A
/// fold stored after the move does not hold its claim.
async fn an_override_stored_since_holds(pool: PgPool, act: Move) {
    let w = world(pool).await;
    let public = act == Move::Restrict;
    for before in [None, Some("dempster"), Some("override")] {
        for refolded in [false, true] {
            let case = format!("{act:?}, before: {before:?}, refolded: {refolded}");
            let held = claim(&w, &format!("gets an override, {case}"), public).await;
            let free = claim(&w, &format!("gets a fold, {case}"), public).await;
            let feeder = claim(&w, &format!("feeds it, {case}"), public).await;
            if refolded {
                feed(&w, feeder, held, 0.5).await;
            }
            let community = overriding_community(&w).await;
            if let Some(strategy) = before {
                store_scoped(&w, held, community, strategy, (0.6, 1.0, ALONE)).await;
            }
            // Restricted, the feeder is what the claim no longer counts.
            let mut moves = vec![held, free];
            if refolded && public {
                moves.push(feeder);
            }
            let manifest = apply(&w, act, &moves, 500).await;
            let row = store_override(&w, held, community).await;
            store_global(&w, free).await;
            let was = stored_row(&w, row).await;
            assert_eq!(was, (act.to(&w), "group".into(), 0.31), "PREMISE, {case}");

            let (all, said) = reverse_what_may(&w, &manifest).await;
            assert!(!all, "a claim is held, {case}: {said}");
            assert_eq!(group_of(&w, held).await, Some(act.to(&w)), "{case}");
            assert_eq!(stored_row(&w, row).await, was, "the override, {case}");
            assert_eq!(group_of(&w, free).await, act.from(&w), "a fold, {case}");
            let line = (said.lines())
                .find(|l| l.contains(&held.to_string()) && l.contains(&row.to_string()))
                .unwrap_or_else(|| panic!("the refusal names claim and row, {case}: {said}"));
            assert!(line.contains(&community.to_string()), "{case}: {line}");
            assert!(line.contains("delete this row first"), "{case}: {line}");

            sqlx::query("DELETE FROM ds_combined_beliefs WHERE id = $1")
                .bind(row)
                .execute(&w.pool)
                .await
                .expect("as the refusal says");
            reverse(&w, act, &manifest, &[held]).await;
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_override_stored_since_the_restriction_holds_its_claim(pool: PgPool) {
    an_override_stored_since_holds(pool, Move::Restrict).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_override_stored_since_the_regroup_holds_its_claim(pool: PgPool) {
    an_override_stored_since_holds(pool, Move::Regroup).await;
}

/// An override that stood before the move goes with its claim and comes back to
/// exactly the readers it had. The refold of the claim, whose feeder stays behind
/// or leaves, writes its folds anew and not the override.
#[sqlx::test(migrations = "../../migrations")]
async fn an_override_from_before_the_move_comes_back_as_it_was(pool: PgPool) {
    let w = world(pool).await;
    for act in [Move::Restrict, Move::Regroup] {
        let moved = claim(&w, &format!("{act:?} moves"), act == Move::Restrict).await;
        let other = claim(&w, &format!("{act:?} feeds it"), act == Move::Restrict).await;
        feed(&w, other, moved, 0.5).await;
        store_global(&w, moved).await;
        let community = overriding_community(&w).await;
        let row = store_override(&w, moved, community).await;
        let was = stored_row(&w, row).await;
        // For a restriction the feeder moves first, so `moved` is refolded as a
        // claim that stays, and then moves itself.
        let mut manifests = Vec::new();
        if act == Move::Restrict {
            manifests.push(apply(&w, act, &[other], 500).await);
            expect(&w, moved, ALONE, "its feeder left").await;
            assert_eq!(stored_row(&w, row).await, was, "{act:?}: a refold only");
        }
        manifests.push(apply(&w, act, &[moved], 500).await);
        assert_eq!(
            stored_row(&w, row).await,
            (act.to(&w), "group".to_string(), 0.31),
            "{act:?}: it follows its claim, unchanged"
        );
        for m in manifests.iter().rev() {
            assert!(reverse_what_may(&w, m).await.0, "{act:?}: none is held");
        }
        expect(&w, moved, FED, "PREMISE: refolded again").await;
        assert_eq!(stored_row(&w, row).await, was, "{act:?}: as it was");
    }
}

/// More claims fed by the restricted one than one transaction refolds (250). With
/// no evidence but its edge, each goes to full ignorance (0.5), and has its number
/// again after the reversal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_feeds_many_is_followed_in_parts(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let first = fixture::seed_public_claim(&w.pool, w.operator, "first").await;
    let edge = derive(&w, moved, first).await;
    refold(&w, first).await;
    let had = betp(&w, first).await;
    assert!(had > 0.6, "PREMISE: {had}");
    let mut fed = copy_fed(&w, first, edge, 260).await;
    fed.push(first);

    let (manifest, said) = apply_said(&w, Move::Restrict, &[moved], 500).await;
    let told = (said.lines())
        .filter(|l| l.starts_with("BELIEFS\t") && l.contains(" refolded, "))
        .count();
    assert!(told > 0, "a line for the first part: {said}");
    let parts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.widening_continued' \
            AND jsonb_array_length(details->'progress'->'refold') BETWEEN 1 AND 260",
    )
    .fetch_one(&w.pool)
    .await
    .expect("the progress rows");
    assert!(
        parts > 0,
        "PREMISE: a part was left to a second transaction"
    );
    for &c in &fed {
        expect(&w, c, 0.5, "nothing left to count").await;
        assert!(close(truth(&w, c).await, 0.5), "truth follows the cache");
    }
    reverse(&w, Move::Restrict, &manifest, &[moved]).await;
    for &c in &fed {
        expect(&w, c, had, "its feeder is back").await;
        assert!(close(truth(&w, c).await, had), "truth follows the cache");
    }
}

/// `act` on `claim` alone, started and not waited for.
async fn start(w: &World, act: Move, claim: Uuid) -> std::process::Child {
    let (args, _) = args_of(w, act, &[claim], 500);
    let url = fixture::database_url_for(&w.pool).await;
    Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "error")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env("EPIGRAPH_OPERATOR_MAINTENANCE_DSN", &url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn epigraph-operator")
}

/// Sees who waits for `holder`, on a connection of its own: the pools of one test
/// binary share theirs, so a poll on `World::pool` may itself wait longer than the
/// command does.
struct Watcher {
    conn: PgConnection,
    holder: i32,
}

impl Watcher {
    /// `holder` is the session whose locks the command is to wait for.
    async fn of(w: &World, holder: &mut PgConnection) -> Self {
        let url = fixture::database_url_for(&w.pool).await;
        Self {
            conn: PgConnection::connect(&url).await.expect("the watcher"),
            holder: sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(holder)
                .await
                .expect("the session's id"),
        }
    }

    /// Kill the waiting `command`, and end its session: one that waits for a lock
    /// does not notice that its client is gone, and keeps what it has locked.
    async fn dies(&mut self, mut command: std::process::Child) {
        self.until_the_command_waits().await;
        command.kill().expect("kill");
        finished(command).await;
        sqlx::query(
            "SELECT pg_terminate_backend(pid, 10000) FROM pg_stat_activity \
              WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(self.holder)
        .execute(&mut self.conn)
        .await
        .expect("end its session");
    }

    async fn until_the_command_waits(&mut self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() AND pid <> $1 \
                                   AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(self.holder)
            .fetch_one(&mut self.conn)
            .await
            .expect("who waits");
            if waits {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "PREMISE: the command waits for the lock"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
}

/// A transaction that holds the rows of `claims`, as a writer of evidence does.
async fn hold(w: &World, claims: &[Uuid]) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = w.pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(claims)
        .execute(&mut *tx)
        .await
        .expect("hold the claims");
    tx
}

/// Its exit code, without blocking the runtime.
async fn finished(mut child: std::process::Child) -> Option<i32> {
    tokio::task::spawn_blocking(move || child.wait().expect("the command").code())
        .await
        .expect("join")
}

/// A link into a claim the moved one feeds is saved, and its writer has yet to
/// wire it, when the command starts and waits for the table of links. Both
/// succeed: the batch locks no claim it does not move before it has that table.
/// Then the claim counts the new link and not the restricted claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_written_beside_the_command_keeps_its_evidence(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let fed = claim(&w, "fed", true).await;
    let other = claim(&w, "another source", true).await;
    let twin = claim(&w, "fed by the other source alone", true).await;
    feed(&w, moved, fed, 0.5).await;
    derive(&w, other, twin).await;
    refold(&w, twin).await;
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;

    let mut writer = w.pool.begin().await.expect("begin");
    let link: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(other)
    .bind(fed)
    .fetch_one(&mut *writer)
    .await
    .expect("the link");
    let mut watcher = Watcher::of(&w, &mut writer).await;
    let command = start(&w, Move::Restrict, moved).await;
    watcher.until_the_command_waits().await;
    let free: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM claims WHERE id = $1 FOR NO KEY UPDATE NOWAIT")
            .bind(fed)
            .fetch_optional(&w.pool)
            .await
            .expect("the waiting batch holds no lock on the fed claim");
    assert_eq!(free, Some(fed));
    let wired = auto_wire_ds_for_edge(
        &mut writer,
        &bypass,
        link,
        w.operator,
        other,
        fed,
        "supports",
    )
    .await
    .expect("wire");
    assert_eq!(wired, EdgeFactorOutcome::Wired);
    writer.commit().await.expect("the link is saved");
    assert_eq!(finished(command).await, Some(0), "the command succeeds");

    assert_eq!(group_of(&w, moved).await, Some(w.home), "it moved");
    replay(&w).await;
    expect(
        &w,
        fed,
        betp(&w, twin).await,
        "the new link's evidence only",
    )
    .await;
}

/// The command dies after its batch has committed and before it has refolded the
/// claim the moved one feeds. The replay finds that claim in the batch's record.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_finishes_what_a_command_that_died_left(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let fed = claim(&w, "fed", true).await;
    feed(&w, moved, fed, 0.5).await;
    store_global(&w, fed).await;

    let mut reader = hold(&w, &[fed]).await;
    let mut watcher = Watcher::of(&w, &mut reader).await;
    let mut command = start(&w, Move::Restrict, moved).await;
    watcher.until_the_command_waits().await;
    assert_eq!(
        group_of(&w, moved).await,
        Some(w.home),
        "the batch committed without the fed claim"
    );
    command.kill().expect("kill");
    finished(command).await;
    reader.rollback().await.expect("let go");
    expect(&w, fed, FED, "PREMISE: not refolded yet").await;

    replay(&w).await;
    expect(&w, fed, ALONE, "after the replay").await;
    assert!(
        close(truth(&w, fed).await, ALONE),
        "truth follows the cache"
    );
    let stored = stored_global(&w, fed).await;
    assert!(
        stored.len() == 1 && close(stored[0], ALONE),
        "the stored fold: {stored:?}"
    );
}

/// A regrouped claim counted one that stays. The batch that gives it new readers
/// gives them its own evidence only, 0.8, while the claim it feeds, which another
/// writer holds, is still to follow.
#[sqlx::test(migrations = "../../migrations")]
async fn new_readers_never_see_the_number_of_the_old_ones(pool: PgPool) {
    let w = world(pool).await;
    let stays = claim(&w, "stays", false).await;
    let moved = claim(&w, "moves", false).await;
    let fed = claim(&w, "fed", false).await;
    feed(&w, stays, moved, 0.5).await;
    store_global(&w, moved).await;
    feed(&w, moved, fed, 0.5).await;
    // The Beta track had counted more than this claim's own evidence.
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0) \
         ON CONFLICT (claim_id, frame_id) DO UPDATE SET hypothesis_index = 0",
    )
    .bind(moved)
    .bind(w.frame)
    .execute(&w.pool)
    .await
    .expect("the claim is h0");
    sqlx::query("UPDATE claims SET beta_alpha = 2.1, beta_beta = 1.9 WHERE id = $1")
        .bind(moved)
        .execute(&w.pool)
        .await
        .expect("the track");
    let mut writer = hold(&w, &[fed]).await;
    let mut watcher = Watcher::of(&w, &mut writer).await;
    let command = start(&w, Move::Regroup, moved).await;
    watcher.until_the_command_waits().await;
    assert_eq!(group_of(&w, moved).await, Some(w.team), "PREMISE: it moved");
    expect(&w, moved, ALONE, "as its new readers first see it").await;
    assert!(close(truth(&w, moved).await, ALONE), "truth with it");
    // Its own BBA adds 0.6 for h0 and 0.4 not for it to the prior's 1 and 1.
    let (alpha, beta): (f64, f64) =
        sqlx::query_as("SELECT beta_alpha, beta_beta FROM claims WHERE id = $1")
            .bind(moved)
            .fetch_one(&w.pool)
            .await
            .expect("the track");
    assert!(close(alpha, 1.6) && close(beta, 1.4), "{alpha}, {beta}");
    let stored = stored_global(&w, moved).await;
    assert!(
        stored.iter().all(|&s| close(s, ALONE)),
        "its stored fold: {stored:?}"
    );
    expect(&w, fed, FED, "PREMISE: still to follow").await;
    writer.rollback().await.expect("let go");
    assert_eq!(finished(command).await, Some(0), "the command succeeds");
    expect(&w, fed, ALONE, "its feeder left").await;
}

/// What an edge the engine derives gives the claim it feeds, of the source's
/// belief: `supports` between two claims passes on 0.56 of it.
const PASSED_ON: f64 = 0.56;

/// `1 - (1 - 0.6)(1 - 0.56 * b1)... / 2`: own evidence, and derived edges from
/// sources of belief `b1...`.
fn fed_by(sources: &[f64]) -> f64 {
    let left: f64 = sources.iter().map(|b| 1.0 - PASSED_ON * b).product();
    1.0 - (1.0 - OWN) * left / 2.0
}

/// `stays` feeds `y`, `y` feeds `y2` and the compound `whole`. The team is given
/// `y`, and then `y2` and `whole`, while the refold after the first move is still
/// to come: another writer holds `other`, which `y` feeds too, so it gave up, or
/// the command died. The team may not read `stays`, so it must see `y2` count `y`
/// with `y`'s own evidence alone, 1 - 0.4 * (1 - 0.56 * 0.6) / 2 = 0.8672. With
/// what `stays` gave `y` it would be 0.8823. `whole` counted that number, so its
/// cache goes to full ignorance; its stored fold counts what `y2` counts.
async fn a_later_move_beside_an_unfinished_one(w: &World, died: bool) {
    let stays = claim(w, "stays", false).await;
    let [y, y2, whole, other] = [
        claim(w, "y", false).await,
        claim(w, "y2", false).await,
        claim(w, "whole", false).await,
        claim(w, "other", false).await,
    ];
    derive(w, stays, y).await;
    refold(w, y).await;
    let y_was = 1.0 - (1.0 - OWN) * (1.0 - PASSED_ON * OWN);
    for fed in [y2, whole, other] {
        derive(w, y, fed).await;
        refold(w, fed).await;
        store_global(w, fed).await;
        expect(w, fed, fed_by(&[y_was]), "PREMISE: it counts `stays`").await;
    }
    make_compound(w, whole).await;

    let mut writer = hold(w, &[other]).await;
    if died {
        let mut watcher = Watcher::of(w, &mut writer).await;
        let command = start(w, Move::Regroup, y).await;
        watcher.dies(command).await;
        assert_eq!(group_of(w, y).await, Some(w.team), "PREMISE: it moved");
        apply(w, Move::Regroup, &[y2, whole], 500).await;
    } else {
        let (_, said) = apply_said(w, Move::Regroup, &[y, y2, whole], 1).await;
        let line = (said.lines().find(|l| l.starts_with("BELIEFS-LEFT\t")))
            .unwrap_or_else(|| panic!("PREMISE: a refold gave up: {said}"));
        // `y` and the three it feeds.
        assert!(line.contains("\t4 claim(s) to go on from"), "{line}");
        let result = said.split_once("\nRESULT\n").expect("a result").1;
        assert!(
            result.contains("beliefs left to the maintenance replay: 4 claim(s)"),
            "{said}"
        );
    }

    for (when, last) in [("at once", false), ("after the replay", true)] {
        if last {
            replay(w).await;
        }
        expect(w, y, ALONE, when).await;
        for (c, want) in [(y2, fed_by(&[OWN])), (whole, 0.5)] {
            expect(w, c, want, when).await;
            assert!(close(truth(w, c).await, want), "truth with it, {when}");
            let stored = stored_global(w, c).await;
            assert!(
                stored.iter().all(|&s| close(s, fed_by(&[OWN]))),
                "the stored fold, {when}: {stored:?}"
            );
        }
        if !last {
            expect(w, other, fed_by(&[y_was]), "PREMISE: still to follow").await;
            writer.rollback().await.expect("let go");
            writer = w.pool.begin().await.expect("begin");
        }
    }
    expect(w, other, ALONE, "its feeder left").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_later_batch_does_not_count_what_an_earlier_one_has_yet_to_follow(pool: PgPool) {
    a_later_move_beside_an_unfinished_one(&world(pool).await, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_later_command_does_not_count_what_a_dead_one_has_yet_to_follow(pool: PgPool) {
    a_later_move_beside_an_unfinished_one(&world(pool).await, true).await;
}

/// `y` counts `x`, both the home group's, and goes on counting it when it goes to
/// the team: neither what may be counted nor `y`'s own evidence changes. But `x`
/// was made public before, by an act whose follow-up is still to come, and what
/// `stays` gave it stayed with the home group. The team must see `y` count what
/// `x` shows now, 1 - 0.4 * (1 - 0.56 * 0.6) / 2 = 0.8672, and not 0.8823. So must
/// `z`, the team's own, which `y` feeds: `y`'s belief is 1 - 0.4 * (1 - 0.56 * 0.6)
/// = 0.7344 now, and `z` shows 1 - 0.4 * (1 - 0.56 * 0.7344) / 2 = 0.8823.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_refolds_a_claim_that_counts_what_an_act_has_yet_to_follow(pool: PgPool) {
    let w = world(pool).await;
    let stays = claim(&w, "stays", false).await;
    let [x, y, z] = [
        claim(&w, "x", false).await,
        claim(&w, "y", false).await,
        claim(&w, "z", false).await,
    ];
    apply(&w, Move::Regroup, &[z], 500).await;
    derive(&w, stays, x).await;
    refold(&w, x).await;
    let x_was = 1.0 - (1.0 - OWN) * (1.0 - PASSED_ON * OWN);
    derive(&w, x, y).await;
    refold(&w, y).await;
    expect(&w, y, fed_by(&[x_was]), "PREMISE: it counts `stays`").await;
    derive(&w, y, z).await;
    refold(&w, z).await;
    expect(&w, z, ALONE, "PREMISE: the team does not read `y`").await;

    let mut tx = w.pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("as the act sets it");
    sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
        .bind(x)
        .execute(&mut *tx)
        .await
        .expect("make it public");
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('claim.publicized', $1, true, jsonb_build_object('claim_ids', ARRAY[$2::uuid]))",
    )
    .bind(w.operator)
    .bind(x)
    .execute(&mut *tx)
    .await
    .expect("record the act");
    tx.commit().await.expect("commit");
    refold(&w, x).await;
    expect(&w, x, ALONE, "PREMISE: without `stays`").await;
    expect(&w, y, fed_by(&[x_was]), "PREMISE: still to follow").await;

    apply(&w, Move::Regroup, &[y], 500).await;
    let y_now = 1.0 - (1.0 - OWN) * (1.0 - PASSED_ON * OWN);
    for when in ["after the command", "after the replay"] {
        if when != "after the command" {
            replay(&w).await;
        }
        for (c, want) in [(y, fed_by(&[OWN])), (z, fed_by(&[y_now]))] {
            expect(&w, c, want, when).await;
            assert!(close(truth(&w, c).await, want), "truth with it, {when}");
        }
    }
}

/// `z` is the team's, and `x` and `y` feed it. The command that gave the team `y`
/// died before its refold; the one that gives it `x` refolds `z`, and must not
/// count what `y` showed with `stays`: 1 - 0.4 * (1 - 0.56 * 0.6)^2 / 2.
#[sqlx::test(migrations = "../../migrations")]
async fn a_follow_up_does_not_count_what_another_one_has_yet_to_follow(pool: PgPool) {
    let w = world(pool).await;
    let stays = claim(&w, "stays", false).await;
    let [x, y, z] = [
        claim(&w, "x", false).await,
        claim(&w, "y", false).await,
        claim(&w, "z", false).await,
    ];
    derive(&w, stays, y).await;
    refold(&w, y).await;
    for from in [x, y] {
        derive(&w, from, z).await;
    }
    refold(&w, z).await;
    apply(&w, Move::Regroup, &[z], 500).await;
    expect(&w, z, ALONE, "PREMISE: the team reads neither").await;

    let mut writer = hold(&w, &[z]).await;
    let mut watcher = Watcher::of(&w, &mut writer).await;
    let command = start(&w, Move::Regroup, y).await;
    watcher.dies(command).await;
    writer.rollback().await.expect("let go");
    apply(&w, Move::Regroup, &[x], 500).await;
    expect(&w, z, fed_by(&[OWN, OWN]), "after the second command").await;
    replay(&w).await;
    expect(&w, z, fed_by(&[OWN, OWN]), "after the replay").await;
}

/// A client's transaction is open while the command refolds. All is refolded, the
/// output says that only a second look is left, and the replay takes it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_second_look_is_not_called_left(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let fed = claim(&w, "fed", true).await;
    let unrelated = claim(&w, "unrelated", true).await;
    feed(&w, moved, fed, 0.5).await;
    let mut writer = w.pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET truth_value = 0.4 WHERE id = $1")
        .bind(unrelated)
        .execute(&mut *writer)
        .await
        .expect("a write");
    let (_, said) = apply_said(&w, Move::Restrict, &[moved], 500).await;
    expect(&w, fed, ALONE, "its feeder left").await;
    assert!(said.contains("\nBELIEFS-CHECK\t"), "{said}");
    assert!(!said.contains("BELIEFS-LEFT"), "{said}");
    assert!(!said.contains("beliefs left to the"), "{said}");
    assert!(
        said.contains("second look by the maintenance replay open: 1"),
        "{said}"
    );
    writer.rollback().await.expect("let go");
    replay(&w).await;
    expect(&w, fed, ALONE, "after the replay").await;
}

/// The same in a later part of the refold: another writer refolds a claim that the
/// first part left. The record of the first part still says that `truth_value`
/// showed the number before, so it follows.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_part_knows_which_truth_showed_the_cache(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let first = fixture::seed_public_claim(&w.pool, w.operator, "first").await;
    let edge = derive(&w, moved, first).await;
    refold(&w, first).await;
    let mut fed = copy_fed(&w, first, edge, 260).await;
    fed.push(first);
    let last = *fed.iter().max().expect("fed claims");

    let mut writer = hold(&w, &[last]).await;
    let mut watcher = Watcher::of(&w, &mut writer).await;
    let command = start(&w, Move::Restrict, moved).await;
    watcher.until_the_command_waits().await;
    let left: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM security_events \
                         WHERE event_type = 'cascade.widening_continued' \
                           AND details->'progress'->'refold' ? $1)",
    )
    .bind(last.to_string())
    .fetch_one(&w.pool)
    .await
    .expect("the progress rows");
    assert!(left, "PREMISE: the first part left it");
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    recompute_claim_cached_belief(&mut writer, &bypass, last)
        .await
        .expect("refold");
    writer.commit().await.expect("commit");
    assert_eq!(finished(command).await, Some(0), "the command succeeds");
    replay(&w).await;
    expect(&w, last, 0.5, "nothing left to count").await;
    let shown = truth(&w, last).await;
    assert!(close(shown, 0.5), "no trace of the old one: {shown}");
}

/// Another writer refolds the fed claims between the batch and the command's own
/// refold. `truth_value` still showed the number that counted the restricted
/// claim, so it follows; one set by hand in that moment stays.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refold_by_another_writer_does_not_leave_the_old_truth(pool: PgPool) {
    let w = world(pool).await;
    let moved = claim(&w, "moves", true).await;
    let fed = claim(&w, "fed", true).await;
    let by_hand = claim(&w, "fed, truth set by hand", true).await;
    for to in [fed, by_hand] {
        feed(&w, moved, to, 0.5).await;
    }
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let mut writer = hold(&w, &[fed, by_hand]).await;
    let mut watcher = Watcher::of(&w, &mut writer).await;
    let command = start(&w, Move::Restrict, moved).await;
    watcher.until_the_command_waits().await;
    assert_eq!(group_of(&w, moved).await, Some(w.home), "PREMISE: it moved");
    for c in [fed, by_hand] {
        recompute_claim_cached_belief(&mut writer, &bypass, c)
            .await
            .expect("refold");
    }
    sqlx::query("UPDATE claims SET truth_value = 0.33 WHERE id = $1")
        .bind(by_hand)
        .execute(&mut *writer)
        .await
        .expect("set by hand");
    writer.commit().await.expect("commit");
    assert_eq!(finished(command).await, Some(0), "the command succeeds");
    replay(&w).await;
    for c in [fed, by_hand] {
        expect(&w, c, ALONE, "its feeder left").await;
    }
    assert!(
        close(truth(&w, fed).await, ALONE),
        "no trace of the old one"
    );
    assert!(close(truth(&w, by_hand).await, 0.33), "set by hand");
}

/// `x` feeds `y` feeds `z`. With `x` and `y` restricted, `z` counts its own
/// evidence only, 0.8, and shows it in `truth_value` too, whether they moved in
/// one batch, in two, or by two commands. `y` on its own counts `x` again once
/// both are in the group.
#[sqlx::test(migrations = "../../migrations")]
async fn the_end_of_a_chain_shows_the_same_however_it_was_cut(pool: PgPool) {
    let w = world(pool).await;
    for how in ["one batch", "two batches", "two commands"] {
        let mut c = Vec::new();
        for n in 0..3 {
            c.push(claim(&w, &format!("{how} {n}"), true).await);
        }
        for t in 1..3 {
            derive(&w, c[t - 1], c[t]).await;
            refold(&w, c[t]).await;
        }
        let (y, z) = (betp(&w, c[1]).await, betp(&w, c[2]).await);
        assert!(y > ALONE && z > ALONE, "PREMISE: {y} {z}");
        let manifests = match how {
            "two commands" => vec![
                apply(&w, Move::Restrict, &c[..1], 500).await,
                apply(&w, Move::Restrict, &c[1..2], 500).await,
            ],
            _ => {
                let batch = if how == "one batch" { 500 } else { 1 };
                vec![apply(&w, Move::Restrict, &c[..2], batch).await]
            }
        };
        expect(&w, c[1], y, how).await;
        expect(&w, c[2], ALONE, how).await;
        assert!(close(truth(&w, c[1]).await, y), "{how}: truth of y");
        assert!(close(truth(&w, c[2]).await, ALONE), "{how}: truth of z");
        for m in manifests.iter().rev() {
            assert!(reverse_what_may(&w, m).await.0, "PREMISE: none is held");
        }
        expect(&w, c[2], z, how).await;
        assert!(close(truth(&w, c[2]).await, z), "{how}: truth of z, back");
    }
}

/// The time a reversal compares fold times with is the database's: a machine
/// whose clock was an hour ahead wrote this manifest, and the number set while the
/// claim was restricted is still none its readers had. They get full ignorance.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_does_not_ask_the_clock_of_the_machine_that_ran_the_command(pool: PgPool) {
    let w = world(pool).await;
    let written = fixture::seed_public_claim(&w.pool, w.operator, "written").await;
    set_cache(&w, written, 0.42).await;
    let manifest = apply(&w, Move::Restrict, &[written], 500).await;
    set_cache(&w, written, 0.77).await;
    let text = std::fs::read_to_string(&manifest).expect("the manifest");
    let (header, rows) = text.split_once('\n').expect("a header line");
    let mut header: serde_json::Value = serde_json::from_str(header).expect("the header");
    header["created_at"] =
        serde_json::json!((chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339());
    std::fs::write(&manifest, format!("{header}\n{rows}")).expect("rewrite");
    reverse(&w, Move::Restrict, &manifest, &[written]).await;
    expect(&w, written, 0.5, "a number of the group's").await;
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
                if !reverse_what_may(w, &manifest).await.0 {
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

/// Six claims in a row, each fed by the one before and by some earlier ones, so
/// that moved claims feed moved ones. Some move and some go back, in a random
/// order and cut into batches. After every step each `truth_value` shows its
/// claim's cache, and the first claim, which nothing feeds, its own evidence;
/// after the last each cache is what a recompute gives, and once everything has
/// gone back every number is the first one.
async fn any_chain(w: &World, act: Move, seed: u64) {
    let mut rng = Lcg(seed);
    let mut c = Vec::new();
    for n in 0..6 {
        c.push(
            claim(
                w,
                &format!("{act:?} {seed} link {n}"),
                act == Move::Restrict,
            )
            .await,
        );
    }
    for t in 1..6 {
        for s in 0..t {
            if s + 1 == t || rng.below(3) == 0 {
                derive(w, c[s], c[t]).await;
            }
        }
        refold(w, c[t]).await;
    }
    let mut first = Vec::new();
    for &x in &c {
        first.push(betp(w, x).await);
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for step in 0..4 {
        let mut inside = Vec::new();
        for &x in &c {
            if group_of(w, x).await == act.from(w) {
                inside.push(x);
            }
        }
        if inside.is_empty() {
            break;
        }
        let from = rng.below(inside.len());
        let some: Vec<Uuid> = (inside.into_iter().skip(from))
            .take(1 + rng.below(3))
            .collect();
        let batch = if rng.below(2) == 0 { 1 } else { 500 };
        out.push(apply(w, act, &some, batch).await);
        if rng.below(2) == 0 {
            replay(w).await;
        }
        expect(w, c[0], ALONE, "nothing feeds it").await;
        for (n, &x) in c.iter().enumerate() {
            let (p, t) = (betp(w, x).await, truth(w, x).await);
            assert!(
                close(p, t),
                "{act:?} seed {seed} step {step} claim {n}: {p} and truth {t}"
            );
        }
    }
    for (n, &x) in c.iter().enumerate() {
        let stored = betp(w, x).await;
        refold(w, x).await;
        expect(
            w,
            x,
            stored,
            &format!("{act:?} seed {seed} claim {n}, anew"),
        )
        .await;
    }
    for _ in 0..12 {
        let Some(manifest) = out.pop() else { break };
        if !reverse_what_may(w, &manifest).await.0 {
            out.insert(0, manifest);
        }
    }
    assert!(out.is_empty(), "PREMISE: everything went back");
    replay(w).await;
    for (n, (&x, &p)) in c.iter().zip(&first).enumerate() {
        let label = format!("{act:?} seed {seed} claim {n}, back");
        expect(w, x, p, &label).await;
        let t = truth(w, x).await;
        assert!(close(t, p), "{label}: truth {t}, first {p}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn any_order_of_restricting_a_chain_comes_back(pool: PgPool) {
    let w = world(pool).await;
    for seed in 1..=8 {
        any_chain(&w, Move::Restrict, seed * 7919).await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn any_order_of_regrouping_a_chain_comes_back(pool: PgPool) {
    let w = world(pool).await;
    for seed in 1..=8 {
        any_chain(&w, Move::Regroup, seed * 7919).await;
    }
}
