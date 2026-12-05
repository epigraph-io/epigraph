//! Framed and lens atom reads share the atom evidence fold's item key
//! (atom-level belief program, PR-5b3): under one `EPIGRAPH_ATOM_FOLD` mode,
//! every atom read groups its evidence the same way.
//!
//! What is pinned here:
//!
//! * under `aef` (a leaf atom) and `aef_standalone` (a standalone), the framed
//!   `get_belief` on `binary_truth`, `get_perspective_belief` under an empty
//!   lens, its batch form, and the cache the single atom-cache writer leaves
//!   are one value, including on the shapes where the legacy fold and the AEF
//!   differ (a seed beside evidence, a compound-source edge row with
//!   disbelief, one paper read by two agents);
//! * two `attributed_v1` rows citing one paper are one item on all of them;
//! * under `legacy` the reads stay the legacy fold, and a leaf under
//!   `aef_standalone` stays on it too;
//! * under the legacy fold an `attributed_v1` row moves no framed or lens
//!   read;
//! * the AEF read decides the seed over the rows it folds: never dropped for
//!   a row whose source the viewer cannot read (which would disclose that
//!   row) nor for input on another frame;
//! * a frame of more than two hypotheses keeps the legacy fold, a claim at
//!   hypothesis index 1 reads its own hypothesis, and a lens that expresses
//!   a reliability discounts the AEF read as it discounts the legacy one.
//!
//! Expected values are absolute numbers worked from the fixture masses
//! (every row has reliability exactly 1: `source_strength` 1.0 and no
//! `evidence_type`), not computed by the code under test.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::HashMap;

use epigraph_db::{FrameRepository, MassFunctionRepository, PerspectiveRepository, Viewer};
use epigraph_engine::atom_items::{
    atom_axiom_rows_under, AtomFoldMode, AxiomMode, CompoundSourceEdges,
};
use epigraph_engine::belief_modes::BeliefModes;
use epigraph_engine::belief_query::{
    get_belief, get_framed_belief_conn_under, get_perspective_belief, get_perspective_belief_batch,
    get_perspective_belief_batch_conn_under, get_perspective_belief_conn_under, BeliefInterval,
    FramedBeliefContext,
};
use epigraph_engine::edge_factor::{
    recompute_atom_cache_with, AtomCacheOutcome, AtomCacheSettings, CacheWriteCause, LegacyFold,
    CLAIM_VALIDITY_FRAME_ID,
};
use sqlx::PgPool;
use uuid::Uuid;

const TOL: f64 = 1e-9;

// ── fixtures ────────────────────────────────────────────────────────────────

async fn agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key) VALUES (sha256(gen_random_uuid()::text::bytea)) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn claim(pool: &PgPool, author: Uuid, what: &str) -> Uuid {
    fixture::seed_public_claim(
        pool,
        author,
        &format!("framed aef {what} {}", Uuid::new_v4()),
    )
    .await
}

async fn binary(pool: &PgPool) -> Uuid {
    if let Some(f) =
        FrameRepository::get_by_name(pool, &fixture::public_viewer(pool).await, "binary_truth")
            .await
            .expect("frame lookup")
    {
        return f.id;
    }
    FrameRepository::create(
        pool,
        "binary_truth",
        None,
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("frame")
    .id
}

/// A perspective with no reliability maps and no profile overrides: a lens
/// that expresses no opinion.
async fn empty_lens(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO perspectives (id, name) VALUES ($1, 'empty lens')")
        .bind(id)
        .execute(pool)
        .await
        .expect("empty lens");
    id
}

/// One BBA row on `binary_truth`, reliability exactly 1.
async fn store(
    pool: &PgPool,
    claim: Uuid,
    writer: Uuid,
    method: Option<&str>,
    evidence: Option<Uuid>,
    perspective: Option<Uuid>,
    masses: serde_json::Value,
) -> Uuid {
    let frame = binary(pool).await;
    store_on(
        pool,
        claim,
        frame,
        writer,
        method,
        None,
        evidence,
        perspective,
        masses,
    )
    .await
}

/// One BBA row on `frame`, `source_strength` 1.0, tagged `evidence_type`.
#[allow(clippy::too_many_arguments)]
async fn store_on(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    writer: Uuid,
    method: Option<&str>,
    evidence_type: Option<&str>,
    evidence: Option<Uuid>,
    perspective: Option<Uuid>,
    masses: serde_json::Value,
) -> Uuid {
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(writer),
        perspective,
        &masses,
        None,
        method,
        Some(1.0),
        evidence_type,
        "unknown",
        evidence,
    )
    .await
    .expect("store BBA")
}

async fn plain(pool: &PgPool, claim: Uuid, t: f64) -> Uuid {
    store(
        pool,
        claim,
        agent(pool).await,
        None,
        None,
        None,
        serde_json::json!({"0": t, "0,1": 1.0 - t}),
    )
    .await
}

/// An evidence row on `holder` carrying only `properties.doi` (no
/// `source_url`), plus the perspective an `attributed_v1` citation of it is
/// keyed on.
async fn doi_evidence(pool: &PgPool, holder: Uuid, doi: &str) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, properties) \
         VALUES ($1, 'document', sha256(gen_random_uuid()::text::bytea), \
                 jsonb_build_object('doi', $2::text)) RETURNING id",
    )
    .bind(holder)
    .bind(doi)
    .fetch_one(pool)
    .await
    .expect("evidence");
    sqlx::query("INSERT INTO perspectives (id, name) VALUES ($1, 'attribution_source')")
        .bind(id)
        .execute(pool)
        .await
        .expect("attribution perspective");
    id
}

/// An `attributed_v1` row citing evidence `ev` on `atom`, m(T) = `t`.
async fn attributed(pool: &PgPool, atom: Uuid, ev: Uuid, t: f64) -> Uuid {
    store(
        pool,
        atom,
        agent(pool).await,
        Some("attributed_v1"),
        Some(ev),
        Some(ev),
        serde_json::json!({"0": t, "0,1": 1.0 - t}),
    )
    .await
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

async fn edge_factor(pool: &PgPool, edge_id: Uuid, target: Uuid, masses: serde_json::Value) {
    MassFunctionRepository::store_in_slot(
        pool,
        target,
        binary(pool).await,
        Some(agent(pool).await),
        epigraph_db::BbaSlot::Edge(edge_id),
        &masses,
        None,
        Some("edge_factor"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("edge factor");
}

fn modes(fold: &str) -> BeliefModes {
    let read = BeliefModes::from_lookup(|k| (k == "EPIGRAPH_ATOM_FOLD").then(|| fold.to_string()));
    assert!(read.unrecognised.is_empty(), "{fold} is a fold mode");
    read.modes
}

fn settings(fold: AtomFoldMode) -> AtomCacheSettings {
    AtomCacheSettings {
        fold,
        compound_source_edges: CompoundSourceEdges::Frozen,
        vacate_on_evidence_removal: true,
    }
}

/// The three served framed reads of `id` on `binary_truth` under `m`: the
/// framed `get_belief`, `get_perspective_belief` under `lens`, and the batch
/// form's entry for `id`.
async fn reads_under(
    pool: &PgPool,
    id: Uuid,
    lens: Uuid,
    m: &BeliefModes,
) -> [(&'static str, BeliefInterval); 3] {
    let viewer = fixture::public_viewer(pool).await;
    let frame = binary(pool).await;
    reads_as(pool, &viewer, id, frame, lens, m).await
}

/// [`reads_under`] as `viewer`, on `frame`.
async fn reads_as(
    pool: &PgPool,
    viewer: &Viewer,
    id: Uuid,
    frame: Uuid,
    lens: Uuid,
    m: &BeliefModes,
) -> [(&'static str, BeliefInterval); 3] {
    let mut conn = pool.acquire().await.expect("conn");
    let framed = get_framed_belief_conn_under(&mut conn, viewer, id, frame, m)
        .await
        .expect("framed get_belief");
    let lensed = get_perspective_belief_conn_under(&mut conn, viewer, id, frame, lens, m)
        .await
        .expect("get_perspective_belief");
    let batch = get_perspective_belief_batch_conn_under(&mut conn, viewer, &[id], frame, lens, m)
        .await
        .expect("get_perspective_belief_batch")
        .remove(0)
        .1
        .expect("batch entry");
    [
        ("framed get_belief", framed),
        ("get_perspective_belief", lensed),
        ("get_perspective_belief_batch", batch),
    ]
}

/// The same three reads through the process-mode entrypoints.
async fn reads(pool: &PgPool, viewer: &Viewer, id: Uuid, lens: Uuid) -> [BeliefInterval; 3] {
    let frame = binary(pool).await;
    [
        get_belief(pool, viewer, id, Some(frame))
            .await
            .expect("framed get_belief"),
        get_perspective_belief(pool, viewer, id, frame, lens)
            .await
            .expect("get_perspective_belief"),
        get_perspective_belief_batch(pool, viewer, &[id], frame, lens)
            .await
            .expect("get_perspective_belief_batch")
            .remove(0)
            .1
            .expect("batch entry"),
    ]
}

/// `(belief, plausibility, pignistic_prob, mass_on_empty, mass_on_missing)`
/// of the claim's cache.
type Cache = (f64, f64, f64, f64, f64);

async fn write_and_read_cache(pool: &PgPool, id: Uuid, fold: AtomFoldMode) -> Cache {
    let viewer = fixture::public_viewer(pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let outcome = recompute_atom_cache_with(
        &mut conn,
        &viewer,
        id,
        CacheWriteCause::Organic,
        LegacyFold::OwnerFrame,
        settings(fold),
    )
    .await
    .expect("recompute_atom_cache");
    assert!(
        matches!(
            outcome,
            AtomCacheOutcome::Folded { written: true, .. }
                | AtomCacheOutcome::Legacy { written: true }
        ),
        "{fold:?}: the writer must write the cache, got {outcome:?}"
    );
    // A NULL Bel, Pl or BetP fails the decode: the writer must have written
    // all three.
    sqlx::query_as::<_, Cache>(
        "SELECT belief, plausibility, pignistic_prob, \
                COALESCE(mass_on_empty, 0), COALESCE(mass_on_missing, 0) \
         FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("cache")
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < TOL
}

fn same_as_cache(i: &BeliefInterval, c: Cache) -> bool {
    close(i.belief, c.0)
        && close(i.plausibility, c.1)
        && close(i.pignistic_prob, c.2)
        && close(i.mass_on_conflict, c.3)
        && close(i.mass_on_missing, c.4)
}

/// A claim decomposed from a fresh compound: a leaf atom.
async fn leaf(pool: &PgPool, author: Uuid, what: &str) -> Uuid {
    let parent = claim(pool, author, &format!("{what} parent")).await;
    let id = claim(pool, author, what).await;
    edge(pool, parent, id, "decomposes_to").await;
    id
}

// ── (1) the three reads and the cache agree under the AEF ──────────────────

/// One fixture shape on `atom`; returns the Bel the AEF folds it to.
type Shape = for<'a> fn(
    &'a PgPool,
    Uuid,
    Uuid,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send + 'a>>;

/// A lone evidence row: both folds agree.
fn lone_row(
    pool: &PgPool,
    _author: Uuid,
    atom: Uuid,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send + '_>> {
    Box::pin(async move {
        plain(pool, atom, 0.7).await;
        0.7
    })
}

/// A `truth_value` seed (m(T) .4) beside one evidence row (m(T) .5): the
/// AEF keeps the seed only while it is the sole input, so .5; the legacy
/// fold multiplies them, 1 − .6·.5 = .7.
fn seed_beside_evidence(
    pool: &PgPool,
    author: Uuid,
    atom: Uuid,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send + '_>> {
    Box::pin(async move {
        store(
            pool,
            atom,
            author,
            Some("truth_value_seed"),
            None,
            None,
            serde_json::json!({"0": 0.4, "0,1": 0.6}),
        )
        .await;
        plain(pool, atom, 0.5).await;
        0.5
    })
}

/// A frozen `supports` edge row from a compound, {T .5, F .2, Θ .3}, beside
/// an evidence row m(T) .6. The AEF reads the compound-source row one-sided
/// (F → Θ), so 1 − .5·.4 = .8 with Pl 1; the legacy fold keeps its F.
fn compound_source_edge(
    pool: &PgPool,
    author: Uuid,
    atom: Uuid,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send + '_>> {
    Box::pin(async move {
        let compound = claim(pool, author, "compound source").await;
        let its_leaf = claim(pool, author, "compound source leaf").await;
        edge(pool, compound, its_leaf, "decomposes_to").await;
        let e = edge(pool, compound, atom, "supports").await;
        edge_factor(
            pool,
            e,
            atom,
            serde_json::json!({"0": 0.5, "1": 0.2, "0,1": 0.3}),
        )
        .await;
        plain(pool, atom, 0.6).await;
        0.8
    })
}

/// One paper (one DOI, two spellings, two evidence rows, no `source_url`)
/// read by two agents, each m(T) .8: one item for the AEF, .8; two observers
/// for the legacy fold, .96.
fn one_paper_two_agents(
    pool: &PgPool,
    author: Uuid,
    atom: Uuid,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send + '_>> {
    Box::pin(async move {
        let holder = claim(pool, author, "evidence holder").await;
        for doi in ["10.5555/framed-aef", "https://doi.org/10.5555/FRAMED-AEF"] {
            let ev = doi_evidence(pool, holder, doi).await;
            store(
                pool,
                atom,
                agent(pool).await,
                None,
                Some(ev),
                None,
                serde_json::json!({"0": 0.8, "0,1": 0.2}),
            )
            .await;
        }
        0.8
    })
}

/// An open-world edge row {T .5, ~ .3, Θ .2} from an atom beside an evidence
/// row m(T) .64: exact CDST Dempster, K .3, Bel .628/.7.
fn open_world_edge(
    pool: &PgPool,
    author: Uuid,
    atom: Uuid,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send + '_>> {
    Box::pin(async move {
        let source = claim(pool, author, "open-world source").await;
        let e = edge(pool, source, atom, "supports").await;
        edge_factor(
            pool,
            e,
            atom,
            serde_json::json!({"0": 0.5, "~0,1": 0.3, "0,1": 0.2}),
        )
        .await;
        plain(pool, atom, 0.64).await;
        0.628 / 0.7
    })
}

const SHAPES: &[(&str, Shape)] = &[
    ("lone row", lone_row),
    ("seed beside evidence", seed_beside_evidence),
    ("compound-source edge row", compound_source_edge),
    ("one paper, two agents", one_paper_two_agents),
    ("open-world edge row", open_world_edge),
];

/// Plan test (1): for every fixture atom under the AEF, the framed
/// `get_belief(binary_truth)`, `get_perspective_belief` under an empty lens
/// (and its batch form) and `claims.*` after `recompute_atom_cache` are one
/// value. A leaf atom is covered under `aef`, a standalone under
/// `aef_standalone`.
#[sqlx::test(migrations = "../../migrations")]
async fn under_the_aef_framed_and_lens_reads_equal_the_atom_cache(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    for (shape, build) in SHAPES {
        for (role, fold, flag) in [
            ("leaf", AtomFoldMode::Aef, "aef"),
            ("standalone", AtomFoldMode::AefStandalone, "aef_standalone"),
        ] {
            let atom = if role == "leaf" {
                leaf(&pool, author, shape).await
            } else {
                claim(&pool, author, shape).await
            };
            let want = build(&pool, author, atom).await;
            let cache = write_and_read_cache(&pool, atom, fold).await;
            assert!(
                close(cache.0, want),
                "{shape} ({role}, {flag}): the AEF cache is Bel {want}, got {cache:?}"
            );
            for (read, got) in reads_under(&pool, atom, lens, &modes(flag)).await {
                assert!(
                    same_as_cache(&got, cache),
                    "{shape} ({role}, {flag}): {read} must equal the atom cache {cache:?}, \
                     got {got:?}"
                );
            }
        }
    }
}

// ── (2) one paper's two attributions ───────────────────────────────────────

/// Plan test (2): two `attributed_v1` rows citing one paper (the same DOI in
/// two spellings, `source_url` NULL), each m(T) .8, read .8 on all three
/// reads and in the cache (rev 1 of the plan: the framed read gave .96).
#[sqlx::test(migrations = "../../migrations")]
async fn one_papers_two_attributions_read_point_eight_on_every_read(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let holder = claim(&pool, author, "the compound the citations were filed on").await;
    let atom = leaf(&pool, author, "attributed twice").await;
    let e1 = doi_evidence(&pool, holder, "10.5555/attributed-once").await;
    let e2 = doi_evidence(&pool, holder, "https://doi.org/10.5555/ATTRIBUTED-ONCE").await;
    attributed(&pool, atom, e1, 0.8).await;
    attributed(&pool, atom, e2, 0.8).await;

    let cache = write_and_read_cache(&pool, atom, AtomFoldMode::Aef).await;
    assert!(close(cache.0, 0.8), "the cache is .8, got {cache:?}");
    for (read, got) in reads_under(&pool, atom, lens, &modes("aef")).await {
        assert!(
            close(got.belief, 0.8) && same_as_cache(&got, cache),
            "{read}: one paper attributed twice is one item at .8 (the cache {cache:?}), \
             got {got:?}"
        );
    }
}

// ── (3) legacy is the legacy fold ──────────────────────────────────────────

/// Plan test (3): under `legacy` the reads are the legacy fold, unchanged:
/// one paper read by two agents with no `source_url` is two observers
/// (1 − .2·.2 = .96, what `combine_with_source_dependence` has always given
/// it), and equals the legacy cache. A leaf under `aef_standalone` is read
/// the same way. The process-mode entrypoints (`legacy` by default) give the
/// identical intervals.
#[sqlx::test(migrations = "../../migrations")]
async fn under_legacy_the_reads_stay_the_legacy_fold(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    for (role, flag) in [("standalone", "legacy"), ("leaf", "aef_standalone")] {
        let atom = if role == "leaf" {
            leaf(&pool, author, "two observers").await
        } else {
            claim(&pool, author, "two observers").await
        };
        one_paper_two_agents(&pool, author, atom).await;
        let cache = write_and_read_cache(&pool, atom, AtomFoldMode::Legacy).await;
        assert!(
            close(cache.0, 0.96),
            "the legacy cache is .96, got {cache:?}"
        );
        let under = reads_under(&pool, atom, lens, &modes(flag)).await;
        for (read, got) in &under {
            assert!(
                close(got.belief, 0.96) && same_as_cache(got, cache),
                "{role} under {flag}: {read} must stay the legacy fold, .96 (the cache \
                 {cache:?}), got {got:?}"
            );
        }
        if epigraph_engine::atom_items::modes().atom_fold() == AtomFoldMode::Legacy {
            let default = reads(&pool, &viewer, atom, lens).await;
            for ((read, got), served) in under.iter().zip(&default) {
                assert_eq!(
                    got, served,
                    "{role}: {read} under {flag} must equal the process-mode read"
                );
            }
        }
    }
}

// ── (4) an attribution moves no legacy read ────────────────────────────────

/// Plan test (4), through the process-mode entrypoints under the default
/// `legacy`: an `attributed_v1` row on a leaf changes no framed or lens read,
/// and a leaf whose only row is an attribution reads as no evidence.
#[sqlx::test(migrations = "../../migrations")]
async fn under_legacy_an_attribution_on_a_leaf_moves_no_framed_or_lens_read(pool: PgPool) {
    assert_eq!(
        epigraph_engine::atom_items::modes().atom_fold(),
        AtomFoldMode::Legacy,
        "this test reads through the process modes; run it with EPIGRAPH_ATOM_FOLD unset"
    );
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let holder = claim(&pool, author, "the compound the citation was filed on").await;
    let ev = doi_evidence(&pool, holder, "10.5555/legacy-ignores").await;

    let with_evidence = leaf(&pool, author, "leaf with evidence").await;
    plain(&pool, with_evidence, 0.6).await;
    let before = reads(&pool, &viewer, with_evidence, lens).await;
    attributed(&pool, with_evidence, ev, 0.8).await;
    let after = reads(&pool, &viewer, with_evidence, lens).await;
    assert_eq!(
        before, after,
        "an attribution must move no legacy read (before {before:?}, after {after:?})"
    );
    assert!(close(after[0].belief, 0.6), "the leaf's own row, .6");

    let only = leaf(&pool, author, "leaf with an attribution only").await;
    let empty = reads(&pool, &viewer, only, lens).await;
    attributed(&pool, only, ev, 0.8).await;
    let after = reads(&pool, &viewer, only, lens).await;
    assert_eq!(
        empty, after,
        "a leaf whose only row is an attribution reads as no evidence"
    );
    assert!(close(after[0].belief, 0.0) && close(after[0].plausibility, 1.0));
}

/// Plan test (4) for a leaf under `aef_standalone`: the leaf stays on the
/// legacy fold, and that fold ignores the attribution. A standalone under the
/// same mode is folded by the AEF and does read it.
#[sqlx::test(migrations = "../../migrations")]
async fn under_aef_standalone_an_attribution_on_a_leaf_moves_no_read(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let m = modes("aef_standalone");
    let holder = claim(&pool, author, "the compound the citation was filed on").await;
    let ev = doi_evidence(&pool, holder, "10.5555/aef-standalone-leaf").await;

    let a_leaf = leaf(&pool, author, "leaf").await;
    plain(&pool, a_leaf, 0.6).await;
    let before = reads_under(&pool, a_leaf, lens, &m).await;
    attributed(&pool, a_leaf, ev, 0.8).await;
    let after = reads_under(&pool, a_leaf, lens, &m).await;
    for ((read, b), (_, a)) in before.iter().zip(&after) {
        assert_eq!(b, a, "leaf: an attribution must move no {read}");
        assert!(close(a.belief, 0.6), "leaf: {read} is its own row, .6");
    }

    let standalone = claim(&pool, author, "standalone").await;
    plain(&pool, standalone, 0.6).await;
    attributed(&pool, standalone, ev, 0.8).await;
    for (read, got) in reads_under(&pool, standalone, lens, &m).await {
        assert!(
            close(got.belief, 1.0 - 0.4 * 0.2),
            "standalone under aef_standalone: {read} folds the attribution as a second \
             item, 1 - .4·.2 = .92, got {got:?}"
        );
    }
}

// ── the AEF read's row rules, per viewer and per frame ─────────────────────

/// A row the viewer may not fold a belief from never displaces a seed the
/// viewer can read. A public standalone carries a reliability-1 seed of .9
/// and a public row citing evidence narrowed to a private group (m(F) .5).
/// The public viewer sees that row (a row on a public claim is public) but
/// not its evidence, so no fold of the public viewer's may read it, and it
/// must not count as the seed's "other input" either: the AEF read is the
/// seed's (.9, 1), as the legacy read and the cache are. Deciding the seed
/// over every visible row turned the read vacuous, (0, 1), which told a
/// public reader that a private-source row exists.
///
/// A member of the evidence's group may fold that row, so for the member the
/// row is other input: the seed is dropped and the read is the row's alone,
/// (0, .5). A framed read is the viewer's read, not the cache.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_the_viewer_may_not_fold_never_displaces_a_visible_seed(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "framed-aef-hidden").await;
    let member_viewer = Viewer::resolve(&pool, member).await.expect("member viewer");
    let atom = claim(&pool, author, "seeded beside a hidden source").await;
    let seed = store(
        &pool,
        atom,
        author,
        Some("truth_value_seed"),
        None,
        None,
        serde_json::json!({"0": 0.9, "0,1": 0.1}),
    )
    .await;
    let ev = fixture::seed_evidence(&pool, atom, "document").await;
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(ev)
        .bind(group)
        .execute(&pool)
        .await
        .expect("narrow the evidence to the group");
    let hidden = store(
        &pool,
        atom,
        agent(&pool).await,
        None,
        Some(ev),
        None,
        serde_json::json!({"1": 0.5, "0,1": 0.5}),
    )
    .await;

    // PREMISE: the public viewer's AEF input (every row it can see) carries
    // the hidden-source row, and that row displaces the seed there.
    let visible = {
        let mut conn = pool.acquire().await.expect("conn");
        atom_axiom_rows_under(
            &mut conn,
            &public,
            &[atom],
            AxiomMode::Display,
            &FramedBeliefContext::global(),
            CompoundSourceEdges::Frozen,
        )
        .await
        .expect("atom_axiom_rows")
        .remove(&atom)
        .unwrap_or_default()
    };
    assert!(
        visible.iter().any(|r| r.row_id() == hidden) && visible.iter().all(|r| r.row_id() != seed),
        "PREMISE: the public viewer sees the hidden-source row, which displaces the seed"
    );

    let cache = write_and_read_cache(&pool, atom, AtomFoldMode::AefStandalone).await;
    assert!(
        close(cache.0, 0.9) && close(cache.1, 1.0),
        "PREMISE: the cache is the seed's fold, (.9, 1), got {cache:?}"
    );
    let binary_frame = binary(&pool).await;
    let legacy = reads_as(&pool, &public, atom, binary_frame, lens, &modes("legacy")).await;
    let aef = reads_as(
        &pool,
        &public,
        atom,
        binary_frame,
        lens,
        &modes("aef_standalone"),
    )
    .await;
    for ((read, got), (_, old)) in aef.iter().zip(&legacy) {
        assert!(
            same_as_cache(got, cache) && close(got.belief, old.belief),
            "public viewer: {read} must read the seed, (.9, 1), as the cache {cache:?} and \
             the legacy read {old:?} do; a row the viewer may not fold displaced it: {got:?}"
        );
    }

    for (read, got) in reads_as(
        &pool,
        &member_viewer,
        atom,
        binary_frame,
        lens,
        &modes("aef_standalone"),
    )
    .await
    {
        assert!(
            close(got.belief, 0.0) && close(got.plausibility, 0.5),
            "member: {read} folds the row it may read, which displaces the seed: (0, .5), \
             got {got:?}"
        );
    }
}

/// A framed read decides the seed over its own frame's rows. A standalone
/// with a seed of .9 on `binary_truth` and a refuting row (m(refuted) .5) on
/// `claim_validity` reads (.9, 1) on `binary_truth` under the AEF, as it
/// does under `legacy`: the seed is this frame's sole input. Deciding the
/// seed over every frame dropped it for input this read never folds and
/// served a vacuous (0, 1).
#[sqlx::test(migrations = "../../migrations")]
async fn a_framed_read_decides_the_seed_over_its_own_frame(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let atom = claim(&pool, author, "seeded here, refuted elsewhere").await;
    store(
        &pool,
        atom,
        author,
        Some("truth_value_seed"),
        None,
        None,
        serde_json::json!({"0": 0.9, "0,1": 0.1}),
    )
    .await;
    store_on(
        &pool,
        atom,
        CLAIM_VALIDITY_FRAME_ID,
        agent(&pool).await,
        None,
        None,
        None,
        None,
        serde_json::json!({"1": 0.5, "0,1,2": 0.5}),
    )
    .await;

    let binary_frame = binary(&pool).await;
    let legacy = reads_as(&pool, &public, atom, binary_frame, lens, &modes("legacy")).await;
    let aef = reads_as(
        &pool,
        &public,
        atom,
        binary_frame,
        lens,
        &modes("aef_standalone"),
    )
    .await;
    for ((read, got), (_, old)) in aef.iter().zip(&legacy) {
        assert!(
            close(got.belief, 0.9) && close(got.plausibility, 1.0) && got == old,
            "{read}: the seed is binary_truth's sole input, so the read is (.9, 1) as under \
             legacy ({old:?}), got {got:?}"
        );
    }
}

/// A frame of more than two hypotheses keeps the legacy fold under the AEF
/// modes: the AEF coarsens to `binary_truth`, which would change what a read
/// of `claim_validity` measures. One paper read by two agents on
/// `claim_validity` (m(supported) .8 each) reads .96 under `aef`, as under
/// `legacy`; the AEF would give .8.
#[sqlx::test(migrations = "../../migrations")]
async fn a_frame_of_more_than_two_hypotheses_keeps_the_legacy_fold(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let holder = claim(&pool, author, "evidence holder").await;
    let atom = claim(&pool, author, "two observers on claim_validity").await;
    for doi in ["10.5555/three-way", "https://doi.org/10.5555/THREE-WAY"] {
        let ev = doi_evidence(&pool, holder, doi).await;
        store_on(
            &pool,
            atom,
            CLAIM_VALIDITY_FRAME_ID,
            agent(&pool).await,
            None,
            None,
            Some(ev),
            None,
            serde_json::json!({"0": 0.8, "0,1,2": 0.2}),
        )
        .await;
    }
    let legacy = reads_as(
        &pool,
        &public,
        atom,
        CLAIM_VALIDITY_FRAME_ID,
        lens,
        &modes("legacy"),
    )
    .await;
    let aef = reads_as(
        &pool,
        &public,
        atom,
        CLAIM_VALIDITY_FRAME_ID,
        lens,
        &modes("aef"),
    )
    .await;
    for ((read, got), (_, old)) in aef.iter().zip(&legacy) {
        assert!(
            close(got.belief, 0.96) && got == old,
            "{read} on claim_validity under aef must stay the legacy fold, .96 ({old:?}), \
             got {got:?}"
        );
    }
}

/// A claim at hypothesis index 1 of `binary_truth` reads its own
/// hypothesis under the AEF: one paper read by two agents, each m({1}) .8,
/// is one item at .8 on every read and in the cache (the legacy fold gives
/// .96).
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_at_hypothesis_index_one_reads_its_own_hypothesis(pool: PgPool) {
    let author = agent(&pool).await;
    let lens = empty_lens(&pool).await;
    let holder = claim(&pool, author, "evidence holder").await;
    let atom = claim(&pool, author, "the second hypothesis").await;
    let binary_frame = binary(&pool).await;
    FrameRepository::assign_claim(&pool, atom, binary_frame, Some(1))
        .await
        .expect("assign at index 1");
    for doi in ["10.5555/index-one", "https://doi.org/10.5555/INDEX-ONE"] {
        let ev = doi_evidence(&pool, holder, doi).await;
        store(
            &pool,
            atom,
            agent(&pool).await,
            None,
            Some(ev),
            None,
            serde_json::json!({"1": 0.8, "0,1": 0.2}),
        )
        .await;
    }
    let cache = write_and_read_cache(&pool, atom, AtomFoldMode::AefStandalone).await;
    assert!(
        close(cache.0, 0.8),
        "PREMISE: the AEF cache of the claim's own hypothesis is .8, got {cache:?}"
    );
    for (read, got) in reads_under(&pool, atom, lens, &modes("aef_standalone")).await {
        assert!(
            close(got.belief, 0.8) && same_as_cache(&got, cache),
            "{read}: a claim at index 1 reads its own hypothesis, one item at .8 (the cache \
             {cache:?}), got {got:?}"
        );
    }
}

/// A lens that expresses a reliability discounts the AEF read as it
/// discounts the legacy read: one `practitioner_interview` row m(T) .8,
/// under a lens trusting that evidence type at .3, reads the same lensed
/// value under `aef_standalone` as under `legacy`, and less than under a
/// lens with no opinion.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lens_discounts_the_aef_read_as_it_discounts_the_legacy_read(pool: PgPool) {
    let author = agent(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let no_opinion = empty_lens(&pool).await;
    let skeptic = PerspectiveRepository::create(
        &pool,
        "framed aef skeptic",
        None,
        None,
        Some("analytical"),
        &[],
        None,
        None,
    )
    .await
    .expect("skeptic")
    .id;
    PerspectiveRepository::set_source_reliability(
        &pool,
        skeptic,
        &HashMap::from([("practitioner_interview".to_string(), 0.3)]),
    )
    .await
    .expect("skeptic map");
    let atom = claim(&pool, author, "one interview").await;
    let binary_frame = binary(&pool).await;
    store_on(
        &pool,
        atom,
        binary_frame,
        agent(&pool).await,
        None,
        Some("practitioner_interview"),
        None,
        None,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;

    let aef = modes("aef_standalone");
    let lensed = reads_as(&pool, &public, atom, binary_frame, skeptic, &aef).await;
    let legacy_lensed = reads_as(
        &pool,
        &public,
        atom,
        binary_frame,
        skeptic,
        &modes("legacy"),
    )
    .await;
    let unlensed = reads_as(&pool, &public, atom, binary_frame, no_opinion, &aef).await;
    // [1] and [2]: the lens reads (`[0]` is the framed `get_belief`, no lens).
    for i in [1, 2] {
        let (read, got) = &lensed[i];
        let (_, old) = &legacy_lensed[i];
        let (_, plain) = &unlensed[i];
        assert!(
            close(got.belief, old.belief) && close(got.pignistic_prob, old.pignistic_prob),
            "{read}: the lens discounts the AEF read as the legacy read ({old:?}), got {got:?}"
        );
        assert!(
            got.belief < plain.belief - 1e-3,
            "{read}: a lens trusting the row at .3 reads less ({got:?}) than a lens with no \
             opinion ({plain:?})"
        );
    }
}
