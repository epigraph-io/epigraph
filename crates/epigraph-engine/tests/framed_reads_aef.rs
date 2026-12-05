//! Framed and lens atom reads under the legacy fold ignore `attributed_v1`
//! rows (atom-level belief program, PR-5b3; SPEC §5 "leaves stay on the
//! legacy fold until W1").
//!
//! An attribution re-cites an original BBA's evidence onto an atom. The
//! legacy fold keys sources by (agent, `source_url`), so it cannot see that
//! an attribution and the row it re-cites are one paper; only the atom
//! evidence fold groups them. Until that fold is switched on for an atom, an
//! attribution must move none of its served reads.
//!
//! Expected values are absolute numbers worked from the fixture masses
//! (every row has reliability exactly 1: `source_strength` 1.0 and no
//! `evidence_type`), not computed by the code under test.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{FrameRepository, MassFunctionRepository, Viewer};
use epigraph_engine::atom_items::AtomFoldMode;
use epigraph_engine::belief_query::{
    get_belief, get_perspective_belief, get_perspective_belief_batch, BeliefInterval,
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
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        binary(pool).await,
        Some(writer),
        perspective,
        &masses,
        None,
        method,
        Some(1.0),
        None,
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

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < TOL
}

/// A claim decomposed from a fresh compound: a leaf atom.
async fn leaf(pool: &PgPool, author: Uuid, what: &str) -> Uuid {
    let parent = claim(pool, author, &format!("{what} parent")).await;
    let id = claim(pool, author, what).await;
    edge(pool, parent, id, "decomposes_to").await;
    id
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
