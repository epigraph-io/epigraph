//! Migration 412 (backlog 71d09b8d): `mass_functions.class_weight_baked` marks
//! exactly the rows whose stored masses already carry an evidence-class
//! weight (the assess route's rows, and the rows of the same stored shape),
//! and nothing a writer stores afterwards is flagged.
//!
//! A fresh database has no legacy rows, so this migrates to the last
//! migration below 412, seeds each shape, then applies 412.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{BbaSlot, MassFunctionRepository};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The last migration below 412 in this tree.
fn below() -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 412)
        .max()
        .expect("migrations below 412")
}

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

async fn frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['TRUE','FALSE']::text[]) \
         RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("seed a frame")
}

/// One stored row of the given shape, on its own claim (so no key collides).
#[allow(clippy::too_many_arguments)]
async fn bba(
    pool: &PgPool,
    author: Uuid,
    frame: Uuid,
    agent: Option<Uuid>,
    slot: Option<(&str, Uuid)>,
    method: Option<&str>,
    evidence_type: Option<&str>,
    source_strength: Option<f64>,
) -> Uuid {
    let claim = fixture::seed_public_claim(pool, author, &format!("412 {}", Uuid::new_v4())).await;
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses, combination_method, evidence_type, source_strength) \
         VALUES ($1, $2, $3, $4, $5, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, $6, $7, $8) \
         RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(slot.map(|s| s.0))
    .bind(slot.map(|s| s.1))
    .bind(method)
    .bind(evidence_type)
    .bind(source_strength)
    .fetch_one(pool)
    .await
    .expect("seed a BBA")
}

async fn flagged(pool: &PgPool) -> BTreeSet<Uuid> {
    sqlx::query_scalar("SELECT id FROM mass_functions WHERE class_weight_baked")
        .fetch_all(pool)
        .await
        .expect("read the flagged rows")
        .into_iter()
        .collect()
}

#[sqlx::test(migrations = false)]
async fn migration_412_flags_exactly_the_rows_whose_masses_carry_a_class_weight(pool: PgPool) {
    migrate(&pool, &up_to(below())).await;
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "m412").await;
    let validity = frame(&pool, "claim_validity_m412").await;
    let paper = frame(
        &pool,
        &format!("paper_validity_{}", Uuid::new_v4().simple()),
    )
    .await;
    let other = frame(&pool, "m412_other").await;

    // ── The cohorts 412 flags ────────────────────────────────────────────
    // An assess row on its owner's assessment slot (untyped, as assess wrote it).
    let assess_slot = bba(
        &pool,
        agent,
        validity,
        Some(agent),
        Some(("assessment", Uuid::new_v4())),
        Some("discount"),
        None,
        None,
    )
    .await;
    // An assess row before slots: agent-less, unscoped, untyped `discount`.
    let legacy_discount = bba(
        &pool,
        agent,
        validity,
        None,
        None,
        Some("discount"),
        None,
        None,
    )
    .await;
    // The lone-input fold on an assess auto-frame: agent-less, unscoped,
    // untyped, unlabelled.
    let assess_frame_lone = bba(&pool, agent, paper, None, None, None, None, None).await;

    // ── Rows 412 leaves alone ────────────────────────────────────────────
    // A `ds_auto` row: typed, with its fallback strength.
    let ds_auto = bba(
        &pool,
        agent,
        validity,
        Some(agent),
        Some(("evidence", Uuid::new_v4())),
        Some("auto_wire"),
        Some("testimonial"),
        Some(0.6),
    )
    .await;
    // An edge-factor row: its masses carry a transmission factor.
    let edge = bba(
        &pool,
        agent,
        validity,
        Some(agent),
        Some(("edge", Uuid::new_v4())),
        Some("edge_factor"),
        Some("derived_support"),
        Some(0.8),
    )
    .await;
    // A TYPED agent-less `discount` row (not assess's shape: assess wrote it
    // untyped).
    let typed_discount = bba(
        &pool,
        agent,
        validity,
        None,
        None,
        Some("discount"),
        Some("empirical"),
        None,
    )
    .await;
    // A TYPED assess row on its assessment slot: the old route never typed
    // its row, but an earlier evidence-type backfill could type it from its
    // claim's declaration (`source_strength` left NULL). It reads w x m'
    // today; flagging it would move it to the unknown-type weight at deploy,
    // so 412 leaves it for a later ruling.
    let typed_assess_slot = bba(
        &pool,
        agent,
        validity,
        Some(agent),
        Some(("assessment", Uuid::new_v4())),
        Some("discount"),
        Some("empirical"),
        None,
    )
    .await;
    // A lone unlabelled agent-less row on a frame assess never used.
    let other_frame_lone = bba(&pool, agent, other, None, None, None, None, None).await;
    // A cached combination row.
    let cached = bba(
        &pool,
        agent,
        validity,
        None,
        None,
        Some("Dempster"),
        None,
        None,
    )
    .await;

    migrate(&pool, &up_to(412)).await;

    let want: BTreeSet<Uuid> = [assess_slot, legacy_discount, assess_frame_lone].into();
    let got = flagged(&pool).await;
    assert_eq!(got, want, "412 flags exactly the baked cohorts");
    for (name, id) in [
        ("ds_auto", ds_auto),
        ("edge", edge),
        ("typed discount", typed_discount),
        ("typed assessment-slot row", typed_assess_slot),
        ("lone row on another frame", other_frame_lone),
        ("cached combination", cached),
    ] {
        assert!(!got.contains(&id), "{name} must stay unflagged");
    }

    // A row a writer stores now is never flagged, and a writer that rewrites
    // a flagged row's masses clears the flag: the new masses carry no class
    // weight. (The assess slot row is rewritten through the repo's upsert, on
    // the key it holds.)
    let (claim, slot_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT claim_id, slot_id FROM mass_functions WHERE id = $1")
            .bind(assess_slot)
            .fetch_one(&pool)
            .await
            .expect("the assess slot row's key");
    let rewritten = MassFunctionRepository::store_in_slot(
        &pool,
        claim,
        validity,
        Some(agent),
        BbaSlot::Assessment(slot_id),
        &serde_json::json!({"0": 0.7, "0,1": 0.3}),
        None,
        Some("discount"),
        Some(0.6),
        Some("testimonial"),
        "unknown",
        None,
    )
    .await
    .expect("rewrite the assess row");
    assert_eq!(
        rewritten, assess_slot,
        "PREMISE: the upsert rewrote the same row"
    );
    let fresh = bba(
        &pool,
        agent,
        validity,
        None,
        None,
        Some("discount"),
        None,
        None,
    )
    .await;
    let after = flagged(&pool).await;
    assert!(
        !after.contains(&assess_slot),
        "a rewrite of a flagged row's masses clears the flag"
    );
    assert!(
        !after.contains(&fresh),
        "a row stored after 412 is unflagged"
    );
    assert_eq!(
        after,
        [legacy_discount, assess_frame_lone].into(),
        "the other flagged rows keep their flag"
    );
}
