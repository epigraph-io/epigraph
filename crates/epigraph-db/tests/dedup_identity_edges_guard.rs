//! The dedup identity key (`edges.properties.dedup`) and the `edges` guard
//! that makes it the dedup act's alone (backlog 69c78f9a, migration 369).
//!
//! # What is under test
//!
//! An in-force `same_as` edge carrying `properties.dedup` is a dedup act's
//! record: the un-mark, the index view and the revert-record lookup key on it.
//! Every application surface refuses a caller body carrying the key, but
//! before 369 nothing in the database did, so any writer that skipped that
//! check (a later route, a tool on the maintenance DSN, a raw INSERT) could
//! forge one. 369's guard refuses the key on every write that is not the
//! act's:
//!
//! * an INSERT carrying the key, whatever its value (JSON `null` included)
//!   and whatever the relationship, is refused (`DIE01`) unless the writing
//!   transaction declared itself the act (a transaction-local setting the
//!   act's writer and the legacy backfill set around their own INSERT), on
//!   the application role AND on a privileged session;
//! * an UPDATE that adds the key or changes its value is refused the same
//!   way; so is one that keeps it but moves a keyed `same_as` row (an
//!   endpoint or the relationship) or revives a retracted one (`valid_to`
//!   back to NULL, or from the past into the future); one that keeps it on a
//!   row it neither moves nor revives (a tenancy re-meet, a retraction, a
//!   merge of other properties) or drops it is not;
//! * the move/revive arm is `same_as`'s only: a keyed row of another
//!   relationship (a pre-guard forgery) that the dedup repair re-points does
//!   not make the act fail;
//! * the act (unsigned and signed), its un-mark and a re-mark, and the legacy
//!   backfill still write, and the declaration does not outlive the act's own
//!   INSERT.
//!
//! The SQL here spells the key and the setting literally, so this file pins
//! the strings the writers share (checked against the crate below).
//!
//! All names are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::ClaimId;
use epigraph_crypto::AgentSigner;
use epigraph_db::pool::{ScopedPool, SessionGucMode};
use epigraph_db::repos::edge_signature::EdgeSigningKey;
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, DuplicateProvenance};
use sqlx::PgPool;
use uuid::Uuid;

const KEY: &str = "dedup";
const SETTING: &str = "epigraph.dedup_identity_edge";

async fn app_pool(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

async fn viewer(pool: &PgPool, who: Uuid) -> Viewer {
    Viewer::resolve(pool, who).await.expect("resolve viewer")
}

/// One claim -> claim INSERT on an `epigraph_app` transaction stamped as the
/// viewer. Committed on success.
async fn insert_as(
    scoped: &ScopedPool,
    v: &Viewer,
    src: Uuid,
    tgt: Uuid,
    rel: &str,
    props: serde_json::Value,
) -> Result<Uuid, sqlx::Error> {
    let mut tx = scoped.begin_as(v).await.expect("stamped tx");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4) RETURNING id",
    )
    .bind(src)
    .bind(tgt)
    .bind(rel)
    .bind(props)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await.expect("commit");
    Ok(id)
}

/// One claim -> claim INSERT on the harness (superuser) pool.
async fn insert_privileged(
    pool: &PgPool,
    src: Uuid,
    tgt: Uuid,
    rel: &str,
    props: serde_json::Value,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4) RETURNING id",
    )
    .bind(src)
    .bind(tgt)
    .bind(rel)
    .bind(props)
    .fetch_one(pool)
    .await
}

/// One UPDATE of `edge` (bound as `$1`) on the harness (superuser) pool.
async fn update_privileged(pool: &PgPool, sql: &str, edge: Uuid) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(sql)
        .bind(edge)
        .execute(pool)
        .await?
        .rows_affected())
}

async fn props_of(pool: &PgPool, edge: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT properties FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge row")
}

/// The in-force `same_as` edges out of `dup` that carry the key.
async fn identity_edges(pool: &PgPool, dup: Uuid) -> Vec<(Uuid, Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT id, target_id, properties FROM edges \
          WHERE source_id = $1 AND relationship = 'same_as' AND valid_to IS NULL \
            AND properties ? 'dedup' \
          ORDER BY created_at, id",
    )
    .bind(dup)
    .fetch_all(pool)
    .await
    .expect("identity edges")
}

fn refused(r: &Result<impl std::fmt::Debug, sqlx::Error>) -> bool {
    matches!(r, Err(sqlx::Error::Database(d)) if d.message().contains("DIE01"))
}

/// The dedup act of `dup` onto `canonical` on the harness pool (privileged,
/// as the maintenance connection the request paths use).
async fn mark(pool: &PgPool, dup: Uuid, canonical: Uuid) {
    ClaimRepository::mark_duplicate(pool, ClaimId::from_uuid(dup), ClaimId::from_uuid(canonical))
        .await
        .expect("the dedup act writes");
}

#[test]
fn the_strings_here_are_the_crates() {
    assert_eq!(epigraph_db::DUPLICATE_IDENTITY_PROPERTY, KEY);
    assert_eq!(epigraph_db::DEDUP_IDENTITY_SETTING, SETTING);
    assert!(epigraph_db::RESERVED_EDGE_PROPERTIES.contains(&KEY));
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_undeclared_insert_can_carry_the_dedup_key(pool: PgPool) {
    let scoped = app_pool(&pool).await;
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-writer").await;
    let v = viewer(&pool, w).await;
    let a = fixture::seed_public_claim(&pool, w, "a writer's finding").await;
    let b = fixture::seed_public_claim(&pool, w, "a writer's other finding").await;

    // CALIBRATION: the same rows without the key are writable by this session.
    insert_as(&scoped, &v, a, b, "same_as", serde_json::json!({}))
        .await
        .expect("CALIBRATION: an unmarked same_as is writable on the app role");
    insert_privileged(&pool, b, a, "same_as", serde_json::json!({"note": 1}))
        .await
        .expect("CALIBRATION: an unmarked same_as is writable on the harness");

    for (rel, value) in [
        (
            "same_as",
            serde_json::json!({"tool": "forged", "rule": "none"}),
        ),
        ("same_as", serde_json::Value::Null),
        ("same_as", serde_json::json!("mark_duplicate")),
        ("supports", serde_json::json!({"tool": "mark_duplicate"})),
    ] {
        let r = insert_as(&scoped, &v, a, b, rel, serde_json::json!({ KEY: value })).await;
        assert!(
            refused(&r),
            "an undeclared app-role {rel} carrying {KEY}={value} was written: {r:?}"
        );
        // No privileged arm: the superuser harness is refused as well.
        let r = insert_privileged(&pool, a, b, rel, serde_json::json!({ KEY: value })).await;
        assert!(
            refused(&r),
            "an undeclared superuser {rel} carrying {KEY}={value} was written: {r:?}"
        );
    }

    // The application repository call the edge routes make, too.
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = epigraph_db::EdgeRepository::create(
        &mut *tx,
        a,
        "claim",
        b,
        "claim",
        "same_as",
        Some(serde_json::json!({ KEY: {"tool": "forged"} })),
        None,
        None,
    )
    .await;
    assert!(
        r.as_ref()
            .is_err_and(|e| format!("{e:?}").contains("DIE01")),
        "EdgeRepository::create wrote a dedup identity edge: {r:?}"
    );
    drop(tx);

    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE properties ? $1")
        .bind(KEY)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 0, "no edge carries the dedup key");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undeclared_update_cannot_add_or_change_the_key_but_may_keep_or_drop_it(pool: PgPool) {
    let scoped = app_pool(&pool).await;
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-updater").await;
    let v = viewer(&pool, w).await;
    let a = fixture::seed_public_claim(&pool, w, "update: a").await;
    let b = fixture::seed_public_claim(&pool, w, "update: b").await;
    let dup = fixture::seed_public_claim(&pool, w, "update: the duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, w, "update: the canonical").await;

    // Adding the key to an unmarked edge: refused on the app role and on the
    // harness.
    let plain = insert_as(&scoped, &v, a, b, "same_as", serde_json::json!({}))
        .await
        .expect("fixture: an unmarked same_as");
    let add = "UPDATE edges SET properties = properties \
               || jsonb_build_object('dedup', jsonb_build_object('tool', 'forged')) \
               WHERE id = $1";
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = sqlx::query(add).bind(plain).execute(&mut *tx).await;
    assert!(refused(&r), "the app role added the key: {r:?}");
    drop(tx);
    let r = update_privileged(&pool, add, plain).await;
    assert!(refused(&r), "the harness added the key: {r:?}");
    assert_eq!(props_of(&pool, plain).await, serde_json::json!({}));

    // An act-written identity edge.
    mark(&pool, dup, canonical).await;
    let edges = identity_edges(&pool, dup).await;
    assert_eq!(edges.len(), 1, "the act wrote its identity edge: {edges:?}");
    let (edge, target, before) = edges[0].clone();
    assert_eq!(target, canonical);

    // Changing the key's value: refused, in each spelling.
    for change in [
        "UPDATE edges SET properties = jsonb_set(properties, '{dedup,tool}', '\"forged\"') \
         WHERE id = $1",
        "UPDATE edges SET properties = properties || '{\"dedup\": null}'::jsonb WHERE id = $1",
        "UPDATE edges SET properties = jsonb_build_object('dedup', '{}'::jsonb) WHERE id = $1",
    ] {
        let r = update_privileged(&pool, change, edge).await;
        assert!(refused(&r), "{change}: the key's value changed: {r:?}");
        assert_eq!(props_of(&pool, edge).await, before, "{change}");
    }

    // Keeping it: a merge of other properties, a no-op rewrite, a tenancy
    // column write.
    for keep in [
        "UPDATE edges SET properties = properties || '{\"note\": \"kept\"}'::jsonb \
         WHERE id = $1",
        "UPDATE edges SET properties = properties WHERE id = $1",
        "UPDATE edges SET visibility = visibility, owner_group_id = owner_group_id \
         WHERE id = $1",
    ] {
        let n = update_privileged(&pool, keep, edge)
            .await
            .unwrap_or_else(|e| panic!("{keep}: an update that keeps the key was refused: {e}"));
        assert_eq!(n, 1, "{keep}");
        assert_eq!(props_of(&pool, edge).await[KEY], before[KEY], "{keep}");
    }

    // Dropping it is not refused (the edge then no longer reads as a dedup).
    let n = update_privileged(
        &pool,
        "UPDATE edges SET properties = properties - 'dedup' WHERE id = $1",
        edge,
    )
    .await
    .expect("dropping the key is admitted");
    assert_eq!(n, 1);
    assert!(props_of(&pool, edge).await.get(KEY).is_none());

    // And once dropped, putting it back is an add: refused.
    let restore =
        "UPDATE edges SET properties = properties || jsonb_build_object('dedup', $2::jsonb) \
                   WHERE id = $1";
    let r = sqlx::query(restore)
        .bind(edge)
        .bind(&before[KEY])
        .execute(&pool)
        .await;
    assert!(refused(&r), "the key was put back undeclared: {r:?}");
}

/// A keyed edge written on a transaction that declares the act, as only the
/// act's writers do: the fixture of a row an UPDATE then probes.
async fn insert_declared(
    pool: &PgPool,
    src: Uuid,
    tgt: Uuid,
    rel: &str,
    props: serde_json::Value,
) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4) RETURNING id",
    )
    .bind(src)
    .bind(tgt)
    .bind(rel)
    .bind(props)
    .fetch_one(&mut *tx)
    .await
    .expect("fixture: a declared keyed edge");
    tx.commit().await.expect("commit");
    id
}

/// `(source_id, source_type, target_id, target_type, relationship, valid_to
/// IS NULL)` of an edge.
async fn shape_of(pool: &PgPool, edge: Uuid) -> (Uuid, String, Uuid, String, String, bool) {
    sqlx::query_as(
        "SELECT source_id, source_type, target_id, target_type, relationship, \
                valid_to IS NULL FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge row")
}

/// Backlog 69c78f9a's UPDATE arm: with the key kept as it is, an undeclared
/// UPDATE that re-points an identity edge, changes its relationship, or
/// un-retracts it still forges a dedup record (the index view's walk trusts
/// any in-force keyed `same_as` claim -> claim edge out of a retired claim).
#[sqlx::test(migrations = "../../migrations")]
async fn an_undeclared_update_cannot_move_or_revive_a_dedup_identity_edge(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-mover").await;
    let dup = fixture::seed_public_claim(&pool, w, "move: the duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, w, "move: the canonical").await;
    let x = fixture::seed_public_claim(&pool, w, "move: some retired claim").await;
    let y = fixture::seed_public_claim(&pool, w, "move: some other canonical").await;
    mark(&pool, dup, canonical).await;
    let (edge, _, _) = identity_edges(&pool, dup).await.remove(0);
    let before = shape_of(&pool, edge).await;
    assert_eq!(
        before,
        (
            dup,
            "claim".into(),
            canonical,
            "claim".into(),
            "same_as".into(),
            true
        ),
        "CALIBRATION: the act's identity edge"
    );

    let w_s = w.to_string();
    let x_s = x.to_string();
    let y_s = y.to_string();
    for (what, sql) in [
        (
            "re-point the source",
            format!("UPDATE edges SET source_id = '{x_s}' WHERE id = $1"),
        ),
        (
            "re-point the target",
            format!("UPDATE edges SET target_id = '{y_s}' WHERE id = $1"),
        ),
        (
            "re-point both ends",
            format!("UPDATE edges SET source_id = '{x_s}', target_id = '{y_s}' WHERE id = $1"),
        ),
        (
            "change an endpoint's type",
            format!("UPDATE edges SET source_type = 'agent', source_id = '{w_s}' WHERE id = $1"),
        ),
        (
            "change the relationship",
            "UPDATE edges SET relationship = 'supports' WHERE id = $1".to_string(),
        ),
    ] {
        let r = update_privileged(&pool, &sql, edge).await;
        assert!(refused(&r), "an undeclared UPDATE could {what}: {r:?}");
        assert_eq!(shape_of(&pool, edge).await, before, "{what}");
    }

    // The flag is the gate, not the shape: the same re-point on a transaction
    // that declares the act is written (and put back the same way).
    for target in [y, canonical] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
            .bind(SETTING)
            .execute(&mut *tx)
            .await
            .expect("declare");
        sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
            .bind(edge)
            .bind(target)
            .execute(&mut *tx)
            .await
            .expect("a declared re-point is written");
        tx.commit().await.expect("commit");
        assert_eq!(shape_of(&pool, edge).await.2, target);
    }

    // Revival: the un-mark retracts the identity edge (admitted: an UPDATE
    // that keeps the key and only retracts), and no undeclared UPDATE may
    // bring it back into force.
    let bypass = fixture::bypass(&pool).await.1;
    let mut conn = pool.acquire().await.expect("conn");
    ClaimRepository::unmark_duplicate_act_conn(&mut conn, &bypass, ClaimId::from_uuid(dup))
        .await
        .expect("the un-mark retracts the identity edge");
    drop(conn);
    let retracted = shape_of(&pool, edge).await;
    assert!(!retracted.5, "CALIBRATION: the un-mark retracted it");
    for (what, sql) in [
        (
            "un-retract it (valid_to = NULL)",
            "UPDATE edges SET valid_to = NULL WHERE id = $1",
        ),
        (
            "move its retraction into the future",
            "UPDATE edges SET valid_to = now() + interval '1 day' WHERE id = $1",
        ),
    ] {
        let r = update_privileged(&pool, sql, edge).await;
        assert!(refused(&r), "an undeclared UPDATE could {what}: {r:?}");
        assert_eq!(shape_of(&pool, edge).await, retracted, "{what}");
    }
    // A retracted record that is neither moved nor revived may still be
    // written (a merge of other properties).
    update_privileged(
        &pool,
        "UPDATE edges SET properties = properties || '{\"note\": 1}'::jsonb WHERE id = $1",
        edge,
    )
    .await
    .expect("a property merge on a retracted record is admitted");

    // A keyed row of another relationship (a pre-guard forgery, seeded here
    // declared): turning it INTO `same_as` makes a record, refused; moving it
    // as it is reads as no record and is admitted (the repair's re-points
    // move such rows; see the next test).
    let forged = insert_declared(
        &pool,
        x,
        y,
        "supports",
        serde_json::json!({ KEY: {"tool": "forged"} }),
    )
    .await;
    let r = update_privileged(
        &pool,
        "UPDATE edges SET relationship = 'same_as' WHERE id = $1",
        forged,
    )
    .await;
    assert!(
        refused(&r),
        "a keyed supports row was turned into same_as: {r:?}"
    );
    assert_eq!(shape_of(&pool, forged).await.4, "supports");
    update_privileged(
        &pool,
        &format!("UPDATE edges SET target_id = '{}' WHERE id = $1", canonical),
        forged,
    )
    .await
    .expect("a keyed non-same_as row may be re-pointed");
}

/// The move arm is `same_as`'s only. The dedup repair re-points every
/// in-force edge onto the canonical except the keyed `same_as` ones, so a
/// keyed row of another relationship touching the duplicate is moved by it:
/// were that refused, no mark of a claim such a row touches could commit.
#[sqlx::test(migrations = "../../migrations")]
async fn the_repair_re_points_a_keyed_edge_of_another_relationship(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-repair").await;
    let dup = fixture::seed_public_claim(&pool, w, "repair: the duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, w, "repair: the canonical").await;
    let x = fixture::seed_public_claim(&pool, w, "repair: a supporter").await;
    let forged = insert_declared(
        &pool,
        x,
        dup,
        "supports",
        serde_json::json!({ KEY: {"tool": "forged"} }),
    )
    .await;

    mark(&pool, dup, canonical).await;
    let (src, _, tgt, _, rel, live) = shape_of(&pool, forged).await;
    assert_eq!(
        (src, tgt, rel.as_str(), live),
        (x, canonical, "supports", true),
        "the repair re-pointed the keyed supports row onto the canonical"
    );
    assert_eq!(identity_edges(&pool, dup).await.len(), 1, "the act wrote");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_dedup_act_still_writes_its_identity_edge_unsigned_and_signed(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-marker").await;

    // Unsigned, through the pool-level act.
    let dup = fixture::seed_public_claim(&pool, w, "act: the duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, w, "act: the canonical").await;
    mark(&pool, dup, canonical).await;
    let edges = identity_edges(&pool, dup).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0].1, canonical);
    assert!(edges[0].2[KEY].is_object(), "{:?}", edges[0].2);

    // Signed at INSERT (a different INSERT path), on a caller's transaction.
    let signer = AgentSigner::from_bytes(&[0x69; 32]).expect("signer");
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(w)
        .bind(signer.public_key().as_slice())
        .execute(&pool)
        .await
        .expect("register the signer's key");
    let dup2 = fixture::seed_public_claim(&pool, w, "signed act: the duplicate").await;
    let canonical2 = fixture::seed_public_claim(&pool, w, "signed act: the canonical").await;
    let mut tx = pool.begin().await.expect("begin");
    let epigraph_db::MarkedDuplicate {
        identity_edge: edge,
        ..
    } = ClaimRepository::mark_duplicate_act_attributed_conn(
        &mut tx,
        Some(EdgeSigningKey {
            signer: &signer,
            signer_id: w,
        }),
        ClaimId::from_uuid(dup2),
        ClaimId::from_uuid(canonical2),
        &DuplicateProvenance::unattributed(),
    )
    .await
    .expect("the signed dedup act writes");
    // The declaration ended with the act's own INSERT: a raw keyed INSERT
    // later in the SAME transaction is refused.
    let setting: Option<String> = sqlx::query_scalar("SELECT pg_catalog.current_setting($1, true)")
        .bind(SETTING)
        .fetch_one(&mut *tx)
        .await
        .expect("read the setting");
    assert_ne!(
        setting.as_deref(),
        Some("on"),
        "the act left its declaration on"
    );
    let r = sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) VALUES ($1, 'claim', $2, 'claim', 'same_as', $3)",
    )
    .bind(canonical2)
    .bind(dup2)
    .bind(serde_json::json!({ KEY: {"tool": "piggyback"} }))
    .execute(&mut *tx)
    .await;
    assert!(
        refused(&r),
        "a keyed INSERT after the act, in its transaction, was written: {r:?}"
    );
    drop(tx);
    // The refusal aborted the transaction: nothing of it landed. Again,
    // committed, to check the stored signed row.
    assert!(identity_edges(&pool, dup2).await.is_empty());
    let mut tx = pool.begin().await.expect("begin");
    let epigraph_db::MarkedDuplicate {
        identity_edge: edge2,
        ..
    } = ClaimRepository::mark_duplicate_act_attributed_conn(
        &mut tx,
        Some(EdgeSigningKey {
            signer: &signer,
            signer_id: w,
        }),
        ClaimId::from_uuid(dup2),
        ClaimId::from_uuid(canonical2),
        &DuplicateProvenance::unattributed(),
    )
    .await
    .expect("the signed dedup act writes");
    tx.commit().await.expect("commit");
    assert_ne!(edge, edge2);
    let (signer_id, signed): (Option<Uuid>, bool) =
        sqlx::query_as("SELECT signer_id, signature IS NOT NULL FROM edges WHERE id = $1")
            .bind(edge2)
            .fetch_one(&pool)
            .await
            .expect("the signed identity edge");
    assert_eq!(signer_id, Some(w));
    assert!(signed);
    assert!(props_of(&pool, edge2).await[KEY].is_object());
}

#[sqlx::test(migrations = "../../migrations")]
async fn un_mark_and_a_re_mark_still_work(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-unmark").await;
    let dup = fixture::seed_public_claim(&pool, w, "unmark: the duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, w, "unmark: the canonical").await;
    mark(&pool, dup, canonical).await;
    let first = identity_edges(&pool, dup).await;
    assert_eq!(first.len(), 1);

    let bypass = fixture::bypass(&pool).await.1;
    let mut conn = pool.acquire().await.expect("conn");
    let unmarked =
        ClaimRepository::unmark_duplicate_act_conn(&mut conn, &bypass, ClaimId::from_uuid(dup))
            .await
            .expect("the un-mark retracts the identity edge");
    drop(conn);
    assert_eq!(unmarked.identity_edge, first[0].0);
    assert!(identity_edges(&pool, dup).await.is_empty(), "retracted");
    let retracted = props_of(&pool, first[0].0).await;
    assert_eq!(retracted[KEY], first[0].2[KEY], "the record keeps its key");

    mark(&pool, dup, canonical).await;
    let again = identity_edges(&pool, dup).await;
    assert_eq!(again.len(), 1, "the re-mark wrote a new identity edge");
    assert_ne!(again[0].0, first[0].0);
}

/// A re-tenant of a marked pair's claim fires `claims_propagate_tenancy`,
/// whose UPDATE re-owns the identity edge. It keeps the key, so the guard
/// must let it through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_tenancy_re_meet_of_an_existing_identity_edge_passes(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-tenancy").await;
    let (_g_agent, g) = fixture::seed_agent_with_group(&pool, "die-group-g").await;
    let dup = fixture::seed_public_claim(&pool, w, "tenancy: the duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, w, "tenancy: the canonical").await;
    mark(&pool, dup, canonical).await;
    let (edge, _, before) = identity_edges(&pool, dup).await.remove(0);
    let tuple = |pool: PgPool| async move {
        sqlx::query_as::<_, (Uuid, String)>(
            "SELECT owner_group_id, visibility::text FROM edges WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("edge tuple")
    };
    let (_, vis_before) = tuple(pool.clone()).await;
    assert_eq!(vis_before, "public", "CALIBRATION: a public pair's edge");

    let mut tx = pool.begin().await.expect("begin");
    let moved = PrivatizationRepository::restrict_claims_conn(&mut tx, &[canonical], g)
        .await
        .expect("the re-tenant (and its propagation onto the identity edge) is admitted");
    assert_eq!(moved, vec![canonical]);
    tx.commit().await.expect("commit");

    assert_eq!(
        tuple(pool.clone()).await,
        (g, "group".to_string()),
        "CALIBRATION: the propagation re-owned the identity edge, so the guard saw an UPDATE"
    );
    assert_eq!(props_of(&pool, edge).await, before, "the key is untouched");
}

/// Migration 369's legacy-mark backfill writer declares the act too.
#[sqlx::test(migrations = "../../migrations")]
async fn the_legacy_backfill_still_writes_its_identity_edge(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "die-legacy").await;
    let canonical = fixture::seed_public_claim(&pool, a, "legacy: the canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "legacy: the duplicate").await;
    // The legacy script's own retirement (as legacy_dedup_identity_backfill.rs).
    sqlx::query(
        "UPDATE claims \
            SET supersedes = $1, is_current = false, embedding = NULL, embedding_3072 = NULL, \
                updated_at = NOW(), \
                labels = array_append(COALESCE(labels, ARRAY[]::text[]), 'deduped'), \
                properties = COALESCE(properties, '{}'::jsonb) \
                           || jsonb_build_object('deduped_into', $1::text, \
                                                 'deduped_by', 'fuzzy_dedup_claims', \
                                                 'deduped_at', '2026-09-14 08:15:02+00') \
          WHERE id = $2",
    )
    .bind(canonical)
    .bind(dup)
    .execute(&pool)
    .await
    .expect("legacy mark");

    let mut conn = pool.acquire().await.expect("acquire");
    let report = ClaimRepository::backfill_legacy_dedup_identity_edges_conn(&mut conn, true)
        .await
        .expect("the backfill writes");
    // The declaration ended with the backfill's own INSERT.
    let setting: Option<String> = sqlx::query_scalar("SELECT pg_catalog.current_setting($1, true)")
        .bind(SETTING)
        .fetch_one(&mut *conn)
        .await
        .expect("read the setting");
    assert_ne!(setting.as_deref(), Some("on"));
    drop(conn);
    assert_eq!(report.inserted, 1, "{report:?}");
    let edges = identity_edges(&pool, dup).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0].1, canonical);
    assert_eq!(edges[0].2[KEY]["run_tag"], "legacy_identity_backfill");
}

/// The 369 undo runbook takes the guard out: a keyed INSERT is written again.
#[sqlx::test(migrations = "../../migrations")]
async fn the_369_undo_removes_the_guard(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "die-undo").await;
    let a = fixture::seed_public_claim(&pool, w, "undo: a").await;
    let b = fixture::seed_public_claim(&pool, w, "undo: b").await;
    let r = insert_privileged(&pool, a, b, "same_as", serde_json::json!({ KEY: {} })).await;
    assert!(refused(&r), "CALIBRATION: the guard is installed: {r:?}");

    sqlx::raw_sql(include_str!("../../../docs/runbooks/369-undo.sql"))
        .execute(&pool)
        .await
        .expect("the undo runs");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger WHERE tgname = 'edges_dedup_identity_guard'",
    )
    .fetch_one(&pool)
    .await
    .expect("trigger count");
    assert_eq!(n, 0);
    insert_privileged(&pool, a, b, "same_as", serde_json::json!({ KEY: {} }))
        .await
        .expect("after the undo a keyed INSERT is written");
    // Twice: the undo is idempotent.
    sqlx::raw_sql(include_str!("../../../docs/runbooks/369-undo.sql"))
        .execute(&pool)
        .await
        .expect("the undo runs again");
}
