//! The reserved edge property keys other than `dedup` (369) and
//! `ingest_written` (198/208), and the `edges` guard that makes each its
//! owning act's alone (backlog 9fbd69f7, migration 399).
//!
//! # What is under test
//!
//! Every application surface refuses a caller body carrying a key of
//! `epigraph_db::RESERVED_EDGE_PROPERTIES`; before 399 nothing in the database
//! refused `supersede_act`, `ingested_by`, `created_claim`, `ingest_authors`
//! or `replaces_author`, so any writer that skipped that check could forge a
//! supersession's act edge, an ingest record or an ingest authorship. 399's
//! guard refuses a WRITTEN key (an INSERT carrying it, an UPDATE adding it or
//! changing its value) unless the transaction declared the key's owning act
//! (the act's own edge is named beside it; like 369, the shape is not
//! judged):
//!
//! * `supersede_act`: `epigraph.supersede_act_edge`, `agent -AUTHORED-> claim`
//!   (REK01); an undeclared UPDATE that moves an act edge is refused too;
//! * `created_claim`, `ingest_authors`, `ingested_by`:
//!   `epigraph.ingest_record_edge`, `paper -ingested_claim-> claim` (REK02);
//! * `ingested_by`, `replaces_author`: `epigraph.ingest_authorship_edge`,
//!   `agent -authored-> paper` (REK03).
//!
//! Each refusal holds on the application role AND on the superuser harness
//! (no privileged arm). An UPDATE that keeps a key's value on a row it does
//! not move, or drops the key, passes. The owning acts (the supersede act on
//! both of its paths, the ingest record's writer, the ingest's authorship
//! writer) still write, and their declaration does not outlive their INSERT.
//!
//! The SQL here spells the keys and settings literally, so this file pins the
//! strings the writers share (checked against the crate below).
//!
//! All names are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::pool::{ScopedPool, SessionGucMode};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimIngestRepository, ClaimRepository, SupersedeActor, SupersedeTool};
use sqlx::PgPool;
use uuid::Uuid;

const SUPERSEDE_SETTING: &str = "epigraph.supersede_act_edge";
const RECORD_SETTING: &str = "epigraph.ingest_record_edge";
const AUTHORSHIP_SETTING: &str = "epigraph.ingest_authorship_edge";

/// Each key, the code an undeclared write of it on an off-shape row is
/// refused with, and a value to write.
fn keys() -> [(&'static str, &'static str, serde_json::Value); 5] {
    [
        (
            "supersede_act",
            "REK01",
            serde_json::json!("supersede_claim"),
        ),
        ("created_claim", "REK02", serde_json::json!(true)),
        ("ingest_authors", "REK02", serde_json::json!([])),
        (
            "ingested_by",
            "REK02",
            serde_json::json!(Uuid::nil().to_string()),
        ),
        (
            "replaces_author",
            "REK03",
            serde_json::json!(Uuid::nil().to_string()),
        ),
    ]
}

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

async fn paper(pool: &PgPool, doi: &str) -> Uuid {
    sqlx::query_scalar("INSERT INTO papers (doi, title) VALUES ($1, $1) RETURNING id")
        .bind(doi)
        .fetch_one(pool)
        .await
        .expect("paper")
}

fn refused_with(r: &Result<impl std::fmt::Debug, sqlx::Error>, code: &str) -> bool {
    matches!(r, Err(sqlx::Error::Database(d))
        if d.message().starts_with(&format!("{code}: ")) && d.code().as_deref() == Some("42501"))
}

/// One INSERT on the harness (superuser) pool, in a transaction that declares
/// `setting` first when given. Committed on success.
async fn insert_privileged(
    pool: &PgPool,
    setting: Option<&str>,
    src: (Uuid, &str),
    tgt: (Uuid, &str),
    rel: &str,
    props: serde_json::Value,
) -> Result<Uuid, sqlx::Error> {
    let mut tx = pool.begin().await.expect("begin");
    if let Some(s) = setting {
        sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
            .bind(s)
            .execute(&mut *tx)
            .await
            .expect("declare");
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(rel)
    .bind(props)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await.expect("commit");
    Ok(id)
}

/// One claim -> claim INSERT on an `epigraph_app` transaction stamped as the
/// viewer, declaring `setting` first when given. Committed on success.
async fn insert_as(
    scoped: &ScopedPool,
    v: &Viewer,
    setting: Option<&str>,
    src: Uuid,
    tgt: Uuid,
    props: serde_json::Value,
) -> Result<Uuid, sqlx::Error> {
    let mut tx = scoped.begin_as(v).await.expect("stamped tx");
    if let Some(s) = setting {
        sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
            .bind(s)
            .execute(&mut *tx)
            .await
            .expect("declare");
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', $3) RETURNING id",
    )
    .bind(src)
    .bind(tgt)
    .bind(props)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await.expect("commit");
    Ok(id)
}

/// One UPDATE of `edge` (bound as `$1`) on an `epigraph_app` transaction
/// stamped as the viewer, declaring nothing. Committed on success.
async fn update_as(
    scoped: &ScopedPool,
    v: &Viewer,
    sql: &str,
    edge: Uuid,
) -> Result<u64, sqlx::Error> {
    let mut tx = scoped.begin_as(v).await.expect("stamped tx");
    let n = sqlx::query(sql)
        .bind(edge)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await.expect("commit");
    Ok(n)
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

async fn count_with_key(pool: &PgPool, key: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE properties ? $1")
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// The fixture world: an agent with a group, three public claims, a paper.
struct World {
    agent: Uuid,
    a: Uuid,
    b: Uuid,
    c: Uuid,
    paper: Uuid,
}

async fn world(pool: &PgPool, label: &str) -> World {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    World {
        agent,
        a: fixture::seed_public_claim(pool, agent, &format!("{label}: a")).await,
        b: fixture::seed_public_claim(pool, agent, &format!("{label}: b")).await,
        c: fixture::seed_public_claim(pool, agent, &format!("{label}: c")).await,
        paper: paper(pool, &format!("10.9999/{label}")).await,
    }
}

/// The owning act's `(setting, source, target, relationship)` for `key`: the
/// shape its declared write has.
fn owning_shape(
    w: &World,
    key: &str,
) -> (
    &'static str,
    (Uuid, &'static str),
    (Uuid, &'static str),
    &'static str,
) {
    match key {
        "supersede_act" => (
            SUPERSEDE_SETTING,
            (w.agent, "agent"),
            (w.a, "claim"),
            "AUTHORED",
        ),
        "replaces_author" => (
            AUTHORSHIP_SETTING,
            (w.agent, "agent"),
            (w.paper, "paper"),
            "authored",
        ),
        _ => (
            RECORD_SETTING,
            (w.paper, "paper"),
            (w.a, "claim"),
            "ingested_claim",
        ),
    }
}

/// The settings that do NOT admit `key`: every one but its owning act's (an
/// `ingested_by` is admitted under the record's and the authorship's).
fn others(key: &str) -> Vec<&'static str> {
    let admits: &[&str] = match key {
        "supersede_act" => &[SUPERSEDE_SETTING],
        "ingested_by" => &[RECORD_SETTING, AUTHORSHIP_SETTING],
        "replaces_author" => &[AUTHORSHIP_SETTING],
        _ => &[RECORD_SETTING],
    };
    [SUPERSEDE_SETTING, RECORD_SETTING, AUTHORSHIP_SETTING]
        .into_iter()
        .filter(|s| !admits.contains(s))
        .collect()
}

#[test]
fn the_strings_here_are_the_crates() {
    assert_eq!(epigraph_db::SUPERSEDE_ACT_SETTING, SUPERSEDE_SETTING);
    assert_eq!(epigraph_db::INGEST_RECORD_SETTING, RECORD_SETTING);
    assert_eq!(epigraph_db::INGEST_AUTHORSHIP_SETTING, AUTHORSHIP_SETTING);
    assert_eq!(epigraph_db::SUPERSEDE_ACT_PROPERTY, "supersede_act");
    assert_eq!(epigraph_db::INGESTED_BY_PROPERTY, "ingested_by");
    assert_eq!(epigraph_db::AUTHORED_INGESTED_BY_KEY, "ingested_by");
    assert_eq!(epigraph_db::CREATED_CLAIM_PROPERTY, "created_claim");
    assert_eq!(epigraph_db::INGEST_AUTHORS_PROPERTY, "ingest_authors");
    assert_eq!(epigraph_db::AUTHORED_REPLACES_KEY, "replaces_author");
    assert_eq!(epigraph_db::INGEST_RECORD_RELATIONSHIP, "ingested_claim");
    // Every reserved key is guarded in the database: these five by 399, the
    // other two by 369 and 198.
    let mut guarded: Vec<&str> = keys().iter().map(|k| k.0).collect();
    guarded.extend(["dedup", "ingest_written"]);
    for k in epigraph_db::RESERVED_EDGE_PROPERTIES {
        assert!(guarded.contains(k), "{k} has no database guard");
    }
    // The move arm's act-tool list is the crate's.
    let sql = include_str!("../../../migrations/399_edges_reserved_act_keys_guard.sql");
    let tools = epigraph_db::SUPERSEDE_ACT_TOOLS
        .iter()
        .map(|t| format!("'{t}'"))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        sql.contains(&format!(
            "(OLD.properties ->> 'supersede_act') IN ({tools})"
        )),
        "399's move arm names exactly SUPERSEDE_ACT_TOOLS ({tools})"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_undeclared_insert_can_carry_a_reserved_act_key(pool: PgPool) {
    let scoped = app_pool(&pool).await;
    let w = world(&pool, "rek-insert").await;
    let v = viewer(&pool, w.agent).await;

    // CALIBRATION: the same rows without the keys are writable by each
    // session, so a refusal below is the guard's.
    insert_as(&scoped, &v, None, w.a, w.b, serde_json::json!({"note": 1}))
        .await
        .expect("CALIBRATION: an unkeyed claim edge is writable on the app role");
    for key in keys().map(|k| k.0) {
        let (_, src, tgt, rel) = owning_shape(&w, key);
        insert_privileged(&pool, None, src, tgt, rel, serde_json::json!({"note": 1}))
            .await
            .unwrap_or_else(|e| panic!("CALIBRATION: an unkeyed {rel} is writable: {e}"));
    }

    for (key, code, value) in keys() {
        // App role, undeclared: refused, whatever the value (JSON null too).
        for val in [value.clone(), serde_json::Value::Null] {
            let r = insert_as(&scoped, &v, None, w.a, w.b, serde_json::json!({ key: val })).await;
            assert!(
                refused_with(&r, code),
                "an undeclared app-role edge carrying {key}={val} was written: {r:?}"
            );
        }
        // App role, declaring only ANOTHER act: refused.
        let (setting, src, tgt, rel) = owning_shape(&w, key);
        for other in others(key) {
            let r = insert_as(
                &scoped,
                &v,
                Some(other),
                w.a,
                w.b,
                serde_json::json!({ key: value }),
            )
            .await;
            assert!(
                refused_with(&r, code),
                "an app-role edge carrying {key} under {other} was written: {r:?}"
            );
        }
        // Superuser, undeclared, on the owning act's own shape: refused (no
        // privileged arm).
        let r = insert_privileged(
            &pool,
            None,
            src,
            tgt,
            rel,
            serde_json::json!({ key: value }),
        )
        .await;
        assert!(
            refused_with(&r, code),
            "an undeclared superuser {rel} carrying {key} was written: {r:?}"
        );
        // Superuser, declaring only ANOTHER act: refused.
        for other in others(key) {
            let r = insert_privileged(
                &pool,
                Some(other),
                src,
                tgt,
                rel,
                serde_json::json!({ key: value }),
            )
            .await;
            assert!(
                refused_with(&r, code),
                "a {rel} carrying {key} under {other} was written: {r:?}"
            );
        }
        // The owning act's own setting is the gate (not the role, not the
        // shape): the app role's claim edge is written under it.
        insert_as(
            &scoped,
            &v,
            Some(setting),
            w.a,
            w.c,
            serde_json::json!({ key: value }),
        )
        .await
        .unwrap_or_else(|e| panic!("an app-role edge carrying {key} under {setting}: {e}"));
    }

    // The application repository call the edge routes make, too.
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = epigraph_db::EdgeRepository::create(
        &mut *tx,
        w.b,
        "claim",
        w.c,
        "claim",
        "supports",
        Some(serde_json::json!({"supersede_act": "supersede_claim"})),
        None,
        None,
    )
    .await;
    assert!(
        r.as_ref()
            .is_err_and(|e| format!("{e:?}").contains("REK01")),
        "EdgeRepository::create wrote a supersede_act key: {r:?}"
    );
    drop(tx);

    // Nothing but the one declared row per key was written.
    for key in keys().map(|k| k.0) {
        assert_eq!(count_with_key(&pool, key).await, 1, "edges carrying {key}");
    }

    // The flag is the gate, not the role: each key on its owning act's shape
    // under its owning act's declaration is written on the harness.
    for (key, _, value) in keys() {
        let (setting, src, tgt, rel) = owning_shape(&w, key);
        insert_privileged(
            &pool,
            Some(setting),
            src,
            tgt,
            rel,
            serde_json::json!({ key: value }),
        )
        .await
        .unwrap_or_else(|e| panic!("a declared {rel} carrying {key} was refused: {e}"));
    }
    // An authorship's `ingested_by` undeclared, or under the supersede act's
    // setting only, is refused as the authorship's key (REK03), not the
    // record's: 399's per-shape branch for `ingested_by`.
    for setting in [None, Some(SUPERSEDE_SETTING)] {
        let r = insert_privileged(
            &pool,
            setting,
            (w.agent, "agent"),
            (w.paper, "paper"),
            "authored",
            serde_json::json!({"ingested_by": w.agent.to_string()}),
        )
        .await;
        assert!(
            refused_with(&r, "REK03"),
            "an authorship carrying ingested_by under {setting:?}: {r:?}"
        );
    }
    // And an authorship's `ingested_by` under the authorship declaration.
    insert_privileged(
        &pool,
        Some(AUTHORSHIP_SETTING),
        (w.agent, "agent"),
        (w.paper, "paper"),
        "authored",
        serde_json::json!({"ingested_by": w.agent.to_string(), "pending_countersign": true}),
    )
    .await
    .expect("a declared pending authorship is written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undeclared_update_cannot_add_or_change_a_key_but_may_keep_or_drop_it(pool: PgPool) {
    let scoped = app_pool(&pool).await;
    let w = world(&pool, "rek-update").await;
    let v = viewer(&pool, w.agent).await;

    for (key, code, value) in keys() {
        // Adding the key to an unkeyed edge: refused on the app role (its own
        // claim edge) and on the harness.
        let plain = insert_as(&scoped, &v, None, w.a, w.b, serde_json::json!({}))
            .await
            .expect("fixture: an unkeyed claim edge");
        let add = format!(
            "UPDATE edges SET properties = properties || jsonb_build_object('{key}', \
             '{value}'::jsonb) WHERE id = $1"
        );
        let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
        let r = sqlx::query(&add).bind(plain).execute(&mut *tx).await;
        assert!(refused_with(&r, code), "the app role added {key}: {r:?}");
        drop(tx);
        let r = update_privileged(&pool, &add, plain).await;
        assert!(refused_with(&r, code), "the harness added {key}: {r:?}");
        assert_eq!(props_of(&pool, plain).await, serde_json::json!({}));

        // A declared row of the owning act's shape.
        let (setting, src, tgt, rel) = owning_shape(&w, key);
        let edge = insert_privileged(
            &pool,
            Some(setting),
            src,
            tgt,
            rel,
            serde_json::json!({ key: value }),
        )
        .await
        .expect("fixture: a declared keyed edge");
        let before = props_of(&pool, edge).await;

        // Changing the key's value: refused, in each spelling.
        for change in [
            format!(
                "UPDATE edges SET properties = properties || '{{\"{key}\": \"forged\"}}'::jsonb \
                 WHERE id = $1"
            ),
            format!("UPDATE edges SET properties = properties || '{{\"{key}\": null}}'::jsonb WHERE id = $1"),
            format!("UPDATE edges SET properties = jsonb_build_object('{key}', 'x') WHERE id = $1"),
        ] {
            let r = update_privileged(&pool, &change, edge).await;
            assert!(refused_with(&r, code), "{change}: {key}'s value changed: {r:?}");
            assert_eq!(props_of(&pool, edge).await, before, "{change}");
        }

        // Keeping it: a merge of other properties, a no-op rewrite, a tenancy
        // column write, a retraction.
        for keep in [
            "UPDATE edges SET properties = properties || '{\"note\": \"kept\"}'::jsonb \
             WHERE id = $1",
            "UPDATE edges SET properties = properties WHERE id = $1",
            "UPDATE edges SET visibility = visibility, owner_group_id = owner_group_id \
             WHERE id = $1",
            "UPDATE edges SET labels = labels || ARRAY['kept'] WHERE id = $1",
        ] {
            let n = update_privileged(&pool, keep, edge)
                .await
                .unwrap_or_else(|e| panic!("{keep}: an update that keeps {key} was refused: {e}"));
            assert_eq!(n, 1, "{keep}");
            assert_eq!(props_of(&pool, edge).await[key], before[key], "{keep}");
        }

        // Dropping it is not refused (the edge then no longer carries the
        // record), and putting it back is an add: refused.
        let n = update_privileged(
            &pool,
            &format!("UPDATE edges SET properties = properties - '{key}' WHERE id = $1"),
            edge,
        )
        .await
        .unwrap_or_else(|e| panic!("dropping {key} was refused: {e}"));
        assert_eq!(n, 1);
        assert!(props_of(&pool, edge).await.get(key).is_none());
        let r = sqlx::query(
            "UPDATE edges SET properties = properties || jsonb_build_object($2::text, $3::jsonb) \
             WHERE id = $1",
        )
        .bind(edge)
        .bind(key)
        .bind(&before[key])
        .execute(&pool)
        .await;
        assert!(
            refused_with(&r, code),
            "{key} was put back undeclared: {r:?}"
        );
    }

    // A retraction of a declared act edge keeps the key and passes.
    let act = insert_privileged(
        &pool,
        Some(SUPERSEDE_SETTING),
        (w.agent, "agent"),
        (w.c, "claim"),
        "AUTHORED",
        serde_json::json!({"supersede_act": "supersede_claim"}),
    )
    .await
    .expect("fixture: a declared act edge");
    update_privileged(
        &pool,
        "UPDATE edges SET valid_to = now() WHERE id = $1",
        act,
    )
    .await
    .expect("retracting an act edge is admitted");
}

/// `(source_id, source_type, target_id, target_type, relationship)` of an
/// edge.
async fn shape_of(pool: &PgPool, edge: Uuid) -> (Uuid, String, Uuid, String, String) {
    sqlx::query_as(
        "SELECT source_id, source_type, target_id, target_type, relationship \
           FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge row")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undeclared_update_cannot_move_a_supersessions_act_edge(pool: PgPool) {
    let scoped = app_pool(&pool).await;
    let w = world(&pool, "rek-move").await;
    let v = viewer(&pool, w.agent).await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "rek-move-other").await;

    // The app role: its own act-marked edge (declared; like 369 the shape is
    // not judged) is not moved by an undeclared UPDATE.
    let to_c = format!("UPDATE edges SET target_id = '{}' WHERE id = $1", w.c);
    let plain = insert_as(&scoped, &v, None, w.a, w.b, serde_json::json!({}))
        .await
        .expect("fixture: an unkeyed claim edge");
    assert_eq!(
        update_as(&scoped, &v, &to_c, plain)
            .await
            .expect("CALIBRATION: the app role moves its own unkeyed edge"),
        1,
        "CALIBRATION: the app role's UPDATE reaches its own edge"
    );
    let marked = insert_as(
        &scoped,
        &v,
        Some(SUPERSEDE_SETTING),
        w.a,
        w.b,
        serde_json::json!({"supersede_act": "supersede_claim"}),
    )
    .await
    .expect("fixture: a declared act-marked edge on the app role");
    let before = shape_of(&pool, marked).await;
    let r = update_as(&scoped, &v, &to_c, marked).await;
    assert!(
        refused_with(&r, "REK01"),
        "an undeclared app-role UPDATE moved an act-marked edge: {r:?}"
    );
    assert_eq!(shape_of(&pool, marked).await, before);

    // The act's own edge, written by the act.
    let mut tx = pool.begin().await.expect("begin");
    let (new, _) = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(w.a),
        "rek-move: the successor",
        TruthValue::clamped(0.5),
        "rek-move",
        SupersedeActor::new(w.agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("the supersede act writes");
    tx.commit().await.expect("commit");
    let edge: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE target_id = $1 AND relationship = 'AUTHORED' \
            AND properties ? 'supersede_act'",
    )
    .bind(new)
    .fetch_one(&pool)
    .await
    .expect("the act edge");
    let before = shape_of(&pool, edge).await;

    let (b_s, o_s) = (w.b.to_string(), other.to_string());
    for (what, sql) in [
        (
            "re-point the target",
            format!("UPDATE edges SET target_id = '{b_s}' WHERE id = $1"),
        ),
        (
            "re-source it",
            format!("UPDATE edges SET source_id = '{o_s}' WHERE id = $1"),
        ),
        (
            "change the relationship",
            "UPDATE edges SET relationship = 'supports' WHERE id = $1".to_string(),
        ),
    ] {
        let r = update_privileged(&pool, &sql, edge).await;
        assert!(
            refused_with(&r, "REK01"),
            "an undeclared UPDATE could {what}: {r:?}"
        );
        assert_eq!(shape_of(&pool, edge).await, before, "{what}");
    }

    // A keyed row whose value names no supersede path (a pre-guard forgery)
    // is no act edge: the re-point cascades move it, so the guard must not
    // refuse its move.
    let forged = insert_privileged(
        &pool,
        Some(SUPERSEDE_SETTING),
        (w.agent, "agent"),
        (w.b, "claim"),
        "AUTHORED",
        serde_json::json!({"supersede_act": "forged"}),
    )
    .await
    .expect("fixture: a keyed row naming no supersede path");
    update_privileged(
        &pool,
        &format!("UPDATE edges SET target_id = '{}' WHERE id = $1", w.c),
        forged,
    )
    .await
    .expect("a non-act keyed row moves");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_owning_acts_still_write_and_their_declaration_ends_with_them(pool: PgPool) {
    let w = world(&pool, "rek-acts").await;

    // The supersede act, on both of its paths.
    for (tool, old) in [
        (SupersedeTool::SupersedeClaim, w.a),
        (SupersedeTool::CustodialSupersede, w.b),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        let (new, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            &format!("rek-acts: the successor by {}", tool.as_str()),
            TruthValue::clamped(0.5),
            "rek-acts",
            SupersedeActor::new(w.agent, tool),
        )
        .await
        .unwrap_or_else(|e| panic!("the {} act was refused: {e}", tool.as_str()));
        // The declaration ended with the act's INSERT: a later write of the
        // same transaction carrying the key is refused.
        let setting: Option<String> = sqlx::query_scalar("SELECT current_setting($1, true)")
            .bind(SUPERSEDE_SETTING)
            .fetch_one(&mut *tx)
            .await
            .expect("setting");
        assert_ne!(setting.as_deref(), Some("on"), "{}", tool.as_str());
        let mut sp = sqlx::Acquire::begin(&mut *tx).await.expect("savepoint");
        let r: Result<Uuid, _> = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', $3) RETURNING id",
        )
        .bind(w.agent)
        .bind(w.c)
        .bind(serde_json::json!({"supersede_act": tool.as_str()}))
        .fetch_one(&mut *sp)
        .await;
        assert!(refused_with(&r, "REK01"), "after the act: {r:?}");
        drop(sp);
        tx.commit().await.expect("commit");
        let act: serde_json::Value = sqlx::query_scalar(
            "SELECT properties FROM edges WHERE target_id = $1 AND relationship = 'AUTHORED' \
                AND source_id = $2",
        )
        .bind(new)
        .bind(w.agent)
        .fetch_one(&pool)
        .await
        .expect("the act edge");
        assert_eq!(act["supersede_act"], tool.as_str());
    }

    // The ingest record's writer, inside a caller's transaction (as the
    // document walk calls it): its declaration ends with its INSERT, so a
    // later write of the same transaction carrying a record key is refused.
    let mut tx = pool.begin().await.expect("begin");
    assert!(
        ClaimIngestRepository::record_signed_conn(
            &mut tx,
            None,
            w.paper,
            w.c,
            w.agent,
            true,
            &[w.agent],
            "ingest_document",
            "rek-pipeline",
        )
        .await
        .expect("the ingest record writes"),
        "a record was written"
    );
    let setting: Option<String> = sqlx::query_scalar("SELECT current_setting($1, true)")
        .bind(RECORD_SETTING)
        .fetch_one(&mut *tx)
        .await
        .expect("setting");
    assert_ne!(
        setting.as_deref(),
        Some("on"),
        "{RECORD_SETTING} outlived the record's writer"
    );
    let mut sp = sqlx::Acquire::begin(&mut *tx).await.expect("savepoint");
    let r: Result<Uuid, _> = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'paper', $2, 'claim', 'ingested_claim', $3) RETURNING id",
    )
    .bind(w.paper)
    .bind(w.b)
    .bind(serde_json::json!({"created_claim": true}))
    .fetch_one(&mut *sp)
    .await;
    assert!(refused_with(&r, "REK02"), "after the record: {r:?}");
    drop(sp);
    tx.commit().await.expect("commit");
    let rec: serde_json::Value = sqlx::query_scalar(
        "SELECT properties FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'ingested_claim'",
    )
    .bind(w.paper)
    .bind(w.c)
    .fetch_one(&pool)
    .await
    .expect("the record");
    assert_eq!(rec["created_claim"], true);
    assert_eq!(rec["ingested_by"], w.agent.to_string());
    assert_eq!(
        rec["ingest_authors"],
        serde_json::json!([w.agent.to_string()])
    );

    // The ingest's authorship writer: a pending author named by the ingester
    // and a replacement's record of the author it removed.
    let (author, _) = fixture::seed_agent_with_group(&pool, "rek-acts-author").await;
    let removed = Uuid::new_v4().to_string();
    let mut tx = pool.begin().await.expect("begin");
    let (row, created) = epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        w.agent,
        author,
        "agent",
        w.paper,
        "paper",
        "authored",
        Some(serde_json::json!({
            "position": 0,
            "pending_countersign": true,
            "ingested_by": w.agent.to_string(),
            "replaces_author": removed,
        })),
    )
    .await
    .expect("the ingest's authorship writes");
    assert!(created);
    for s in [AUTHORSHIP_SETTING, RECORD_SETTING] {
        let setting: Option<String> = sqlx::query_scalar("SELECT current_setting($1, true)")
            .bind(s)
            .fetch_one(&mut *tx)
            .await
            .expect("setting");
        assert_ne!(setting.as_deref(), Some("on"), "{s} outlived its writer");
    }
    tx.commit().await.expect("commit");
    let props = props_of(&pool, row.id).await;
    assert_eq!(props["replaces_author"], removed);
    assert_eq!(props["ingested_by"], w.agent.to_string());

    // The same writer on any other ingest-written shape does not declare the
    // authorship: a key smuggled into it is refused.
    let mut conn = pool.acquire().await.expect("conn");
    let r = epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        w.agent,
        author,
        "agent",
        w.c,
        "claim",
        "asserts",
        Some(serde_json::json!({ "replaces_author": removed })),
    )
    .await;
    assert!(
        r.as_ref()
            .is_err_and(|e| format!("{e:?}").contains("REK03")),
        "an ingest-written asserts edge carried replaces_author: {r:?}"
    );
}

/// The 399 undo runbook takes the guard out: a keyed INSERT is written again.
#[sqlx::test(migrations = "../../migrations")]
async fn the_399_undo_removes_the_guard(pool: PgPool) {
    let w = world(&pool, "rek-undo").await;
    let r = insert_privileged(
        &pool,
        None,
        (w.a, "claim"),
        (w.b, "claim"),
        "supports",
        serde_json::json!({"supersede_act": "supersede_claim"}),
    )
    .await;
    assert!(
        refused_with(&r, "REK01"),
        "CALIBRATION: the guard is installed: {r:?}"
    );

    sqlx::raw_sql(include_str!("../../../docs/runbooks/399-undo.sql"))
        .execute(&pool)
        .await
        .expect("the undo runs");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger WHERE tgname = 'edges_reserved_act_keys_guard'",
    )
    .fetch_one(&pool)
    .await
    .expect("trigger count");
    assert_eq!(n, 0);
    for (key, _, value) in keys() {
        insert_privileged(
            &pool,
            None,
            (w.a, "claim"),
            (w.b, "claim"),
            "supports",
            serde_json::json!({ key: value }),
        )
        .await
        .unwrap_or_else(|e| panic!("after the undo an edge carrying {key} is written: {e}"));
    }
    // Twice: the undo is idempotent.
    sqlx::raw_sql(include_str!("../../../docs/runbooks/399-undo.sql"))
        .execute(&pool)
        .await
        .expect("the undo runs again");
}
