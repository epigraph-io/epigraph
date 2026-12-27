//! Migration 459: a prompt snapshot names its parts (backlog e869518f).
//!
//! * the registration takes parts of any name and host metadata; the document
//!   a host built before 459 sends still registers, and the same files in
//!   either form are ONE snapshot; a mixed or malformed document is refused
//!   22023 and writes nothing;
//! * the one-per-state key covers the part names and hashes, the refused
//!   names and `in_prompt`, not the host's metadata, and holds the documented
//!   maximum of parts;
//! * a recorded snapshot's part set is closed: no late, partial, changed or
//!   deleted part, for a superuser included; and a snapshot without the parts
//!   its key names does not commit;
//! * the request role reads and writes no part, and the snapshot guard is on
//!   after the migration;
//! * the listing keeps every column of 268, so an API built before 459 reads
//!   it unchanged;
//! * the migration keeps every row and id, refuses any count but the recorded
//!   one, and tells a database that never registered an identity from one whose
//!   snapshots are gone;
//! * it and its undo wait for a registration in flight instead of deadlocking;
//! * it refuses a body it was not written from, and its undo restores the
//!   rows, the columns, the constraints and every body.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeMap;

use epigraph_db::{AgentIdentityRepository, IdentityRegistration, PromptBlobRead, PromptFile};
use serde_json::{json, Value};
use sqlx::{Connection, PgPool};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const UNDO: &str = include_str!("../../../docs/runbooks/459-undo.sql");
const ATTESTOR: &str = "epigraph_identity_attestor";
/// The row count 459 was approved for.
const APPROVED: usize = 14;

const RESTATED: [&str; 9] = [
    "public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)",
    "public.epigraph_agent_prompt_history(uuid)",
    "public.epigraph_agent_prompt_history_meta(uuid, integer, uuid, timestamptz, uuid, integer)",
    "public.epigraph_agent_prompt_history_blob(uuid, bytea)",
    "public.epigraph_agent_prompt_snapshots_guard()",
    "public.epigraph_role_derived_memberships(uuid, timestamptz)",
    "public.epigraph_role_agents_follow_lineage()",
    "public.epigraph_record_legacy_succession(uuid, uuid, text, text)",
    "public.epigraph_restore_role_successor(text, uuid, uuid, timestamptz, text)",
];

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    out
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

fn hash_hex(raw: &[u8]) -> String {
    blake3::hash(raw).to_hex().to_string()
}

fn blob(raw: &str) -> Value {
    json!({
        "blob_hash": hash_hex(raw.as_bytes()),
        "raw_size": raw.len(),
        "codec": "zstd",
        "content": hex::encode(zstd::bulk::compress(raw.as_bytes(), 19).expect("zstd compress")),
    })
}

/// The document the host built before 459 sends.
fn legacy(group: &str, learned: &str) -> Value {
    json!({
        "identity_md": null,
        "global_claude_md": null,
        "group_claude_md": blob(group),
        "learned_md": blob(learned),
        "in_prompt": {"group_claude_md": true, "learned_md": true},
        "runner_version": "runner-1",
        "host_sha": "abc1234",
    })
}

#[derive(Debug, sqlx::FromRow)]
struct Registered {
    agent_id: Uuid,
    snapshot_id: Uuid,
    snapshot_created: bool,
}

/// `doc` through the definer as the attestor, called as the host calls it.
async fn register_raw(
    pool: &PgPool,
    key: [u8; 32],
    parent: Option<Uuid>,
    folder: &str,
    doc: Value,
) -> Result<Registered, String> {
    let folder = folder.to_string();
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r = sqlx::query_as::<_, Registered>(
            "SELECT agent_id, snapshot_id, snapshot_created \
               FROM public.epigraph_register_agent_identity(\
                    $1::bytea, $2::uuid, 'model-x'::text, $3::text, $4::text, NULL::bytea, \
                    $5::jsonb)",
        )
        .bind(key.as_slice())
        .bind(parent)
        .bind(hash_hex(&key))
        .bind(folder)
        .bind(doc)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
    .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))
}

async fn agent_exists(pool: &PgPool, key: [u8; 32]) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE public_key = $1)")
        .bind(key.as_slice())
        .fetch_one(pool)
        .await
        .expect("agents")
}

/// A snapshot's parts, `name -> hex key`.
async fn parts_of(pool: &PgPool, snapshot: Uuid) -> BTreeMap<String, String> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT part_name, encode(blob_hash, 'hex') FROM agent_prompt_snapshot_parts \
          WHERE snapshot_id = $1",
    )
    .bind(snapshot)
    .fetch_all(pool)
    .await
    .expect("parts")
    .into_iter()
    .collect()
}

// ─────────────────────────────────────────────────────────────────────────
// The registration
// ─────────────────────────────────────────────────────────────────────────

/// Parts of names the kernel has never heard of are stored, listed and read
/// back through all three readers; a refused one is named, an absent one is
/// not; the host's metadata comes back as sent.
#[sqlx::test(migrations = "../../migrations")]
async fn parts_of_any_name_register_and_read_back(pool: PgPool) {
    let key = random32();
    let reg = IdentityRegistration {
        identity_pubkey: key,
        parent_agent_id: None,
        model: "model-x".into(),
        prompt_hash: hash_hex(&key),
        context_key: "tenant/42".into(),
        group_id: None,
        signing_pubkey: None,
        parts: BTreeMap::from([
            (
                "system_prompt".to_string(),
                PromptFile::Stored(b"be exact\n".to_vec()),
            ),
            (
                "tools_v2".to_string(),
                PromptFile::Stored(b"[\"search\"]\n".to_vec()),
            ),
            ("scratch".to_string(), PromptFile::Refused),
            ("memory".to_string(), PromptFile::Absent),
        ]),
        in_prompt: json!({"system_prompt": true}),
        host_meta: json!({"product": "another-host", "build": {"n": 7}}),
    };
    let out = fixture::as_role(&pool, ATTESTOR, |mut conn| async move {
        let r = AgentIdentityRepository::register(&mut conn, &reg).await;
        (conn, r)
    })
    .await
    .expect("a host with other parts registers");

    // The superuser session is an admin to the readers.
    let mut conn = pool.acquire().await.expect("a connection");
    let page = AgentIdentityRepository::prompt_history_page(&mut conn, out.agent_id, None, 10)
        .await
        .expect("the listing");
    assert_eq!(page.rows.len(), 1);
    let s = page.rows[0].snapshot.as_ref().expect("a snapshot");
    assert_eq!(s.id, out.snapshot_id);
    assert_eq!(s.context_key, "tenant/42");
    assert_eq!(
        s.host_meta,
        json!({"product": "another-host", "build": {"n": 7}})
    );
    assert_eq!(s.blob_refused, ["scratch"]);
    let want = BTreeMap::from([
        (
            "system_prompt".to_string(),
            *blake3::hash(b"be exact\n").as_bytes(),
        ),
        (
            "tools_v2".to_string(),
            *blake3::hash(b"[\"search\"]\n").as_bytes(),
        ),
    ]);
    assert_eq!(s.parts, want, "stored parts only, by name");

    let full = AgentIdentityRepository::prompt_history(&mut conn, out.agent_id)
        .await
        .expect("the history");
    let s = full[0].snapshot.as_ref().expect("a snapshot");
    assert!(s.withheld_files.is_empty());
    assert_eq!(s.parts["system_prompt"].bytes, b"be exact\n");
    assert_eq!(s.parts["tools_v2"].bytes, b"[\"search\"]\n");
    assert_eq!(s.parts.len(), 2);

    let read = AgentIdentityRepository::prompt_history_blob(
        &mut conn,
        out.agent_id,
        &want["system_prompt"],
    )
    .await
    .expect("the file read");
    assert!(
        matches!(&read, PromptBlobRead::Verified(b) if b.bytes == b"be exact\n"),
        "{read:?}"
    );
}

/// The document of a host built before 459 and the same files sent as `parts`
/// are the same state: one snapshot, whichever comes first, refused files
/// included. Every stored value is the same as if either had come alone.
#[sqlx::test(migrations = "../../migrations")]
async fn the_document_before_459_and_the_parts_document_are_one_snapshot(pool: PgPool) {
    let mut old = legacy("rules\n", "lesson\n");
    old["learned_md"] = json!({"refused": true});
    old["global_claude_md"] = json!({"refused": true});
    let new = json!({
        "parts": {
            "learned_md": {"refused": true},
            "group_claude_md": blob("rules\n"),
            "global_claude_md": {"refused": true},
        },
        "host_meta": {"runner_version": "runner-1", "host_sha": "abc1234"},
        "in_prompt": {"group_claude_md": true, "learned_md": true},
    });
    for (first, second) in [(&old, &new), (&new, &old)] {
        let key = random32();
        let a = register_raw(&pool, key, None, "g", first.clone())
            .await
            .expect("the first form");
        assert!(a.snapshot_created, "CALIBRATION: a new snapshot");
        let b = register_raw(&pool, key, None, "g", second.clone())
            .await
            .expect("the second form");
        assert_eq!(b.snapshot_id, a.snapshot_id, "one state, one snapshot");
        assert!(!b.snapshot_created);
        assert_eq!(
            parts_of(&pool, a.snapshot_id).await,
            BTreeMap::from([("group_claude_md".to_string(), hash_hex(b"rules\n"))])
        );
        let (refused, meta): (Vec<String>, Value) = sqlx::query_as(
            "SELECT blob_refused, host_meta FROM agent_prompt_snapshots WHERE id = $1",
        )
        .bind(a.snapshot_id)
        .fetch_one(&pool)
        .await
        .expect("the snapshot");
        assert_eq!(refused, ["global_claude_md", "learned_md"]);
        assert_eq!(
            meta,
            json!({"runner_version": "runner-1", "host_sha": "abc1234"})
        );
    }
}

/// The host's metadata is stored as sent, nulls included, at every depth;
/// absent or null is the empty object. The document from before 459 stores its
/// two values, without a null one.
#[sqlx::test(migrations = "../../migrations")]
async fn the_host_metadata_is_stored_as_sent(pool: PgPool) {
    let parts = |meta: Value| json!({"parts": {}, "host_meta": meta, "in_prompt": {}});
    let sent = json!({"a": null, "b": {"c": null, "d": [null, 1]}, "host_sha": null});
    let mut old = legacy("r", "l");
    old["host_sha"] = Value::Null;
    for (doc, want) in [
        (parts(sent.clone()), sent),
        (parts(json!({})), json!({})),
        (parts(Value::Null), json!({})),
        (json!({"parts": {}, "in_prompt": {}}), json!({})),
        (old, json!({"runner_version": "runner-1"})),
    ] {
        let r = register_raw(&pool, random32(), None, "g", doc.clone())
            .await
            .unwrap_or_else(|e| panic!("{doc}: {e}"));
        let got: Value =
            sqlx::query_scalar("SELECT host_meta FROM agent_prompt_snapshots WHERE id = $1")
                .bind(r.snapshot_id)
                .fetch_one(&pool)
                .await
                .expect("the snapshot");
        assert_eq!(got, want, "{doc}");
    }
}

/// The key is the part SET: the same file under another name, another file
/// under the same name, one part fewer, one part refused instead of stored or
/// absent, and other parts in the prompt are each a new snapshot. Host
/// metadata is not in it: a new host build bumps the recorded snapshot.
#[sqlx::test(migrations = "../../migrations")]
async fn the_state_key_covers_names_and_hashes_and_not_the_host_metadata(pool: PgPool) {
    let key = random32();
    let doc =
        |parts: Value, meta: Value| json!({"parts": parts, "host_meta": meta, "in_prompt": {}});
    let base = register_raw(
        &pool,
        key,
        None,
        "g",
        doc(json!({"a": blob("x"), "b": blob("y")}), json!({"v": 1})),
    )
    .await
    .expect("base");
    let mut seen = vec![base.snapshot_id];
    for parts in [
        json!({"a": blob("y"), "b": blob("x")}),
        json!({"a": blob("x"), "c": blob("y")}),
        json!({"a": blob("x")}),
        json!({"a": blob("x"), "b": {"refused": true}}),
        json!({"a": {"refused": true}, "b": {"refused": true}}),
        json!({}),
    ] {
        for in_prompt in [json!({}), json!({"a": true}), json!({"a": false})] {
            let mut d = doc(parts.clone(), json!({"v": 1}));
            d["in_prompt"] = in_prompt;
            let r = register_raw(&pool, key, None, "g", d.clone())
                .await
                .expect("another state");
            assert!(r.snapshot_created, "{d}");
            assert!(!seen.contains(&r.snapshot_id), "{d}");
            seen.push(r.snapshot_id);
        }
    }
    let again = register_raw(
        &pool,
        key,
        None,
        "g",
        doc(json!({"b": blob("y"), "a": blob("x")}), json!({"v": 2})),
    )
    .await
    .expect("another host build");
    assert_eq!(again.snapshot_id, base.snapshot_id);
    let meta: Value =
        sqlx::query_scalar("SELECT host_meta FROM agent_prompt_snapshots WHERE id = $1")
            .bind(base.snapshot_id)
            .fetch_one(&pool)
            .await
            .expect("the snapshot");
    assert_eq!(meta, json!({"v": 1}), "the FIRST start's metadata");
}

/// The documented maximum registers, and registers again to the same snapshot:
/// 64 parts with 63-character names, refused or stored, every one named in
/// `in_prompt`, under a context key of 255 characters.
#[sqlx::test(migrations = "../../migrations")]
async fn sixty_four_parts_with_the_longest_names_register(pool: PgPool) {
    // Unlike one another, so no compression makes the names fit an index row.
    let names: Vec<String> = (0..64)
        .map(|i| format!("p{}", &hash_hex(&[i])[..62]))
        .collect();
    assert!(names.iter().all(|n| n.len() == 63), "CALIBRATION");
    let in_prompt: serde_json::Map<String, Value> =
        names.iter().map(|n| (n.clone(), json!(true))).collect();
    for stored in [0, 64] {
        let parts: serde_json::Map<String, Value> = names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let entry = if i < stored {
                    blob(&format!("part {i}\n"))
                } else {
                    json!({"refused": true})
                };
                (n.clone(), entry)
            })
            .collect();
        let doc = json!({"parts": parts, "host_meta": {}, "in_prompt": in_prompt.clone()});
        let (key, context) = (random32(), "\u{1d54f}".repeat(255));
        let a = register_raw(&pool, key, None, &context, doc.clone())
            .await
            .unwrap_or_else(|e| panic!("{stored} stored: {e}"));
        assert!(a.snapshot_created);
        assert_eq!(parts_of(&pool, a.snapshot_id).await.len(), stored);
        let b = register_raw(&pool, key, None, &context, doc)
            .await
            .expect("again");
        assert_eq!((b.snapshot_id, b.snapshot_created), (a.snapshot_id, false));
    }
}

/// A document in neither form is refused 22023 and writes nothing. POSITIVE
/// CONTROLS: the well-formed documents they are made from register.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mixed_or_malformed_document_is_refused_and_writes_nothing(pool: PgPool) {
    let good = json!({"parts": {"a": blob("x")}, "host_meta": {"v": 1}, "in_prompt": {}});
    register_raw(&pool, random32(), None, "g", good.clone())
        .await
        .expect("CONTROL: the good document registers");
    let with = |k: &str, v: Value| {
        let mut d = good.clone();
        d[k] = v;
        d
    };
    let old_with = |k: &str, v: Value| {
        let mut d = legacy("r", "l");
        d[k] = v;
        d
    };
    for k in ["runner_version", "host_sha"] {
        register_raw(
            &pool,
            random32(),
            None,
            "g",
            old_with(k, json!("x".repeat(255))),
        )
        .await
        .expect("CONTROL: 255 characters in the document from before 459");
    }
    let long = "a".repeat(64);
    let many: serde_json::Map<String, Value> =
        (0..65).map(|i| (format!("p{i}"), Value::Null)).collect();
    for (why, doc) in [
        ("a legacy file beside parts", with("learned_md", blob("y"))),
        (
            "a legacy version beside parts",
            with("host_sha", json!("x")),
        ),
        (
            "host metadata beside the legacy files",
            json!({"learned_md": blob("x"), "host_meta": {}, "in_prompt": {}}),
        ),
        ("parts not an object", with("parts", json!([]))),
        ("parts null", with("parts", Value::Null)),
        ("host metadata not an object", with("host_meta", json!("x"))),
        (
            "oversized host metadata",
            with("host_meta", json!({"v": "x".repeat(5000)})),
        ),
        ("an upper-case name", with("parts", json!({"A": blob("x")}))),
        ("a path as a name", with("parts", json!({"a/b": blob("x")}))),
        ("an empty name", with("parts", json!({"": blob("x")}))),
        (
            "a 64-character name",
            with("parts", json!({long: blob("x")})),
        ),
        ("65 parts", with("parts", Value::Object(many))),
        ("a part that is a string", with("parts", json!({"a": "x"}))),
        ("an unknown key", with("extra", json!(1))),
        (
            "a 256-character legacy build",
            old_with("host_sha", json!("x".repeat(256))),
        ),
        (
            "a 256-character legacy version",
            old_with("runner_version", json!("x".repeat(256))),
        ),
    ] {
        let key = random32();
        let got = register_raw(&pool, key, None, "g", doc).await;
        assert_eq!(got.err().as_deref(), Some("22023"), "{why}");
        assert!(!agent_exists(&pool, key).await, "{why}: nothing written");
    }
}

/// A recorded snapshot's part set is closed for every role: a part added
/// later, a set that is not the one the snapshot's key names, and any update,
/// delete or truncate are refused 55000. POSITIVE CONTROL: the whole set, in
/// one statement, is accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_part_set_is_closed(pool: PgPool) {
    let r = register_raw(&pool, random32(), None, "g", legacy("rules\n", "lesson\n"))
        .await
        .expect("register");
    let before = parts_of(&pool, r.snapshot_id).await;
    assert_eq!(before.len(), 2, "CALIBRATION: two parts");
    for stmt in [
        "INSERT INTO agent_prompt_snapshot_parts \
         SELECT $1, 'late', blob_hash FROM agent_prompt_snapshot_parts \
          WHERE snapshot_id = $1 LIMIT 1",
        "UPDATE agent_prompt_snapshot_parts SET part_name = 'other' WHERE snapshot_id = $1",
        "DELETE FROM agent_prompt_snapshot_parts WHERE snapshot_id = $1",
    ] {
        let maint = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            let e = sqlx::query(stmt)
                .bind(r.snapshot_id)
                .execute(&mut *conn)
                .await;
            (conn, e)
        })
        .await
        .expect_err("maintenance changed a recorded part set");
        let code = sqlstate(&maint);
        assert!(
            matches!(code.as_deref(), Some("55000" | "42501")),
            "{stmt}: {maint}"
        );
        let err = sqlx::query(stmt)
            .bind(r.snapshot_id)
            .execute(&pool)
            .await
            .expect_err("a superuser changed a recorded part set");
        assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{stmt}: {err}");
    }
    let err = sqlx::query("TRUNCATE agent_prompt_snapshot_parts")
        .execute(&pool)
        .await
        .expect_err("truncate");
    assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{err}");
    assert_eq!(parts_of(&pool, r.snapshot_id).await, before);

    // A snapshot whose key names two parts takes both at once or none.
    let copy = |refused: &'static str, names: &'static [&'static str]| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            let to = snapshot_like(&mut tx, r.snapshot_id, refused)
                .await
                .expect("a snapshot row");
            sqlx::query(
                "INSERT INTO agent_prompt_snapshot_parts \
                 SELECT $2, part_name, blob_hash FROM agent_prompt_snapshot_parts \
                  WHERE snapshot_id = $1 AND part_name = ANY ($3)",
            )
            .bind(r.snapshot_id)
            .bind(to)
            .bind(names)
            .execute(&mut *tx)
            .await
            .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))?;
            tx.commit().await.expect("commit");
            Ok::<_, String>(parts_of(&pool, to).await)
        }
    };
    const BOTH: &[&str] = &["group_claude_md", "learned_md"];
    assert_eq!(
        copy("{}", &BOTH[..1]).await,
        Err("55000".to_string()),
        "half the set"
    );
    assert_eq!(
        copy("{learned_md}", BOTH).await,
        Err("55000".to_string()),
        "a part the snapshot says was refused"
    );
    assert_eq!(copy("{}", BOTH).await, Ok(before), "CONTROL: the whole set");
}

/// A new snapshot row (superuser) in `tx`, in its own context, whose key names
/// the stored parts of `like` and `refused`. Its parts are the caller's to
/// write.
async fn snapshot_like(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    like: Uuid,
    refused: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO agent_prompt_snapshots \
             (agent_id, context_key, model, prompt_hash, in_prompt, blob_refused, parts_key) \
         SELECT s.agent_id, gen_random_uuid()::text, s.model, s.prompt_hash, s.in_prompt, \
                $2::text::text[], \
                (SELECT public.epigraph_prompt_parts_key(array_agg(p.part_name), \
                                 array_agg(p.blob_hash), $2::text::text[], s.in_prompt) \
                   FROM agent_prompt_snapshot_parts p WHERE p.snapshot_id = s.id) \
           FROM agent_prompt_snapshots s WHERE s.id = $1 RETURNING id",
    )
    .bind(like)
    .bind(refused)
    .fetch_one(&mut **tx)
    .await
}

/// `blob_refused` is a flat list of part names, one per element, for every
/// writer: a superuser's row with anything else is refused 23514. POSITIVE
/// CONTROL: a well-formed list is accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_list_that_is_not_part_names_is_refused(pool: PgPool) {
    let r = register_raw(&pool, random32(), None, "g", legacy("rules\n", "lesson\n"))
        .await
        .expect("register");
    for (refused, want) in [
        ("{}", None),
        ("{a,b}", None),
        (r#"{""}"#, Some("23514")),
        (r#"{"a,b"}"#, Some("23514")),
        ("{{a},{b}}", Some("23514")),
        ("{NULL}", Some("23514")),
        ("{A}", Some("23514")),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        let got = snapshot_like(&mut tx, r.snapshot_id, refused).await;
        let code = got.as_ref().err().and_then(sqlstate);
        assert_eq!(code.as_deref(), want, "{refused}: {got:?}");
        tx.rollback().await.expect("rollback");
    }
}

/// A HOLLOW snapshot, whose key names parts it does not have, is refused 55000
/// at commit, for a superuser and for the maintenance role alike (each may
/// insert the row). Otherwise a later registration of that state would find it
/// and never store its parts. POSITIVE CONTROLS: a snapshot that names no
/// part commits without one, and after a refused hollow row the registration
/// of its state writes a whole snapshot.
#[sqlx::test(migrations = "../../migrations")]
async fn a_snapshot_without_the_parts_its_key_names_does_not_commit(pool: PgPool) {
    let key = random32();
    let empty = json!({"parts": {}, "host_meta": {}, "in_prompt": {}});
    let r = register_raw(&pool, key, None, "g", empty)
        .await
        .expect("CONTROL: a snapshot of no parts commits");
    let whole = json!({"parts": {"a": blob("x")}, "host_meta": {}, "in_prompt": {}});
    let hollow = "INSERT INTO agent_prompt_snapshots \
                      (agent_id, context_key, model, prompt_hash, in_prompt, parts_key) \
                  VALUES ($1, 'h', 'model-x', $2, '{}', \
                          public.epigraph_prompt_parts_key('{a}', ARRAY[decode($3, 'hex')], \
                                                           '{}', '{}'))";
    for role in ["postgres", "epigraph_maintenance"] {
        let insert = |mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>| async move {
            let r = async {
                let mut tx = conn.begin().await.expect("begin");
                sqlx::query(hollow)
                    .bind(r.agent_id)
                    .bind(hash_hex(&key))
                    .bind(hash_hex(b"x"))
                    .execute(&mut *tx)
                    .await
                    .expect("the row itself is accepted until the commit");
                tx.commit().await
            }
            .await;
            (conn, r)
        };
        let got = if role == "postgres" {
            insert(pool.acquire().await.expect("a connection")).await.1
        } else {
            fixture::as_role(&pool, role, insert).await
        };
        let err = got.expect_err("a hollow snapshot was committed");
        assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{role}: {err}");
    }
    let made = register_raw(&pool, key, None, "h", whole)
        .await
        .expect("the state registers");
    assert!(made.snapshot_created);
    assert_eq!(
        parts_of(&pool, made.snapshot_id).await,
        BTreeMap::from([("a".to_string(), hash_hex(b"x"))])
    );
}

/// The request role reads no part, whatever `epigraph.*` settings its session
/// gives itself, and writes none: it holds SELECT and nothing else, and were it
/// granted INSERT the row policy would still refuse. Row security is forced.
/// CALIBRATION: the part is there for a superuser.
#[sqlx::test(migrations = "../../migrations")]
async fn the_request_role_reads_and_writes_no_part(pool: PgPool) {
    let r = register_raw(&pool, random32(), None, "g", legacy("rules\n", "lesson\n"))
        .await
        .expect("register");
    assert_eq!(parts_of(&pool, r.snapshot_id).await.len(), 2, "CALIBRATION");
    let forced: bool = sqlx::query_scalar(
        "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class \
          WHERE oid = 'public.agent_prompt_snapshot_parts'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_class");
    assert!(forced, "row security applies to the table's owner too");

    let groups: String =
        sqlx::query_scalar("SELECT COALESCE(string_agg(id::text, ','), '') FROM groups")
            .fetch_one(&pool)
            .await
            .expect("groups");
    let insert = "INSERT INTO agent_prompt_snapshot_parts \
                  VALUES ($1, 'forged', decode(repeat('ab', 32), 'hex'))";
    let writes = [
        insert,
        "UPDATE agent_prompt_snapshot_parts SET part_name = 'x' WHERE snapshot_id = $1",
        "DELETE FROM agent_prompt_snapshot_parts WHERE snapshot_id = $1",
        "TRUNCATE agent_prompt_snapshot_parts",
    ];
    fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        for stamped in [false, true] {
            if stamped {
                sqlx::query(
                    "SELECT set_config('epigraph.principal_id', $1, false), \
                            set_config('epigraph.group_ids', $2, false), \
                            set_config('epigraph.writable_group_ids', $2, false), \
                            set_config('epigraph.elevation_id', $3, false), \
                            set_config('epigraph.bypass', 'on', false)",
                )
                .bind(r.agent_id.to_string())
                .bind(&groups)
                .bind(Uuid::new_v4().to_string())
                .execute(&mut *conn)
                .await
                .expect("an app session may set these");
            }
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_prompt_snapshot_parts")
                .fetch_one(&mut *conn)
                .await
                .expect("SELECT is granted");
            assert_eq!(n, 0, "stamped={stamped}");
            for stmt in writes {
                let mut q = sqlx::query(stmt);
                if stmt.contains("$1") {
                    q = q.bind(r.snapshot_id);
                }
                let e = q.execute(&mut *conn).await.expect_err(stmt).to_string();
                assert!(e.contains("permission denied"), "{stmt}: {e}");
            }
        }
        (conn, ())
    })
    .await;

    sqlx::query("GRANT INSERT ON agent_prompt_snapshot_parts TO epigraph_app")
        .execute(&pool)
        .await
        .expect("grant");
    let err = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let e = sqlx::query(insert)
            .bind(r.snapshot_id)
            .execute(&mut *conn)
            .await
            .expect_err("the policy admitted the request role");
        sqlx::query("RESET ALL")
            .execute(&mut *conn)
            .await
            .expect("RESET ALL");
        (conn, e.to_string())
    })
    .await;
    assert!(err.contains("row-level security"), "{err}");
}

/// 459 rewrites the recorded rows once, with the snapshot guard off, and turns
/// it on again: afterwards every recorded value is fixed and no row can be
/// deleted, for a superuser too. POSITIVE CONTROL: `last_seen` moves forward.
#[sqlx::test(migrations = "../../migrations")]
async fn the_snapshot_guard_is_enabled_after_the_migration(pool: PgPool) {
    let r = register_raw(&pool, random32(), None, "g", legacy("rules\n", "lesson\n"))
        .await
        .expect("register");
    let run = |stmt: String| {
        let pool = pool.clone();
        async move {
            sqlx::query(&stmt)
                .bind(r.snapshot_id)
                .execute(&pool)
                .await
                .map(|x| x.rows_affected())
                .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))
        }
    };
    let set = |what: &str| format!("UPDATE agent_prompt_snapshots SET {what} WHERE id = $1");
    for change in [
        "context_key = 'other'",
        "model = 'other'",
        "prompt_hash = repeat('a', 64)",
        "parts_key = sha256('other')",
        "in_prompt = '{\"x\": true}'",
        "blob_refused = '{x}'",
        "host_meta = '{\"x\": 1}'",
        "first_seen = first_seen - interval '1 day'",
        "last_seen = last_seen - interval '1 day'",
    ] {
        assert_eq!(run(set(change)).await, Err("55000".to_string()), "{change}");
    }
    assert_eq!(
        run("DELETE FROM agent_prompt_snapshots WHERE id = $1".to_string()).await,
        Err("55000".to_string())
    );
    assert_eq!(
        run(set("last_seen = last_seen + interval '1 day'")).await,
        Ok(1),
        "CONTROL"
    );
}

/// What an API built before 459 selects from the listing, by name, for the
/// four files it knows: the same values 268 returned.
#[sqlx::test(migrations = "../../migrations")]
async fn the_listing_still_answers_the_columns_of_268(pool: PgPool) {
    let r = register_raw(
        &pool,
        random32(),
        None,
        "g-old",
        legacy("rules\n", "lesson\n"),
    )
    .await
    .expect("register");
    type Old = (
        Option<Uuid>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        i32,
        i32,
    );
    let row: Old = sqlx::query_as(
        "SELECT snapshot_id, group_folder, runner_version, host_sha, identity_md_hash, \
                global_claude_md_hash, group_claude_md_hash, learned_md_hash, \
                lineage_min_depth, lineage_max_depth \
           FROM public.epigraph_agent_prompt_history_meta($1, NULL, NULL, NULL, NULL, NULL)",
    )
    .bind(r.agent_id)
    .fetch_one(&pool)
    .await
    .expect("the select an older binary sends");
    let key = |t: &[u8]| Some(blake3::hash(t).as_bytes().to_vec());
    assert_eq!(
        row,
        (
            Some(r.snapshot_id),
            Some("g-old".to_string()),
            Some("runner-1".to_string()),
            Some("abc1234".to_string()),
            None,
            None,
            key(b"rules\n"),
            key(b"lesson\n"),
            0,
            0
        )
    );
}

// ─────────────────────────────────────────────────────────────────────────
// The migration, its count guard, its precondition and its undo
// ─────────────────────────────────────────────────────────────────────────

async fn migrate_below(pool: &PgPool, version: i64) -> Result<(), String> {
    let migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| format!("{e:?}"));
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// 459 is neither recorded nor half applied.
async fn assert_459_absent(pool: &PgPool, why: &str) {
    let (recorded, table, column): (bool, bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 459), \
                to_regclass('public.agent_prompt_snapshot_parts') IS NOT NULL, \
                EXISTS (SELECT 1 FROM information_schema.columns \
                         WHERE table_name = 'agent_prompt_snapshots' \
                           AND column_name = 'group_folder')",
    )
    .fetch_one(pool)
    .await
    .expect("catalog");
    assert_eq!((recorded, table, column), (false, false, true), "{why}");
}

/// One registered state below 459, with what registering it again needs.
struct Seeded {
    key: [u8; 32],
    parent: Option<Uuid>,
    folder: String,
    doc: Value,
    out: Registered,
}

/// Register `n` states on a database below 459: identities in a succession
/// chain, some with a file refused, absent or shared, one with no file at all,
/// some with no host metadata.
async fn seed(pool: &PgPool, n: usize) -> Vec<Seeded> {
    let mut out: Vec<Seeded> = Vec::new();
    for i in out.len()..n {
        let mut doc = legacy("shared rules\n", &format!("lesson {i}\n"));
        match i % 7 {
            1 => {
                // Two refused files, in the order the old definer records
                // them, which is not name order.
                doc["identity_md"] = json!({"refused": true});
                doc["global_claude_md"] = json!({"refused": true});
            }
            2 => doc["identity_md"] = blob("who I am\n"),
            3 => {
                doc["runner_version"] = Value::Null;
                doc["host_sha"] = Value::Null;
            }
            4 => {
                doc["group_claude_md"] = Value::Null;
                doc["learned_md"] = Value::Null;
            }
            _ => {}
        }
        let (key, folder) = (random32(), format!("g-{}", i % 3));
        let parent = (i % 2 == 1).then(|| out[i - 1].out.agent_id);
        let r = register_raw(pool, key, parent, &folder, doc.clone())
            .await
            .expect("seed a registration below 459");
        out.push(Seeded {
            key,
            parent,
            folder,
            doc,
            out: r,
        });
    }
    out
}

async fn rows(pool: &PgPool, table: &str) -> Vec<Value> {
    sqlx::query_scalar(&format!(
        "SELECT to_jsonb(t) FROM public.{table} t ORDER BY to_jsonb(t)::text"
    ))
    .fetch_all(pool)
    .await
    .expect("rows")
}

/// The approved rows migrate: every id, time and value is kept, each file is
/// its part, the succession rows are untouched, and registering each state
/// again (with the document its host still sends) finds its migrated snapshot.
/// Then the undo puts the exact rows back and the old registration finds them
/// too.
#[sqlx::test(migrations = false)]
async fn the_approved_rows_keep_their_ids_and_values_and_the_undo_restores_them(pool: PgPool) {
    migrate_below(&pool, 459).await.expect("migrate below 459");
    let seeded = seed(&pool, APPROVED).await;
    let before = rows(&pool, "agent_prompt_snapshots").await;
    let succession = rows(&pool, "agent_succession").await;
    assert_eq!(before.len(), APPROVED, "CALIBRATION");
    assert_eq!(succession.len(), APPROVED / 2, "CALIBRATION");

    migrate_below(&pool, 460).await.expect("459 applies");
    assert_eq!(rows(&pool, "agent_succession").await, succession);
    let after: BTreeMap<String, Value> = rows(&pool, "agent_prompt_snapshots")
        .await
        .into_iter()
        .map(|r| (r["id"].as_str().expect("id").to_string(), r))
        .collect();
    assert_eq!(after.len(), APPROVED);
    let mut files = 0;
    for old in &before {
        let id = old["id"].as_str().expect("id");
        let new = &after[id];
        for same in [
            "agent_id",
            "model",
            "prompt_hash",
            "in_prompt",
            "first_seen",
            "last_seen",
            "group_id",
        ] {
            assert_eq!(new[same], old[same], "{same}");
        }
        assert_eq!(new["context_key"], old["group_folder"]);
        let mut refused = old["blob_refused"].as_array().expect("a list").clone();
        refused.sort_by_key(ToString::to_string);
        assert_eq!(new["blob_refused"], json!(refused), "in name order");
        for k in ["runner_version", "host_sha"] {
            assert_eq!(new["host_meta"].get(k).unwrap_or(&Value::Null), &old[k]);
        }
        let parts = parts_of(&pool, id.parse().expect("uuid")).await;
        let mut want = BTreeMap::new();
        for f in [
            "identity_md",
            "global_claude_md",
            "group_claude_md",
            "learned_md",
        ] {
            if let Some(h) = old[f].as_str() {
                want.insert(f.to_string(), h.trim_start_matches("\\x").to_string());
            }
        }
        files += want.len();
        assert_eq!(parts, want);
    }
    assert!(files > APPROVED, "CALIBRATION: files were seeded: {files}");
    for s in &seeded {
        let r = register_raw(&pool, s.key, s.parent, &s.folder, s.doc.clone())
            .await
            .expect("the same host document registers after 459");
        assert_eq!(r.snapshot_id, s.out.snapshot_id, "the migrated snapshot");
        assert!(!r.snapshot_created);
    }

    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        let mut undone = rows(&pool, "agent_prompt_snapshots").await;
        let mut want = before.clone();
        // Registering again moved last_seen; nothing else may differ.
        for r in undone.iter_mut().chain(want.iter_mut()) {
            r["last_seen"] = Value::Null;
        }
        let by_id = |v: &Value| v["id"].as_str().expect("id").to_string();
        undone.sort_by_key(by_id);
        want.sort_by_key(by_id);
        assert_eq!(undone, want, "run {run}");
    }
    for s in &seeded {
        let r = register_raw(&pool, s.key, s.parent, &s.folder, s.doc.clone())
            .await
            .expect("the same host document registers after the undo");
        assert_eq!(r.snapshot_id, s.out.snapshot_id, "the restored snapshot");
        assert!(!r.snapshot_created);
    }
}

/// One row fewer and one row more than approved are each refused 55000 with
/// the count, and nothing is applied. POSITIVE CONTROL, in between: at the
/// approved count the same database migrates past the guard.
#[sqlx::test(migrations = false)]
async fn a_count_other_than_the_approved_one_is_refused(pool: PgPool) {
    migrate_below(&pool, 459).await.expect("migrate below 459");
    seed(&pool, APPROVED - 1).await;
    let err = migrate_below(&pool, 460).await.expect_err("one row fewer");
    assert!(
        err.contains("55000") && err.contains(&format!("holds {} rows", APPROVED - 1)),
        "{err}"
    );
    assert_459_absent(&pool, "one row fewer").await;

    seed(&pool, 2).await;
    let err = migrate_below(&pool, 460).await.expect_err("one row more");
    assert!(
        err.contains("55000") && err.contains(&format!("holds {} rows", APPROVED + 1)),
        "{err}"
    );
    assert_459_absent(&pool, "one row more").await;

    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(
        "ALTER TABLE agent_prompt_snapshots DISABLE TRIGGER USER; \
         DELETE FROM agent_prompt_snapshots s WHERE s.id = ( \
             SELECT x.id FROM agent_prompt_snapshots x \
              WHERE NOT EXISTS (SELECT 1 FROM agent_succession a WHERE a.snapshot_id = x.id) \
              LIMIT 1); \
         ALTER TABLE agent_prompt_snapshots ENABLE TRIGGER USER;",
    )
    .execute(&mut *tx)
    .await
    .expect("remove one row");
    tx.commit().await.expect("commit");
    migrate_below(&pool, 460)
        .await
        .expect("CONTROL: the approved count");
}

/// Zero rows is accepted only where no identity was ever registered. A
/// database whose snapshots are gone is refused while ANY trace of a
/// registration is left: here the succession, the blobs and the audit events
/// are removed one by one. POSITIVE CONTROL: with the last trace gone it is
/// indistinguishable from a fresh database, and 459 applies.
#[sqlx::test(migrations = false)]
async fn an_empty_table_is_accepted_only_where_nothing_was_ever_registered(pool: PgPool) {
    migrate_below(&pool, 459).await.expect("migrate below 459");
    seed(&pool, 2).await;
    let wipe = |table: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; \
                 DELETE FROM public.{table}; COMMIT;"
            ))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("wipe {table}: {e}"));
        }
    };
    wipe("agent_prompt_snapshots").await;
    for (trace, still) in [
        ("agent_succession", "agent_succession"),
        ("agent_prompt_blobs", "agent_prompt_blobs"),
        ("security_events", "agent.identity_registered"),
    ] {
        let err = migrate_below(&pool, 460)
            .await
            .expect_err("snapshots are missing");
        assert!(
            err.contains("55000") && err.contains("is empty, but") && err.contains(still),
            "{trace}: {err}"
        );
        assert_459_absent(&pool, trace).await;
        wipe(trace).await;
    }
    migrate_below(&pool, 460)
        .await
        .expect("CONTROL: no trace of a registration");
}

/// `(md5(prosrc), owner, acl)` of each re-stated function; the table's
/// columns with their comments, constraints, triggers and grants.
async fn catalog(pool: &PgPool) -> Vec<String> {
    let mut out = Vec::new();
    for sig in RESTATED {
        out.push(
            sqlx::query_scalar::<_, String>(
                "SELECT concat_ws(' | ', $1, md5(p.prosrc), r.rolname, p.proacl::text, \
                                  p.proconfig::text, pg_get_function_result(p.oid)) \
                   FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
                  WHERE p.oid = to_regprocedure($1)",
            )
            .bind(sig)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("{sig}: {e}")),
        );
    }
    let table: Vec<String> = sqlx::query_scalar(
        "SELECT 'column ' || concat_ws(' ', a.attname, format_type(a.atttypid, a.atttypmod), \
                                       a.attnotnull, pg_get_expr(d.adbin, d.adrelid), \
                                       col_description(a.attrelid, a.attnum)) AS line \
           FROM pg_attribute a \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
          WHERE a.attrelid = 'public.agent_prompt_snapshots'::regclass \
            AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'constraint ' || conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint \
          WHERE conrelid = 'public.agent_prompt_snapshots'::regclass \
         UNION ALL \
         SELECT 'trigger ' || tgname || ' ' || tgenabled::text FROM pg_trigger \
          WHERE tgrelid = 'public.agent_prompt_snapshots'::regclass AND NOT tgisinternal \
         UNION ALL \
         SELECT 'grant ' || concat_ws(' ', grantee, column_name, privilege_type) \
           FROM information_schema.column_privileges \
          WHERE table_name = 'agent_prompt_snapshots' AND grantee LIKE 'epigraph%' \
         UNION ALL \
         SELECT 'function ' || p.oid::regprocedure::text FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.proname LIKE '%prompt%' \
         UNION ALL \
         SELECT 'table ' || relname FROM pg_class \
          WHERE relnamespace = 'public'::regnamespace AND relname LIKE 'agent_prompt%' \
          ORDER BY line",
    )
    .fetch_all(pool)
    .await
    .expect("the table's catalog");
    out.extend(table);
    out
}

/// On a fresh database (no row: 459 applies), 459 keeps the owner and ACL of
/// every body it re-states; the undo restores every body, column, comment,
/// constraint, trigger and grant, twice over. Over a snapshot the four columns cannot
/// hold it refuses and changes nothing, and so does it over a body re-stated
/// since.
#[sqlx::test(migrations = false)]
async fn the_undo_restores_the_catalog_and_refuses_what_it_cannot_hold(pool: PgPool) {
    migrate_below(&pool, 459).await.expect("migrate below 459");
    let below = catalog(&pool).await;
    migrate_below(&pool, 460).await.expect("a fresh database");
    let at_459 = catalog(&pool).await;
    for (i, sig) in RESTATED.iter().enumerate() {
        let f = |s: &str| s.split(" | ").map(str::to_string).collect::<Vec<_>>();
        let (b, a) = (f(&below[i]), f(&at_459[i]));
        assert_ne!(a[1], b[1], "CALIBRATION: 459 re-states {sig}");
        assert_eq!(a[2..=4], b[2..=4], "459 keeps {sig}'s owner, ACL and path");
    }

    let refused = |why: &'static str| {
        let pool = pool.clone();
        async move {
            let was = catalog(&pool).await;
            let mut conn = pool.acquire().await.expect("a connection");
            let r = sqlx::raw_sql(UNDO).execute(&mut *conn).await;
            sqlx::raw_sql("ROLLBACK")
                .execute(&mut *conn)
                .await
                .expect("end the refused undo's transaction");
            drop(conn);
            assert_eq!(
                r.as_ref().err().and_then(sqlstate).as_deref(),
                Some("55000"),
                "{why}: {r:?}"
            );
            assert_eq!(catalog(&pool).await, was, "{why}: nothing changed");
        }
    };
    let wipe = "BEGIN; SET LOCAL session_replication_role = replica; \
                DELETE FROM agent_prompt_snapshot_parts; DELETE FROM agent_prompt_snapshots; \
                COMMIT;";
    for (why, doc) in [
        (
            "a part of another name",
            json!({"parts": {"system_prompt": blob("x")}, "in_prompt": {}}),
        ),
        (
            "a refused part of another name",
            json!({"parts": {"system_prompt": {"refused": true}}, "in_prompt": {}}),
        ),
        (
            "other host metadata",
            json!({"parts": {}, "host_meta": {"product": "p"}, "in_prompt": {}}),
        ),
    ] {
        register_raw(&pool, random32(), None, "g", doc)
            .await
            .expect("register");
        refused(why).await;
        sqlx::raw_sql(wipe).execute(&pool).await.expect("wipe");
    }

    let sig = RESTATED[8];
    let def: String = sqlx::query_scalar("SELECT pg_get_functiondef(to_regprocedure($1))")
        .bind(sig)
        .fetch_one(&pool)
        .await
        .expect("the definition");
    sqlx::raw_sql(&def.replacen("AS $function$", "AS $function$-- later\n", 1))
        .execute(&pool)
        .await
        .expect("re-state");
    refused("a later re-statement").await;
    sqlx::raw_sql(&def).execute(&pool).await.expect("restore");

    // POSITIVE CONTROL: a null of the two old values is one the columns hold.
    let doc = json!({"parts": {}, "in_prompt": {},
                     "host_meta": {"runner_version": null, "host_sha": "abc"}});
    let held = register_raw(&pool, random32(), None, "g", doc)
        .await
        .expect("register");

    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert_eq!(catalog(&pool).await, below, "run {run}");
        let host: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT runner_version, host_sha FROM agent_prompt_snapshots WHERE id = $1",
        )
        .bind(held.snapshot_id)
        .fetch_one(&pool)
        .await
        .expect("the held snapshot");
        assert_eq!(host, (None, Some("abc".to_string())), "run {run}");
    }
}

/// Over a body it was not written from 459 refuses 55000 naming it and applies
/// nothing. POSITIVE CONTROL: over the exact body it applies.
#[sqlx::test(migrations = false)]
async fn migration_459_refuses_to_restate_a_body_it_was_not_written_from(pool: PgPool) {
    migrate_below(&pool, 459).await.expect("migrate below 459");
    let def: String = sqlx::query_scalar("SELECT pg_get_functiondef(to_regprocedure($1))")
        .bind(RESTATED[5])
        .fetch_one(&pool)
        .await
        .expect("the definition");
    let changed = def.replacen("AS $function$", "AS $function$-- in between\n", 1);
    assert_ne!(changed, def, "CALIBRATION");
    sqlx::raw_sql(&changed)
        .execute(&pool)
        .await
        .expect("re-state");
    let err = migrate_below(&pool, 460).await.expect_err("another body");
    assert!(
        err.contains("55000") && err.contains("epigraph_role_derived_memberships"),
        "{err}"
    );
    assert_459_absent(&pool, "another body").await;
    sqlx::raw_sql(&def).execute(&pool).await.expect("restore");
    migrate_below(&pool, 460).await.expect("CONTROL: the body");
}

/// A registration in flight holds the operator-links advisory lock and has
/// read the snapshots; it inserts its blobs next. The migration, and then the
/// undo, started at that moment wait for it instead of deadlocking (40P01):
/// its insert succeeds, it commits, and then they apply. They wait AT the
/// advisory lock, holding and queueing for no table, so readers go on.
#[sqlx::test(migrations = false)]
async fn a_registration_in_flight_delays_the_migration_and_the_undo_and_is_not_broken(
    pool: PgPool,
) {
    migrate_below(&pool, 459).await.expect("migrate below 459");
    seed(&pool, APPROVED).await;
    let url = fixture::database_url_for(&pool).await;
    for (what, fill) in [("the migration", "ab"), ("the undo", "cd")] {
        let mut registering = sqlx::PgConnection::connect(&url).await.expect("connect");
        sqlx::raw_sql(
            "BEGIN; SELECT pg_advisory_xact_lock(hashtext('epigraph.operator_links')); \
             SELECT count(*) FROM agent_prompt_snapshots;",
        )
        .execute(&mut registering)
        .await
        .expect("the first half of a registration");
        let schema_change = async {
            if what == "the migration" {
                migrate_below(&pool, 460).await
            } else {
                sqlx::raw_sql(UNDO)
                    .execute(&pool)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
        };
        let registration = async {
            let mut waiting = false;
            for _ in 0..200 {
                waiting = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d \
                                       ON d.oid = l.database \
                                     WHERE NOT l.granted AND l.locktype = 'advisory' \
                                       AND d.datname = current_database())",
                )
                .fetch_one(&pool)
                .await
                .expect("pg_locks");
                if waiting {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(waiting, "{what} waits at the lock, before any table");
            sqlx::query(
                "INSERT INTO agent_prompt_blobs (blob_hash, codec, raw_size, content) \
                 VALUES (decode(repeat($1, 32), 'hex'), 'zstd', 1, '\\x28b52ffd00'::bytea)",
            )
            .bind(fill)
            .execute(&mut registering)
            .await
            .unwrap_or_else(|e| panic!("{what} broke the registration: {e}"));
            sqlx::query("COMMIT")
                .execute(&mut registering)
                .await
                .expect("the registration commits");
        };
        let (changed, ()) = tokio::join!(schema_change, registration);
        changed.unwrap_or_else(|e| panic!("{what}: {e}"));
        let blobs: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agent_prompt_blobs WHERE blob_hash = decode(repeat($1, 32), 'hex')",
        )
        .bind(fill)
        .fetch_one(&pool)
        .await
        .expect("blobs");
        assert_eq!(blobs, 1, "{what} kept the registration's blob");
    }
}
