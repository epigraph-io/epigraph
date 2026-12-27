//! Migration 424: a re-sent prompt frame that differs from the frame stored
//! under its hash is resolved, not silently dropped (backlog 510d3fe3).
//!
//! The database runs neither zstd nor BLAKE3, so it cannot tell a frame of the
//! same text compressed differently (which must be accepted) from a frame of
//! other text under the same key (which must not be). Only a writer that
//! decompresses can. 424 gives the attestor the stored frame when, and only
//! when, it differs from the caller's, and lets a writer that has reconciled
//! its document say so:
//!
//! * `AgentIdentityRepository::register` reads each stored frame first. One
//!   that does not decode to its key refuses the registration, writing
//!   nothing; one that does is the same text, and the stored bytes are re-sent;
//! * a document marked `frames_reconciled` with a frame that still differs
//!   from the stored one (another writer stored a frame in between) is refused
//!   `AID11`, writing nothing;
//! * an unmarked document (a writer that does not reconcile) keeps today's
//!   behaviour, the stored frame wins, but the conflict is recorded as one
//!   `agent.identity_prompt_frame_conflict` security event, once per identity,
//!   group folder and set of conflicting frames, in a family only a definer
//!   can write;
//! * the stored-frame read is the attestor's alone;
//! * 424 refuses to apply over a registration body it was not written from,
//!   and its undo restores 388's body and drops the read.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{AgentIdentityRepository, IdentityRegistration, PromptFile};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeMap;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const ATTESTOR: &str = "epigraph_identity_attestor";
const REGISTER_SIG: &str =
    "public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)";
const READ_SIG: &str = "public.epigraph_agent_prompt_stored_frame(bytea, bytea)";
const CONFLICT_EVENT: &str = "agent.identity_prompt_frame_conflict";

/// The group file every test stores: long and repetitive enough that zstd
/// levels 1 and 19 produce different frames (a short file is stored raw, the
/// same at every level).
fn text() -> Vec<u8> {
    prompt("one")
}

/// A different text of the same length.
fn other() -> Vec<u8> {
    prompt("two")
}

fn prompt(version: &str) -> Vec<u8> {
    (0..200)
        .map(|i| {
            format!(
                "rule {i}: the group prompt, version {version}, clause {}\n",
                i * 7 % 13
            )
        })
        .collect::<String>()
        .into_bytes()
}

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

fn frame(raw: &[u8], level: i32) -> Vec<u8> {
    zstd::bulk::compress(raw, level).expect("compress")
}

/// The registration `register` would send for `key` with `text()` as the group
/// file.
fn identity(key: [u8; 32]) -> IdentityRegistration {
    IdentityRegistration {
        identity_pubkey: key,
        parent_agent_id: None,
        model: "model-x".into(),
        prompt_hash: blake3::hash(&key).to_hex().to_string(),
        context_key: "g-frames".into(),
        group_id: None,
        signing_pubkey: None,
        parts: BTreeMap::from([("group_claude_md".to_string(), PromptFile::Stored(text()))]),
        in_prompt: json!({"group_claude_md": true}),
        host_meta: json!({}),
    }
}

/// A raw document storing `content` as the group file under `text()`'s key and
/// size, whatever `content` decodes to.
fn document(content: &[u8]) -> Value {
    json!({
        "identity_md": null,
        "global_claude_md": null,
        "group_claude_md": {
            "blob_hash": blake3::hash(&text()).to_hex().to_string(),
            "raw_size": text().len(),
            "codec": "zstd",
            "content": hex::encode(content),
        },
        "learned_md": null,
        "in_prompt": {"group_claude_md": true},
    })
}

async fn register(pool: &PgPool, key: [u8; 32]) -> Result<epigraph_db::IdentityRegistered, String> {
    let reg = identity(key);
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r = AgentIdentityRepository::register(&mut conn, &reg).await;
        (conn, r)
    })
    .await
    .map_err(|e| e.to_string())
}

/// `doc` straight through the definer, as a writer that builds its own
/// document does: `Ok(agent_id)`, or the refusal's SQLSTATE.
async fn register_raw(pool: &PgPool, key: [u8; 32], doc: Value) -> Result<Uuid, String> {
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r = sqlx::query_scalar::<_, Uuid>(
            "SELECT agent_id FROM public.epigraph_register_agent_identity($1, NULL, 'model-x', \
             $2, 'g-frames', NULL, $3)",
        )
        .bind(key.as_slice())
        .bind(blake3::hash(&key).to_hex().to_string())
        .bind(doc)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
    .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))
}

async fn stored_frame(pool: &PgPool) -> Vec<u8> {
    sqlx::query_scalar("SELECT content FROM agent_prompt_blobs WHERE blob_hash = $1")
        .bind(blake3::hash(&text()).as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .expect("the stored blob")
}

async fn agent_exists(pool: &PgPool, key: [u8; 32]) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE public_key = $1)")
        .bind(key.as_slice())
        .fetch_one(pool)
        .await
        .expect("agents")
}

async fn conflict_events(pool: &PgPool) -> Vec<(Option<Uuid>, Value)> {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events WHERE event_type = $1 \
          ORDER BY created_at",
    )
    .bind(CONFLICT_EVENT)
    .fetch_all(pool)
    .await
    .expect("security_events")
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

// ─────────────────────────────────────────────────────────────────────────
// The registration path
// ─────────────────────────────────────────────────────────────────────────

/// A frame of `other()` stored under `text()`'s key (an encoder fault in a writer
/// that does not verify) refuses a later registration of `text()`, which writes
/// nothing: the stored frame is append-only, so accepting would record a
/// snapshot whose file can never be read back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stored_frame_that_does_not_decode_to_its_key_refuses_the_re_registration(pool: PgPool) {
    assert_eq!(text().len(), other().len(), "CALIBRATION: the sizes agree");
    let bad = frame(&other(), 3);
    register_raw(&pool, random32(), document(&bad))
        .await
        .expect("CALIBRATION: an unverifying writer stores the bad frame");
    assert_eq!(stored_frame(&pool).await, bad);

    let key = random32();
    let err = register(&pool, key)
        .await
        .expect_err("the stored frame does not decode to its key");
    assert!(
        err.contains("group_claude_md") && err.contains("stored"),
        "the refusal names the file and the stored frame: {err}"
    );
    assert!(!agent_exists(&pool, key).await, "nothing was written");
    assert_eq!(
        stored_frame(&pool).await,
        bad,
        "the stored frame is untouched"
    );
}

/// `text()` stored by another encoder (level 1, not the repository's level) is
/// the same file: the registration is accepted, keeps the stored frame, and
/// records no conflict (the repository re-sends the stored bytes).
#[sqlx::test(migrations = "../../migrations")]
async fn the_same_text_compressed_differently_is_accepted_and_the_stored_frame_kept(pool: PgPool) {
    let fast = frame(&text(), 1);
    assert_ne!(fast, frame(&text(), 19), "CALIBRATION: the frames differ");
    register_raw(&pool, random32(), document(&fast))
        .await
        .expect("store the level-1 frame");

    let r = register(&pool, random32())
        .await
        .expect("the same text, compressed differently, is accepted");
    assert!(r.agent_created && r.snapshot_created);
    let named: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT blob_hash FROM agent_prompt_snapshot_parts \
              WHERE snapshot_id = $1 AND part_name = 'group_claude_md'",
    )
    .bind(r.snapshot_id)
    .fetch_one(&pool)
    .await
    .expect("the snapshot");
    assert_eq!(
        named.as_deref(),
        Some(blake3::hash(&text()).as_bytes().as_slice())
    );
    assert_eq!(stored_frame(&pool).await, fast, "the stored frame is kept");
    assert!(
        conflict_events(&pool).await.is_empty(),
        "a reconciled registration records no conflict"
    );
}

/// A document marked `frames_reconciled` whose frame still differs from the
/// stored one is refused AID11 and writes nothing. POSITIVE CONTROL: the same
/// document carrying the stored bytes registers. A non-boolean mark is 22023.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reconciled_document_is_refused_a_frame_that_differs_from_the_stored_one(pool: PgPool) {
    let fast = frame(&text(), 1);
    register_raw(&pool, random32(), document(&fast))
        .await
        .expect("store the level-1 frame");

    let mut differs = document(&frame(&text(), 19));
    differs["frames_reconciled"] = json!(true);
    let key = random32();
    assert_eq!(
        register_raw(&pool, key, differs).await.err().as_deref(),
        Some("AID11"),
        "a reconciled document must carry the stored bytes"
    );
    assert!(!agent_exists(&pool, key).await, "nothing was written");
    assert!(
        conflict_events(&pool).await.is_empty(),
        "a refusal records nothing"
    );

    let mut malformed = document(&fast);
    malformed["frames_reconciled"] = json!("yes");
    assert_eq!(
        register_raw(&pool, key, malformed).await.err().as_deref(),
        Some("22023")
    );

    let mut same = document(&fast);
    same["frames_reconciled"] = json!(true);
    register_raw(&pool, key, same)
        .await
        .expect("the stored bytes register");
    assert!(agent_exists(&pool, key).await);
}

/// An unmarked document (a writer that does not reconcile) keeps 388's
/// behaviour, the stored frame wins and the registration succeeds, but the
/// conflict is recorded once, naming the file, its key and both frames'
/// SHA-256. Re-sending the stored bytes records nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreconciled_conflicting_frame_is_recorded(pool: PgPool) {
    let fast = frame(&text(), 1);
    let slow = frame(&text(), 19);
    register_raw(&pool, random32(), document(&fast))
        .await
        .expect("store the level-1 frame");

    let agent = register_raw(&pool, random32(), document(&slow))
        .await
        .expect("an unmarked conflicting frame is accepted");
    assert_eq!(stored_frame(&pool).await, fast, "the stored frame wins");
    let events = conflict_events(&pool).await;
    assert_eq!(events.len(), 1, "one conflict, recorded once: {events:?}");
    assert_eq!(events[0].0, Some(agent));
    assert_eq!(
        events[0].1["files"],
        json!([{
            "file": "group_claude_md",
            "blob_hash": blake3::hash(&text()).to_hex().to_string(),
            "stored_frame_sha256": sha256_hex(&fast),
            "sent_frame_sha256": sha256_hex(&slow),
        }])
    );

    register_raw(&pool, random32(), document(&fast))
        .await
        .expect("the stored bytes again");
    assert_eq!(
        conflict_events(&pool).await.len(),
        1,
        "an equal frame is no conflict"
    );
}

/// A writer that does not reconcile and re-registers on every spawn records a
/// conflict once, not on every spawn. A conflict inside a snapshot that
/// already exists is still recorded the first time it is seen: the same
/// identity stores a frame, then sends a different one in the same state (no
/// new snapshot), which is how a bad frame stored at an identity's first
/// registration meets a good one. A further, different frame is recorded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeated_unreconciled_conflict_is_recorded_once(pool: PgPool) {
    let key = random32();
    let fast = frame(&text(), 1);
    let slow = frame(&text(), 19);
    let mid = frame(&text(), 5);
    assert!(
        fast != slow && slow != mid && fast != mid,
        "three distinct frames"
    );
    let agent = register_raw(&pool, key, document(&fast))
        .await
        .expect("the first registration stores the level-1 frame");
    assert!(conflict_events(&pool).await.is_empty());

    assert_eq!(
        register_raw(&pool, key, document(&slow)).await,
        Ok(agent),
        "the same identity in the same state"
    );
    let events = conflict_events(&pool).await;
    assert_eq!(
        events.len(),
        1,
        "a conflict in an existing snapshot is recorded: {events:?}"
    );
    assert_eq!(events[0].0, Some(agent));

    register_raw(&pool, key, document(&slow))
        .await
        .expect("the next spawn sends the same frame");
    assert_eq!(
        conflict_events(&pool).await.len(),
        1,
        "the same conflict again is not recorded again"
    );

    register_raw(&pool, key, document(&mid))
        .await
        .expect("a third frame");
    let events = conflict_events(&pool).await;
    assert_eq!(
        events.len(),
        2,
        "a different conflicting frame is recorded: {events:?}"
    );
    assert_eq!(
        events[1].1["files"][0]["sent_frame_sha256"],
        json!(sha256_hex(&mid))
    );
}

/// One `event` row written as the application role with no principal, which
/// `security_events_append` admits for any event type no family reserves.
async fn app_insert_event(pool: &PgPool, event: &'static str) -> Result<(), String> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        let r = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, false, '{}'::jsonb)",
        )
        .bind(event)
        .execute(&mut *conn)
        .await
        .map(|_| ());
        (conn, r)
    })
    .await
    .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))
}

/// The conflict event is in the registration's reserved `agent.identity_`
/// family, so a request DSN can neither forge a conflict nor pre-empt the
/// once-only record of a real one. The control: an unreserved type of the
/// same shape (the name 424 first used) is writable by the same session.
#[sqlx::test(migrations = "../../migrations")]
async fn the_conflict_event_is_written_by_the_definer_only(pool: PgPool) {
    assert_eq!(
        app_insert_event(&pool, "agent.prompt_frame_conflict").await,
        Ok(()),
        "control: the session may write an unreserved event"
    );
    assert_eq!(
        app_insert_event(&pool, CONFLICT_EVENT).await,
        Err("42501".to_owned()),
        "the conflict event is reserved to the definer"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// The stored-frame read
// ─────────────────────────────────────────────────────────────────────────

async fn read_as(
    pool: &PgPool,
    role: &str,
    hash: Vec<u8>,
    content: Vec<u8>,
) -> Result<Option<Vec<u8>>, String> {
    fixture::as_role(pool, role, |mut conn| async move {
        let r = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT public.epigraph_agent_prompt_stored_frame($1, $2)",
        )
        .bind(hash)
        .bind(content)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
    .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))
}

/// The attestor gets the stored frame only when it differs from the frame it
/// names; nothing for an unknown key or an equal frame; 22023 for a key that
/// is not 32 bytes or a missing frame. Every other role is refused 42501.
#[sqlx::test(migrations = "../../migrations")]
async fn the_stored_frame_is_read_by_the_attestor_only_and_only_when_it_differs(pool: PgPool) {
    let fast = frame(&text(), 1);
    let slow = frame(&text(), 19);
    let key = blake3::hash(&text()).as_bytes().to_vec();
    assert_eq!(
        read_as(&pool, ATTESTOR, key.clone(), slow.clone()).await,
        Ok(None),
        "nothing is stored yet"
    );
    register_raw(&pool, random32(), document(&fast))
        .await
        .expect("store the level-1 frame");

    assert_eq!(
        read_as(&pool, ATTESTOR, key.clone(), slow.clone()).await,
        Ok(Some(fast.clone()))
    );
    assert_eq!(
        read_as(&pool, ATTESTOR, key.clone(), fast.clone()).await,
        Ok(None),
        "an equal frame"
    );
    assert_eq!(
        read_as(&pool, ATTESTOR, key[..31].to_vec(), slow.clone()).await,
        Err("22023".into())
    );
    let null_frame = fixture::as_role(&pool, ATTESTOR, |mut conn| {
        let key = key.clone();
        async move {
            let r = sqlx::query_scalar::<_, Option<Vec<u8>>>(
                "SELECT public.epigraph_agent_prompt_stored_frame($1, NULL)",
            )
            .bind(key)
            .fetch_one(&mut *conn)
            .await;
            (conn, r)
        }
    })
    .await;
    assert_eq!(
        null_frame.err().and_then(|e| sqlstate(&e)).as_deref(),
        Some("22023")
    );
    for role in ["epigraph_app", "epigraph_maintenance"] {
        assert_eq!(
            read_as(&pool, role, key.clone(), slow.clone()).await,
            Err("42501".into()),
            "{role}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────
// The migration's precondition and its undo
// ─────────────────────────────────────────────────────────────────────────

fn up_to_below(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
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
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| format!("{e:?}"));
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

async fn applied(pool: &PgPool, version: i64) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
        .bind(version)
        .fetch_one(pool)
        .await
        .expect("_sqlx_migrations")
}

/// `(md5(prosrc), owner, acl)` of the registration.
async fn registration(pool: &PgPool) -> (String, String, Option<String>) {
    sqlx::query_as(
        "SELECT md5(p.prosrc), r.rolname::text, p.proacl::text \
           FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
          WHERE p.oid = to_regprocedure($1)",
    )
    .bind(REGISTER_SIG)
    .fetch_one(pool)
    .await
    .expect("the registration")
}

async fn has_read(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT to_regprocedure($1) IS NOT NULL")
        .bind(READ_SIG)
        .fetch_one(pool)
        .await
        .expect("to_regprocedure")
}

/// Over a registration body it was not written from (388's plus one comment
/// line, standing in for a re-statement applied in between) 424 refuses 55000
/// and applies nothing. POSITIVE CONTROL: over 388's exact body it applies.
#[sqlx::test(migrations = false)]
async fn migration_424_refuses_to_restate_a_body_it_was_not_written_from(pool: PgPool) {
    migrate(&pool, &up_to_below(424))
        .await
        .expect("migrate below 424");
    let src: String =
        sqlx::query_scalar("SELECT prosrc FROM pg_proc WHERE oid = to_regprocedure($1)")
            .bind(REGISTER_SIG)
            .fetch_one(&pool)
            .await
            .expect("388's body");
    let rebody = |body: String| {
        let pool = pool.clone();
        async move {
            // pg_get_functiondef quotes the body with `$function$`.
            assert!(!body.contains("$function$"));
            let def: String = sqlx::query_scalar(
                "SELECT replace(pg_get_functiondef(to_regprocedure($1)), p.prosrc, $2) \
                   FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
            )
            .bind(REGISTER_SIG)
            .bind(body)
            .fetch_one(&pool)
            .await
            .expect("the definition");
            sqlx::raw_sql(&def).execute(&pool).await.expect("re-body");
        }
    };
    rebody(format!("{src}-- an out-of-order re-statement\n")).await;
    let err = migrate(&pool, &up_to_below(425))
        .await
        .expect_err("424 refuses a body it was not written from");
    assert!(
        err.contains("55000") && err.contains("epigraph_register_agent_identity"),
        "the refusal names the body: {err}"
    );
    assert!(!applied(&pool, 424).await, "a refused 424 is not recorded");
    assert!(!has_read(&pool).await, "a refused 424 changes nothing");

    rebody(src).await;
    migrate(&pool, &up_to_below(425))
        .await
        .expect("over 388's exact body, 424 applies");
    assert!(has_read(&pool).await);
}

/// The undo restores 388's registration (md5, owner and ACL) and drops the
/// stored-frame read; a second run changes nothing. 424 itself keeps the
/// registration's owner and ACL.
#[sqlx::test(migrations = false)]
async fn the_424_undo_restores_the_registration_and_drops_the_read(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/424-undo.sql");
    migrate(&pool, &up_to_below(424))
        .await
        .expect("migrate below 424");
    let before = registration(&pool).await;
    migrate(&pool, &up_to_below(425)).await.expect("apply 424");
    let after = registration(&pool).await;
    assert_ne!(
        after.0, before.0,
        "CALIBRATION: 424 re-states the registration"
    );
    assert_eq!(
        (&after.1, &after.2),
        (&before.1, &before.2),
        "424 keeps the registration's owner and ACL"
    );
    assert!(has_read(&pool).await, "CALIBRATION: 424 adds the read");
    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert_eq!(registration(&pool).await, before, "run {run}: 388's body");
        assert!(!has_read(&pool).await, "run {run}: the read is gone");
    }

    // A later re-statement (here: 388's body with one comment line more) is
    // neither 424's body nor 388's, so the undo refuses and changes nothing.
    sqlx::raw_sql(
        "DO $$ BEGIN EXECUTE replace(pg_get_functiondef(to_regprocedure(\
         'public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)')), \
         'AS $function$', 'AS $function$-- a later re-statement' || chr(10)); END $$",
    )
    .execute(&pool)
    .await
    .expect("re-state the registration");
    let restated = registration(&pool).await;
    assert_ne!(restated.0, before.0, "CALIBRATION: the body changed");
    let mut conn = pool.acquire().await.expect("a connection");
    let refused = sqlx::raw_sql(UNDO).execute(&mut *conn).await;
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the refused undo's transaction");
    drop(conn);
    assert_eq!(
        refused.as_ref().err().and_then(sqlstate).as_deref(),
        Some("55000"),
        "the undo refuses a body it did not come from: {refused:?}"
    );
    assert_eq!(
        registration(&pool).await,
        restated,
        "the refused undo changed nothing"
    );
}
