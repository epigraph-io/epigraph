#![cfg(feature = "db")]
//! `POST /api/v1/submit/packet`'s idempotency key is answered from a durable,
//! per-principal record written on the submit's own transaction (migration
//! 380, backlog 7849aac6), on the APPLICATION ROLE through a viewer-stamped
//! `ScopedPool`, as the server runs.
//!
//! * `concurrent_submits_of_one_key_write_one_claim_set_and_answer_alike`:
//!   two submits of one key from one principal, in flight together, write one
//!   claim, one trace and one evidence row, and both answers carry the same
//!   claim, trace and (non-empty) evidence ids. The race is forced, not hoped
//!   for: the claim's de-duplication lock is held on a side connection until
//!   both requests are waiting on a lock, then released.
//! * `a_retry_on_a_new_app_state_is_answered_with_the_stored_response`: the
//!   same key on a NEW `AppState` (a restart; same database) is answered with
//!   the first submit's ids, evidence included, and a repeat of the key with
//!   different content writes nothing.
//! * `the_same_key_from_another_principal_is_another_submission`: principal B
//!   reusing principal A's key gets its own claim, and is never answered with
//!   A's response.
//! * `a_record_committed_while_the_submit_waits_on_its_key_answers_it_unwritten`
//!   and `a_record_committed_after_the_key_check_rolls_the_submit_back` pin
//!   the route's two answers to a record of the key on their own (test 1
//!   passes with either removed, as the other gives the same result): the
//!   check under the key's lock answers before any write, and a record that
//!   commits after that check makes the submit's own record INSERT conflict,
//!   rolls its writes back and answers with the record.
//!
//! Red on the code before 380 (the per-process in-memory map): in the first
//! two tests the second answer is a claim de-duplication with an EMPTY
//! `evidence_ids` (and in the second, the different content is written as a
//! new claim). The third is a guard: the old map was per principal too; the
//! database half of the isolation (B cannot read A's row by any query) is in
//! `epigraph-db/tests/submit_idempotency_records.rs`.

mod viewer_fixture;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::submit::{submit_packet, EpistemicPacket, SubmitPacketResponse};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_human_operator};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

/// The `claims:write` scope the handler takes as its first extractor; a
/// direct handler call stands in for the bearer middleware.
fn write_scope() -> epigraph_api::middleware::bearer::RequireScopeWrite {
    let principal = Uuid::new_v4();
    epigraph_api::middleware::bearer::RequireScopeWrite(
        epigraph_api::middleware::bearer::AuthContext {
            client_id: principal,
            agent_id: Some(principal),
            owner_id: Some(principal),
            client_type: epigraph_api::middleware::ClientType::Service,
            scopes: vec!["claims:write".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        },
    )
}

/// A self-authored packet with one evidence item and `key`.
fn packet(author: Uuid, content: &str, key: &str) -> EpistemicPacket {
    let evidence = format!("evidence for {content}");
    let evidence_hash = epigraph_crypto::ContentHasher::to_hex(
        &epigraph_crypto::ContentHasher::hash(evidence.as_bytes()),
    );
    serde_json::from_value(serde_json::json!({
        "claim": {
            "content": content, "initial_truth": 0.7, "agent_id": author,
            "idempotency_key": key
        },
        "evidence": [{
            "content_hash": evidence_hash,
            "evidence_type": {
                "type": "observation",
                "observed_at": chrono::Utc::now(),
                "method": "idempotency probe",
                "location": null
            },
            "raw_content": evidence,
            "signature": null
        }],
        "reasoning_trace": {
            "methodology": "deductive",
            "inputs": [{"type": "evidence", "index": 0}],
            "confidence": 0.7,
            "explanation": "idempotency probe",
            "signature": null
        },
        "signature": "0".repeat(128)
    }))
    .expect("a well-formed packet")
}

/// Submit as `caller` (resolved fresh, as each request's viewer is).
async fn submit(
    state: &AppState,
    pool: &PgPool,
    caller: Uuid,
    packet: EpistemicPacket,
) -> SubmitPacketResponse {
    let viewer = Viewer::resolve(pool, caller).await.expect("viewer");
    let resp = submit_packet(
        write_scope(),
        ViewerExtractor(viewer),
        State(state.clone()),
        Ok(Json(packet)),
    )
    .await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, StatusCode::CREATED, "{body}");
    serde_json::from_str(&body).unwrap_or_else(|e| panic!("a submit response ({e}): {body}"))
}

/// `(claims, traces, evidence rows)` written for `content`, on the superuser
/// pool.
async fn written(pool: &PgPool, content: &str) -> (i64, i64, i64) {
    let hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims WHERE content_hash = $1), \
                (SELECT count(*) FROM reasoning_traces t JOIN claims c ON c.id = t.claim_id \
                  WHERE c.content_hash = $1), \
                (SELECT count(*) FROM evidence e JOIN claims c ON c.id = e.claim_id \
                  WHERE c.content_hash = $1)",
    )
    .bind(hash.as_slice())
    .fetch_one(pool)
    .await
    .expect("count the writes")
}

/// Backends of this database waiting on a heavyweight lock (advisory locks
/// included), other than `except`.
async fn lock_waiters(pool: &PgPool, except: i32) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity \
          WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> $1",
    )
    .bind(except)
    .fetch_one(pool)
    .await
    .expect("pg_stat_activity")
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_submits_of_one_key_write_one_claim_set_and_answer_alike(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "idem-concurrent").await;
    let state = app_role_state(&pool).await;
    let content = format!("concurrent keyed submit {}", Uuid::new_v4());
    let key = format!("concurrent-{}", Uuid::new_v4());

    // Hold the claim's (content_hash, agent) de-duplication lock, the one
    // `ClaimRepository::create_or_get` takes, on a side connection, so neither
    // request can finish before both are in flight.
    let mut holder = pool.acquire().await.expect("holder");
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .expect("pid");
    let hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
    sqlx::query(
        "SELECT pg_advisory_lock(hashtext('epigraph.claim_dedup'), \
                hashtext(encode($1, 'hex') || $2::text))",
    )
    .bind(hash.as_slice())
    .bind(a)
    .execute(&mut *holder)
    .await
    .expect("hold the claim de-duplication lock");

    let first = submit(&state, &pool, a, packet(a, &content, &key));
    let second = submit(&state, &pool, a, packet(a, &content, &key));
    let release = async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while lock_waiters(&pool, holder_pid).await < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "CALIBRATION: both requests never waited on a lock together; the race was \
                 not forced and this test would prove nothing"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        sqlx::query(
            "SELECT pg_advisory_unlock(hashtext('epigraph.claim_dedup'), \
                    hashtext(encode($1, 'hex') || $2::text))",
        )
        .bind(hash.as_slice())
        .bind(a)
        .execute(&mut *holder)
        .await
        .expect("release");
    };
    let (r1, r2, ()) = tokio::join!(first, second, release);

    assert_eq!(
        written(&pool, &content).await,
        (1, 1, 1),
        "one claim, one trace and one evidence row for two submits of one key"
    );
    assert_eq!(r1.claim_id, r2.claim_id, "the same claim");
    assert_eq!(r1.trace_id, r2.trace_id, "the same trace");
    assert_eq!(
        r1.evidence_ids.len(),
        1,
        "the first answer names its evidence"
    );
    assert_eq!(
        r1.evidence_ids, r2.evidence_ids,
        "both answers carry the evidence ids the one write created"
    );
    assert!(
        r1.was_duplicate != r2.was_duplicate,
        "exactly one answer is the replay: {} / {}",
        r1.was_duplicate,
        r2.was_duplicate
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_retry_on_a_new_app_state_is_answered_with_the_stored_response(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "idem-restart").await;
    let content = format!("keyed submit before a restart {}", Uuid::new_v4());
    let key = format!("restart-{}", Uuid::new_v4());

    let before = app_role_state(&pool).await;
    let first = submit(&before, &pool, a, packet(a, &content, &key)).await;
    assert!(!first.was_duplicate, "the first submit writes");
    assert_eq!(first.evidence_ids.len(), 1, "and names its evidence");
    drop(before);

    // A new process: a new AppState on the same database.
    let after = app_role_state(&pool).await;
    let retry = submit(&after, &pool, a, packet(a, &content, &key)).await;
    assert!(retry.was_duplicate, "the retry is a replay");
    assert_eq!(retry.claim_id, first.claim_id, "the same claim");
    assert_eq!(retry.trace_id, first.trace_id, "the same trace");
    assert_eq!(
        retry.evidence_ids, first.evidence_ids,
        "the stored response's evidence ids, not a de-duplication's empty list"
    );
    assert!(
        (retry.truth_value - first.truth_value).abs() < f64::EPSILON,
        "the same truth value"
    );
    assert_eq!(
        written(&pool, &content).await,
        (1, 1, 1),
        "nothing re-written"
    );

    // The key, not the content, names the submission: a repeat of it with
    // other content is answered with the stored response and writes nothing.
    let other = format!("other content under a used key {}", Uuid::new_v4());
    let reuse = submit(&after, &pool, a, packet(a, &other, &key)).await;
    assert_eq!(reuse.claim_id, first.claim_id, "the stored claim answers");
    assert_eq!(reuse.evidence_ids, first.evidence_ids);
    assert_eq!(
        written(&pool, &other).await,
        (0, 0, 0),
        "a replayed key writes no claim, trace or evidence"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_same_key_from_another_principal_is_another_submission(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "idem-principal-a").await;
    let (b, _) = seed_human_operator(&pool, "idem-principal-b").await;
    let state = app_role_state(&pool).await;
    let key = format!("shared-{}", Uuid::new_v4());
    let content_a = format!("A's keyed submit {}", Uuid::new_v4());
    let content_b = format!("B's keyed submit {}", Uuid::new_v4());

    let from_a = submit(&state, &pool, a, packet(a, &content_a, &key)).await;
    let from_b = submit(&state, &pool, b, packet(b, &content_b, &key)).await;
    assert!(
        !from_b.was_duplicate,
        "B's first use of the key is a submission"
    );
    assert_ne!(
        from_b.claim_id, from_a.claim_id,
        "B is not answered with A's claim"
    );
    assert_eq!(
        written(&pool, &content_b).await,
        (1, 1, 1),
        "B's packet is written"
    );

    // Each principal's repeat is answered with its own response.
    let again_b = submit(&state, &pool, b, packet(b, &content_b, &key)).await;
    let again_a = submit(&state, &pool, a, packet(a, &content_a, &key)).await;
    assert!(
        again_a.was_duplicate && again_b.was_duplicate,
        "both repeats replay"
    );
    assert_eq!(again_b.claim_id, from_b.claim_id);
    assert_eq!(again_b.evidence_ids, from_b.evidence_ids);
    assert_eq!(again_a.claim_id, from_a.claim_id);
    assert_eq!(again_a.evidence_ids, from_a.evidence_ids);

    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT principal_id, (response->>'claim_id')::uuid \
           FROM submit_idempotency_records WHERE idempotency_key = $1 ORDER BY created_at",
    )
    .bind(&key)
    .fetch_all(&pool)
    .await
    .expect("the records");
    let mut rows = rows;
    rows.sort();
    let mut expected = vec![(a, from_a.claim_id), (b, from_b.claim_id)];
    expected.sort();
    assert_eq!(
        rows, expected,
        "one record per principal, each its own claim"
    );
}

/// A response stored for `(principal, key)` behind the route's back, as a
/// submit on another process would have committed it: a sentinel claim, trace
/// and evidence id no write of this test makes. On the superuser pool.
async fn store_record_directly(pool: &PgPool, principal: Uuid, key: &str) -> SubmitPacketResponse {
    let stored = SubmitPacketResponse {
        claim_id: Uuid::new_v4(),
        truth_value: 0.42,
        trace_id: Some(Uuid::new_v4()),
        evidence_ids: vec![Uuid::new_v4()],
        was_duplicate: false,
        visibility: Some("private".to_string()),
        owner_group_id: Some(Uuid::new_v4()),
        visibility_note: None,
    };
    sqlx::query(
        "INSERT INTO submit_idempotency_records (principal_id, idempotency_key, response) \
         VALUES ($1, $2, $3)",
    )
    .bind(principal)
    .bind(key)
    .bind(serde_json::to_value(&stored).expect("serialize the sentinel"))
    .execute(pool)
    .await
    .expect("store the record directly");
    stored
}

/// The answer is `stored`, replayed: its ids and truth value, marked a
/// duplicate, placement dropped.
fn assert_replays(got: &SubmitPacketResponse, stored: &SubmitPacketResponse) {
    assert_eq!(got.claim_id, stored.claim_id, "the stored claim answers");
    assert_eq!(got.trace_id, stored.trace_id, "the stored trace answers");
    assert_eq!(
        got.evidence_ids, stored.evidence_ids,
        "the stored evidence answers"
    );
    assert!(
        (got.truth_value - stored.truth_value).abs() < f64::EPSILON,
        "the stored truth value"
    );
    assert!(got.was_duplicate, "a replay is marked a duplicate");
    assert!(
        got.visibility.is_none() && got.owner_group_id.is_none(),
        "a replay drops the placement fields"
    );
}

/// Take (`take = true`) or release, on `holder`, the claim's (content_hash,
/// agent) de-duplication lock `ClaimRepository::create_or_get` takes.
async fn dedup_lock(holder: &mut sqlx::PgConnection, take: bool, hash: &[u8], agent: Uuid) {
    let sql = if take {
        "SELECT pg_advisory_lock(hashtext('epigraph.claim_dedup'), \
                hashtext(encode($1, 'hex') || $2::text))"
    } else {
        "SELECT pg_advisory_unlock(hashtext('epigraph.claim_dedup'), \
                hashtext(encode($1, 'hex') || $2::text))"
    };
    sqlx::query(sql)
        .bind(hash)
        .bind(agent)
        .execute(&mut *holder)
        .await
        .expect("the claim de-duplication lock");
}

/// Wait until `n` backends other than `holder_pid` wait on a lock.
async fn await_waiters(pool: &PgPool, holder_pid: i32, n: i64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while lock_waiters(pool, holder_pid).await < n {
        assert!(
            std::time::Instant::now() < deadline,
            "CALIBRATION: the request never waited on a lock; the interleaving was not \
             forced and this test would prove nothing"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Step 2a of `persist_packet`, pinned on its own: a submit that waits on its
/// key's lock, while another transaction commits a record of the key, is
/// answered with that record BEFORE it reaches any write. The claim's
/// de-duplication lock stays held throughout, so a submit that went on to
/// write (no key lock, or no find under it) blocks there and the timeout
/// fails the test.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_committed_while_the_submit_waits_on_its_key_answers_it_unwritten(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "idem-key-lock").await;
    let state = app_role_state(&pool).await;
    let content = format!("keyed submit behind its key's lock {}", Uuid::new_v4());
    let key = format!("key-lock-{}", Uuid::new_v4());
    let hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());

    let mut holder = pool.acquire().await.expect("holder");
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .expect("pid");
    // The key's lock, as `SubmitIdempotencyRepository::lock` takes it (session
    // and transaction advisory locks share one key space).
    sqlx::query(
        "SELECT pg_advisory_lock(hashtext('epigraph.submit_idempotency'), \
                hashtext($1::text || ':' || $2))",
    )
    .bind(a)
    .bind(&key)
    .execute(&mut *holder)
    .await
    .expect("hold the key's lock");
    dedup_lock(&mut holder, true, hash.as_slice(), a).await;

    let request = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        submit(&state, &pool, a, packet(a, &content, &key)),
    );
    let other_process = async {
        await_waiters(&pool, holder_pid, 1).await;
        let stored = store_record_directly(&pool, a, &key).await;
        sqlx::query(
            "SELECT pg_advisory_unlock(hashtext('epigraph.submit_idempotency'), \
                    hashtext($1::text || ':' || $2))",
        )
        .bind(a)
        .bind(&key)
        .execute(&mut *holder)
        .await
        .expect("release the key's lock");
        stored
    };
    let (answer, stored) = tokio::join!(request, other_process);
    let answer = answer.expect(
        "the submit did not answer from the record found under its key's lock: it went on \
         towards its writes and blocked on the held claim de-duplication lock",
    );
    dedup_lock(&mut holder, false, hash.as_slice(), a).await;

    assert_replays(&answer, &stored);
    assert_eq!(
        written(&pool, &content).await,
        (0, 0, 0),
        "a submit answered under its key's lock writes nothing"
    );
}

/// Step 6a's conflict fallback: a record of the key that commits AFTER the
/// submit's check under the lock (written by a path that did not take the
/// key's lock) makes the submit's own record INSERT conflict; the submit is
/// answered with that record and its claim, trace and evidence roll back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_committed_after_the_key_check_rolls_the_submit_back(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "idem-conflict").await;
    let state = app_role_state(&pool).await;
    let content = format!("keyed submit overtaken by a record {}", Uuid::new_v4());
    let key = format!("conflict-{}", Uuid::new_v4());
    let hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());

    // Hold the claim's de-duplication lock: the request passes step 2a (no
    // record yet) and then waits here, inside its transaction.
    let mut holder = pool.acquire().await.expect("holder");
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .expect("pid");
    dedup_lock(&mut holder, true, hash.as_slice(), a).await;

    let request = submit(&state, &pool, a, packet(a, &content, &key));
    let other_process = async {
        await_waiters(&pool, holder_pid, 1).await;
        let stored = store_record_directly(&pool, a, &key).await;
        dedup_lock(&mut holder, false, hash.as_slice(), a).await;
        stored
    };
    let (answer, stored) = tokio::join!(request, other_process);

    assert_replays(&answer, &stored);
    assert_eq!(
        written(&pool, &content).await,
        (0, 0, 0),
        "the overtaken submit's claim, trace and evidence are rolled back"
    );
    let records: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM submit_idempotency_records \
          WHERE principal_id = $1 AND idempotency_key = $2",
    )
    .bind(a)
    .bind(&key)
    .fetch_one(&pool)
    .await
    .expect("count the records");
    assert_eq!(records, 1, "one record: the one that overtook the submit");
}
