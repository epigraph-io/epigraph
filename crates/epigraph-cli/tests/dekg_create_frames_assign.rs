//! The frame-assignment write of `dekg migrate create-frames`
//! (`epigraph_cli::dekg_frames::assign_claims_to_frame`), driven with a fixed
//! cluster assignment on a `#[sqlx::test]` database migrated 001 -> head, so
//! no embeddings or clustering are needed (backlog 02612a76). Which hypothesis
//! a claim is given is `nearest_hypothesis`, tested beside it and end to end
//! in `tests/dekg_migrate_verbs.rs`.
//!
//! What is pinned:
//!
//! * the returned count is rows written: a claim already bound to the frame
//!   (`ON CONFLICT DO NOTHING`) is not counted, and its existing binding is
//!   left as it was;
//! * a failing insert is an error, not a skip: a frame id that does not exist
//!   fails the call, and a bad row in the middle of a cluster leaves none of
//!   the cluster's bindings;
//! * an index the frame does not have, and so any index of a frame with no
//!   hypotheses, is refused before anything is written;
//! * the one call site in `src/bin/dekg.rs` adds the returned count to the
//!   command's `claims_assigned` and propagates the error with `.await?`
//!   (a source check; `tests/dekg_migrate_verbs.rs` runs the whole command
//!   end to end).
//!
//! # Verified to fail
//!
//! Counting the assignments passed in instead of the rows written fails
//! `conflicting_binding_is_not_counted`; discarding a failed insert fails
//! `missing_frame_aborts` and `bad_row_mid_cluster_binds_nothing`; one insert
//! per claim outside a transaction fails the latter alone.
//! Swallowing the error at the call site
//! (`.await.unwrap_or(0)`) or dropping the count there (`let _n = ...`) fails
//! `create_frames_call_site_counts_and_propagates`.

use epigraph_cli::dekg_frames::assign_claims_to_frame;
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'dekg-create-frames-test', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

async fn seed_frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses) \
         VALUES ($1, 'dekg create-frames test frame', ARRAY['H0', 'H1']) RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id) \
         VALUES ($1, sha256($1::bytea), 0.5, $2) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// One call of `assign_claims_to_frame` on a plain connection, outside any
/// transaction, so what it wrote before a failure can be read afterwards.
async fn assign(
    pool: &PgPool,
    frame: Uuid,
    assignments: &[(Uuid, usize)],
    hypothesis_count: usize,
) -> anyhow::Result<u64> {
    let mut conn = pool.acquire().await.expect("connection");
    assign_claims_to_frame(&mut conn, frame, assignments, hypothesis_count).await
}

/// The stored `hypothesis_index` of `(claim, frame)`, or `None` when the
/// binding does not exist.
async fn binding(pool: &PgPool, claim: Uuid, frame: Uuid) -> Option<Option<i32>> {
    sqlx::query_scalar(
        "SELECT hypothesis_index FROM claim_frames WHERE claim_id = $1 AND frame_id = $2",
    )
    .bind(claim)
    .bind(frame)
    .fetch_optional(pool)
    .await
    .expect("read claim_frames")
}

async fn bindings_of_frame(pool: &PgPool, frame: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM claim_frames WHERE frame_id = $1")
        .bind(frame)
        .fetch_one(pool)
        .await
        .expect("count claim_frames")
}

/// (a) A claim already bound to the frame is not counted, and its binding is
/// not overwritten; the new claims are written with the index they were given
/// and counted.
#[sqlx::test(migrations = "../../migrations")]
async fn conflicting_binding_is_not_counted(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let frame = seed_frame(&pool, "dekg-assign-conflict").await;
    let a = seed_claim(&pool, agent, "dekg assign claim A").await;
    let b = seed_claim(&pool, agent, "dekg assign claim B").await;
    let c = seed_claim(&pool, agent, "dekg assign claim C").await;

    // A is already bound, with an index the call would never write.
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 7)",
    )
    .bind(a)
    .bind(frame)
    .execute(&pool)
    .await
    .expect("pre-bind A");

    let written = assign(&pool, frame, &[(a, 0), (b, 1), (c, 0)], 2)
        .await
        .expect("assign");

    assert_eq!(
        written, 2,
        "B and C were written; the conflicting A binding must not be counted"
    );
    assert_eq!(
        binding(&pool, a, frame).await,
        Some(Some(7)),
        "A's existing binding is left as it was"
    );
    assert_eq!(
        binding(&pool, b, frame).await,
        Some(Some(1)),
        "B is bound to the hypothesis it was given"
    );
    assert_eq!(
        binding(&pool, c, frame).await,
        Some(Some(0)),
        "C is bound to the hypothesis it was given"
    );
    assert_eq!(bindings_of_frame(&pool, frame).await, 3);
}

/// (b) A frame id that does not exist fails the call; nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn missing_frame_aborts(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let a = seed_claim(&pool, agent, "dekg assign missing-frame A").await;
    let b = seed_claim(&pool, agent, "dekg assign missing-frame B").await;
    let missing = Uuid::new_v4();

    let got = assign(&pool, missing, &[(a, 0), (b, 1)], 2).await;

    match got {
        Err(e) => assert!(
            format!("{e:#}").contains("insert claim_frames assignment"),
            "the error names the failed write: {e:#}"
        ),
        Ok(n) => panic!("a frame id that does not exist must fail the call, got Ok({n})"),
    }
    assert_eq!(bindings_of_frame(&pool, missing).await, 0);
}

/// (c) A bad row in the middle of a cluster fails the call, and neither the
/// good row before it nor the one after it is bound.
#[sqlx::test(migrations = "../../migrations")]
async fn bad_row_mid_cluster_binds_nothing(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let frame = seed_frame(&pool, "dekg-assign-mid-cluster").await;
    let a = seed_claim(&pool, agent, "dekg assign mid-cluster A").await;
    let c = seed_claim(&pool, agent, "dekg assign mid-cluster C").await;
    let no_such_claim = Uuid::new_v4();

    let got = assign(&pool, frame, &[(a, 0), (no_such_claim, 1), (c, 0)], 2).await;

    assert!(
        got.is_err(),
        "a claim id that does not exist must fail the call, got {got:?}"
    );
    assert_eq!(bindings_of_frame(&pool, frame).await, 0);
}

/// An index the frame does not have is refused before any insert, the valid
/// assignment in front of it included.
#[sqlx::test(migrations = "../../migrations")]
async fn an_index_past_the_hypotheses_is_refused(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let frame = seed_frame(&pool, "dekg-assign-out-of-range").await;
    let a = seed_claim(&pool, agent, "dekg assign out-of-range A").await;
    let b = seed_claim(&pool, agent, "dekg assign out-of-range B").await;

    let got = assign(&pool, frame, &[(a, 1), (b, 2)], 2).await;

    assert!(got.is_err(), "index 2 of 2 must be refused, got {got:?}");
    assert_eq!(bindings_of_frame(&pool, frame).await, 0);
}

/// A frame with no hypotheses is refused before any insert.
#[sqlx::test(migrations = "../../migrations")]
async fn zero_hypotheses_is_refused(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let frame = seed_frame(&pool, "dekg-assign-zero-hypotheses").await;
    let a = seed_claim(&pool, agent, "dekg assign zero-hypotheses A").await;

    let got = assign(&pool, frame, &[(a, 0)], 0).await;

    assert!(got.is_err(), "zero hypotheses must be refused, got {got:?}");
    assert_eq!(bindings_of_frame(&pool, frame).await, 0);
}

/// The binary's one call of `assign_claims_to_frame` must add the returned
/// count to `claims_assigned` and propagate the error with `?` to `main`
/// (which returns `Result`, so the command exits non-zero). The tests above pin
/// the library function; this pins the call site, whose error path they cannot
/// reach: the end-to-end run in `tests/dekg_migrate_verbs.rs` only sees a
/// clustering whose writes all succeed, or fail as a whole. A source check, so
/// it runs without a database.
#[test]
fn create_frames_call_site_counts_and_propagates() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/dekg.rs"))
        .expect("read src/bin/dekg.rs");
    let needle = "assign_claims_to_frame(";
    let starts: Vec<usize> = src.match_indices(needle).map(|(i, _)| i).collect();
    assert_eq!(
        starts.len(),
        1,
        "dekg.rs calls assign_claims_to_frame exactly once; update this check if that changes"
    );
    let start = starts[0];

    // The statement head: from the previous statement boundary to the call.
    let head_from = src[..start].rfind([';', '{', '}']).map_or(0, |i| i + 1);
    let head: String = src[head_from..start]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(
        head, "claims_assigned+=epigraph_cli::dekg_frames::",
        "the returned count must be added to claims_assigned"
    );

    // The statement tail: after the call's matching `)` up to the `;`.
    let open = start + needle.len() - 1;
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in src[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close.expect("matching ) of the assign_claims_to_frame call");
    let end = close + src[close..].find(';').expect("; ending the call statement");
    let tail: String = src[close + 1..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(
        tail, ".await?",
        "the insert error must propagate with `?`, not be swallowed or defaulted"
    );
}

/// Put `claim` in the review state `state` (migration 417), as a stage or a
/// decision leaves it.
async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = '{state}', \
                candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
          WHERE id = '{claim}'; \
         RESET session_replication_role;"
    ))
    .execute(pool)
    .await
    .expect("set the review state");
}

/// A frame quotes and binds committed claims only.
#[sqlx::test(migrations = "../../migrations")]
async fn only_committed_claims_qualify(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let mut claims = Vec::new();
    for state in ["committed", "candidate", "rejected"] {
        let claim = seed_claim(&pool, agent, &format!("dekg qualifying, {state}")).await;
        set_review_state(&pool, claim, state).await;
        claims.push(claim);
    }
    let mut tx = pool.begin().await.expect("begin");
    let locked = epigraph_cli::dekg_frames::lock_qualifying_claims(&mut tx, &claims)
        .await
        .expect("lock_qualifying_claims");
    assert_eq!(locked.into_iter().collect::<Vec<_>>(), vec![claims[0]]);
}
