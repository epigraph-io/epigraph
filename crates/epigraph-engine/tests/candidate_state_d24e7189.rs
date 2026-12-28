//! Candidate claims and edges move no belief until they are committed
//! (backlog d24e7189; migration 417).
//!
//! # What was wrong
//!
//! Every claim and edge a writer stored was live at once: an edge's factor
//! was minted by its INSERT trigger, its target was queued for recompute, and
//! the write path wired an edge-slot BBA onto the target and refolded its
//! cache. There was no way to stage an extraction for review: a wrong edge
//! had moved belief before anyone looked at it, and undoing it was a
//! retraction cascade.
//!
//! # What is pinned
//!
//! * a candidate edge (staged by arming `epigraph.candidate_writes` in the
//!   write's transaction) stores no edge-slot BBA, mints no factor, queues no
//!   recompute and leaves the target's cache as it was;
//! * committing it wires it exactly as the normal write does: the same
//!   cache on the target as an identical twin written live, one BBA, one
//!   factor, a queued recompute, and who decided and when on the row;
//! * a committed edge out of a CANDIDATE claim couples nothing either, and
//!   committing the claim wires the edge;
//! * a rejection keeps the row with its reason and who decided; a decision is
//!   final (CND03), its reason is not rewritten (CND02), a rejection needs a
//!   reason (CND05), an insert cannot be pre-decided (CND01);
//! * a reviewer decides only what it may write, and the review queue shows a
//!   group-private candidate only to that group.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::SessionGucMode;
use epigraph_db::{CandidateStateRepository, DbError, EdgeRepository, RefusalKind, ScopedPool};
use epigraph_engine::candidate_review::{commit_claims, commit_edges, reject_edges, ReviewError};
use epigraph_engine::edge_factor::{auto_wire_edge_if_epistemic, EdgeFactorOutcome};
use sqlx::PgPool;
use uuid::Uuid;

/// (Bel, Pl, BetP, classification).
type Cache = (Option<f64>, Option<f64>, Option<f64>, Option<String>);

async fn cache(pool: &PgPool, claim: Uuid) -> Cache {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, classification FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the cache")
}

async fn claim(pool: &PgPool, author: Uuid, group: Uuid, visibility: &str, state: &str) -> Uuid {
    let content = format!("d24e7189 candidate-state {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, candidate_state) \
         VALUES ($1, sha256($1::bytea), 0.6, $2, true, $3, $4, \
                 $5::epigraph_candidate_state) RETURNING id",
    )
    .bind(&content)
    .bind(author)
    .bind(visibility)
    .bind(group)
    .bind(state)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// A believed source: interval [lo, hi].
async fn believe(pool: &PgPool, claim: Uuid, lo: f64, hi: f64) {
    sqlx::query("UPDATE claims SET belief = $2, plausibility = $3 WHERE id = $1")
        .bind(claim)
        .bind(lo)
        .bind(hi)
        .execute(pool)
        .await
        .expect("plant the source interval");
}

async fn edge_bbas(pool: &PgPool, edge: Uuid, target: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions \
         WHERE slot_kind = 'edge' AND slot_id = $1 AND claim_id = $2 AND retracted_at IS NULL",
    )
    .bind(edge)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("read the edge's BBAs")
}

async fn factors(pool: &PgPool, edge: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = $1")
        .bind(edge.to_string())
        .fetch_one(pool)
        .await
        .expect("read the edge's factors")
}

async fn queued(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM belief_recompute_queue WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the recompute queue")
}

/// (state, decided_by, decided_at is set, reason).
type Decision = (String, Option<Uuid>, bool, Option<String>);

async fn edge_decision(pool: &PgPool, edge: Uuid) -> Decision {
    sqlx::query_as(
        "SELECT candidate_state::text, candidate_decided_by, candidate_decided_at IS NOT NULL, \
                candidate_reason FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("read the edge's decision")
}

async fn claim_state(pool: &PgPool, claim: Uuid) -> String {
    sqlx::query_scalar("SELECT candidate_state::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the claim's state")
}

struct World {
    author: Uuid,
    group: Uuid,
    viewer: Viewer,
    outsider: Viewer,
    scoped: ScopedPool,
}

async fn world(pool: &PgPool) -> World {
    let (author, group) = fixture::seed_agent_with_group(pool, "d24e7189-author").await;
    let (outsider, _) = fixture::seed_agent_with_group(pool, "d24e7189-outsider").await;
    let viewer = Viewer::resolve(pool, author).await.expect("author viewer");
    let outsider = Viewer::resolve(pool, outsider)
        .await
        .expect("outsider viewer");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        author,
        group,
        viewer,
        outsider,
        scoped,
    }
}

/// The normal edge write and wire (`link_epistemic`'s), as the author on its
/// stamped application session; `staged` arms candidate writes first.
async fn link(
    w: &World,
    source: Uuid,
    target: Uuid,
    staged: bool,
) -> (Uuid, Option<EdgeFactorOutcome>) {
    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    if staged {
        CandidateStateRepository::arm_candidate_writes(&mut tx)
            .await
            .expect("arm candidate writes");
    }
    let up = EdgeRepository::create_symmetric_if_absent_oriented_conn(
        &mut tx,
        source,
        target,
        "corroborates",
        serde_json::json!({}),
    )
    .await
    .expect("write the edge");
    assert!(up.was_created, "PREMISE: a fresh edge");
    let outcome = auto_wire_edge_if_epistemic(
        &mut tx,
        &w.viewer,
        true,
        up.edge_id,
        up.source_id,
        "claim",
        up.target_id,
        "claim",
        "corroborates",
        w.author,
    )
    .await;
    tx.commit().await.expect("commit the write");
    (up.edge_id, outcome)
}

/// A public believed source and a public target of the author's group.
async fn pair(pool: &PgPool, w: &World, source_state: &str) -> (Uuid, Uuid) {
    let source = claim(pool, w.author, w.group, "public", source_state).await;
    let target = claim(pool, w.author, w.group, "public", "committed").await;
    believe(pool, source, 0.7, 0.9).await;
    (source, target)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_candidate_edge_moves_nothing_and_its_commit_wires_it_as_a_live_write_would(
    pool: PgPool,
) {
    let w = world(&pool).await;

    // The twin written live: what the commit must reproduce.
    let (live_source, live_target) = pair(&pool, &w, "committed").await;
    let (live_edge, live_outcome) = link(&w, live_source, live_target, false).await;
    assert_eq!(
        live_outcome,
        Some(EdgeFactorOutcome::Wired),
        "PREMISE: the live twin wires"
    );
    let live_cache = cache(&pool, live_target).await;
    assert!(
        live_cache.0.is_some(),
        "PREMISE: the live wire folds a cache"
    );
    assert_eq!(
        factors(&pool, live_edge).await,
        1,
        "PREMISE: the live edge mints a factor"
    );

    // The staged write.
    let (source, target) = pair(&pool, &w, "committed").await;
    let before = cache(&pool, target).await;
    let queued_before = queued(&pool, target).await;
    let (edge, outcome) = link(&w, source, target, true).await;

    assert_eq!(
        edge_decision(&pool, edge).await.0,
        "candidate",
        "the armed write stages the edge"
    );
    assert_eq!(
        outcome,
        Some(EdgeFactorOutcome::Candidate),
        "the wire stores nothing for a candidate edge"
    );
    assert_eq!(
        edge_bbas(&pool, edge, target).await,
        0,
        "no edge-slot BBA from a candidate"
    );
    assert_eq!(
        factors(&pool, edge).await,
        0,
        "no factor from a candidate edge"
    );
    assert_eq!(
        queued(&pool, target).await,
        queued_before,
        "no recompute queued for a candidate's target"
    );
    assert_eq!(
        cache(&pool, target).await,
        before,
        "the target's cache is untouched"
    );

    // Commit, as the author.
    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let out = commit_edges(&mut tx, &w.viewer, &[edge], None)
        .await
        .expect("commit the candidate");
    tx.commit().await.expect("commit");

    assert_eq!(out.decided, vec![edge]);
    assert_eq!(out.wired_edges, vec![edge], "the commit wires the edge");
    assert_eq!(
        edge_bbas(&pool, edge, target).await,
        1,
        "one edge-slot BBA once committed"
    );
    assert_eq!(factors(&pool, edge).await, 1, "the commit mints the factor");
    assert!(
        queued(&pool, target).await > queued_before,
        "the commit queues the target"
    );
    assert_eq!(
        cache(&pool, target).await,
        live_cache,
        "the committed edge leaves the target exactly as the live twin's"
    );
    let (state, by, at, _) = edge_decision(&pool, edge).await;
    assert_eq!(state, "committed");
    assert_eq!(
        by,
        Some(w.author),
        "who committed is stamped from the session"
    );
    assert!(at, "when it was committed is stamped");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_out_of_a_candidate_claim_waits_for_the_claim(pool: PgPool) {
    let w = world(&pool).await;
    let (live_source, live_target) = pair(&pool, &w, "committed").await;
    link(&w, live_source, live_target, false).await;
    let live_cache = cache(&pool, live_target).await;

    let (source, target) = pair(&pool, &w, "candidate").await;
    let before = cache(&pool, target).await;
    let queued_before = queued(&pool, target).await;
    let (edge, outcome) = link(&w, source, target, false).await;

    assert_eq!(
        edge_decision(&pool, edge).await.0,
        "committed",
        "PREMISE: a live edge"
    );
    assert_eq!(
        outcome,
        Some(EdgeFactorOutcome::Candidate),
        "an edge out of a candidate claim wires nothing"
    );
    assert_eq!(edge_bbas(&pool, edge, target).await, 0);
    assert_eq!(
        factors(&pool, edge).await,
        0,
        "no factor while an endpoint is a candidate"
    );
    assert_eq!(
        queued(&pool, target).await,
        queued_before,
        "no recompute queued"
    );
    assert_eq!(cache(&pool, target).await, before);

    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let out = commit_claims(&mut tx, &w.viewer, &[source], None)
        .await
        .expect("commit the claim");
    tx.commit().await.expect("commit");

    assert_eq!(out.decided, vec![source]);
    assert_eq!(
        out.wired_edges,
        vec![edge],
        "committing the claim wires its edge"
    );
    assert_eq!(claim_state(&pool, source).await, "committed");
    assert_eq!(edge_bbas(&pool, edge, target).await, 1);
    assert_eq!(
        factors(&pool, edge).await,
        1,
        "the claim's commit mints the edge's factor"
    );
    assert_eq!(cache(&pool, target).await, live_cache);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rejection_keeps_the_row_with_its_reason_and_is_final(pool: PgPool) {
    let w = world(&pool).await;
    let (source, target) = pair(&pool, &w, "committed").await;
    let (edge, _) = link(&w, source, target, true).await;
    let third = claim(&pool, w.author, w.group, "public", "committed").await;
    let (other, _) = link(&w, source, third, true).await;

    // A rejection needs a reason.
    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let err = reject_edges(&mut tx, &w.viewer, &[other], "  ")
        .await
        .expect_err("a blank reason is refused");
    drop(tx);
    assert!(
        matches!(
            &err,
            ReviewError::Db(DbError::Refused { kind: RefusalKind::Input, message })
                if message.starts_with("CND05")
        ),
        "CND05 as an input refusal: {err:?}"
    );
    assert_eq!(
        edge_decision(&pool, other).await.0,
        "candidate",
        "nothing was decided"
    );

    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let out = reject_edges(&mut tx, &w.viewer, &[edge], "extraction misread the table")
        .await
        .expect("reject");
    tx.commit().await.expect("commit");
    assert_eq!(out.decided, vec![edge]);
    assert_eq!(
        edge_decision(&pool, edge).await,
        (
            "rejected".to_string(),
            Some(w.author),
            true,
            Some("extraction misread the table".to_string())
        ),
        "the row stays, with who rejected it, when and why"
    );
    assert_eq!(edge_bbas(&pool, edge, target).await, 0);
    assert_eq!(factors(&pool, edge).await, 0);

    // A rejected row is not a candidate: the verb leaves it, and a direct
    // write is refused.
    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let out = commit_edges(&mut tx, &w.viewer, &[edge], None)
        .await
        .expect("the verb skips a decided row");
    assert!(out.decided.is_empty(), "a rejected edge is not committed");
    let err: DbError = sqlx::query("UPDATE edges SET candidate_state = 'committed' WHERE id = $1")
        .bind(edge)
        .execute(&mut *tx)
        .await
        .expect_err("a decision is final")
        .into();
    drop(tx);
    assert!(
        matches!(&err, DbError::Refused { kind: RefusalKind::State, message } if message.starts_with("CND03")),
        "CND03 as a state refusal: {err:?}"
    );
    assert_eq!(
        edge_bbas(&pool, edge, target).await,
        0,
        "still nothing wired"
    );

    // Why it was rejected is written by the decision only: the author cannot
    // rewrite the reason afterwards.
    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let err: DbError =
        sqlx::query("UPDATE edges SET candidate_reason = 'it was fine' WHERE id = $1")
            .bind(edge)
            .execute(&mut *tx)
            .await
            .expect_err("a recorded reason is not rewritten")
            .into();
    drop(tx);
    assert!(
        matches!(&err, DbError::Refused { kind: RefusalKind::Input, message } if message.starts_with("CND02")),
        "CND02 as an input refusal: {err:?}"
    );
    assert_eq!(
        edge_decision(&pool, edge).await.3.as_deref(),
        Some("extraction misread the table"),
        "the reason stands"
    );

    // An insert cannot arrive already decided.
    let err: DbError = sqlx::query(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, candidate_state) \
         VALUES ('d24e7189 pre-decided', sha256('d24e7189 pre-decided'::bytea), 0.5, $1, true, \
                 'public', $2, 'rejected')",
    )
    .bind(w.author)
    .bind(w.group)
    .execute(&pool)
    .await
    .expect_err("an insert is not pre-decided")
    .into();
    assert!(
        matches!(&err, DbError::Refused { kind: RefusalKind::Input, message } if message.starts_with("CND01")),
        "CND01 as an input refusal: {err:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reviewer_decides_only_what_it_may_write_and_sees_only_what_it_may_read(pool: PgPool) {
    let w = world(&pool).await;
    let (source, target) = pair(&pool, &w, "committed").await;
    let (edge, _) = link(&w, source, target, true).await;
    let private = claim(&pool, w.author, w.group, "group", "candidate").await;

    // The outsider reads the public candidate edge but may not decide it.
    let mut tx = w
        .scoped
        .begin_as(&w.outsider)
        .await
        .expect("stamped session");
    let out = commit_edges(&mut tx, &w.outsider, &[edge], None)
        .await
        .expect("the outsider's commit decides nothing");
    let queue = CandidateStateRepository::list_queue(&mut tx, &w.outsider, None, None, 100)
        .await
        .expect("outsider's queue");
    tx.commit().await.expect("commit");
    assert!(out.decided.is_empty(), "an outsider commits nothing");
    assert_eq!(edge_decision(&pool, edge).await.0, "candidate");
    assert_eq!(edge_bbas(&pool, edge, target).await, 0);
    let ids: Vec<Uuid> = queue.iter().map(|r| r.id).collect();
    assert!(
        ids.contains(&edge),
        "a public candidate is in every reader's queue"
    );
    assert!(
        !ids.contains(&private),
        "a group-private candidate is not in an outsider's queue"
    );

    let mut tx = w.scoped.begin_as(&w.viewer).await.expect("stamped session");
    let queue = CandidateStateRepository::list_queue(&mut tx, &w.viewer, None, None, 100)
        .await
        .expect("author's queue");
    drop(tx);
    let ids: Vec<Uuid> = queue.iter().map(|r| r.id).collect();
    assert!(
        ids.contains(&edge) && ids.contains(&private),
        "the group sees both: {ids:?}"
    );

    // The queue's own splice, not row security, keeps a group's candidates
    // from an outsider: on the owner connection (no row security) the
    // outsider still sees neither the private claim nor a private edge.
    let private_edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', 'corroborates', 'candidate') RETURNING id",
    )
    .bind(private)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("a candidate edge out of the private claim");
    let edge_visibility: String =
        sqlx::query_scalar("SELECT visibility::text FROM edges WHERE id = $1")
            .bind(private_edge)
            .fetch_one(&pool)
            .await
            .expect("read the edge's visibility");
    assert_ne!(
        edge_visibility, "public",
        "PREMISE: an edge out of a group-private claim is not public"
    );
    let mut conn = pool.acquire().await.expect("owner connection");
    let unguarded = |rows: Vec<epigraph_db::CandidateQueueRow>| {
        rows.into_iter().map(|r| r.id).collect::<Vec<Uuid>>()
    };
    let group_ids = unguarded(
        CandidateStateRepository::list_queue(&mut conn, &w.viewer, None, None, 100)
            .await
            .expect("author's queue, owner connection"),
    );
    assert!(
        group_ids.contains(&private) && group_ids.contains(&private_edge),
        "PREMISE: the group's queue lists both on the owner connection: {group_ids:?}"
    );
    let outsider_ids = unguarded(
        CandidateStateRepository::list_queue(&mut conn, &w.outsider, None, None, 100)
            .await
            .expect("outsider's queue, owner connection"),
    );
    assert!(
        !outsider_ids.contains(&private) && !outsider_ids.contains(&private_edge),
        "the splice alone keeps a group's candidates from an outsider: {outsider_ids:?}"
    );
    assert!(
        outsider_ids.contains(&edge),
        "the public candidate stays listed"
    );
}

/// `docs/runbooks/417-undo.sql` refuses while a candidate is staged, and
/// otherwise puts back exactly the 262 and 386 bodies 417 re-stated (the
/// md5s 417's own precondition checks) and drops the columns and the type.
#[sqlx::test(migrations = "../../migrations")]
async fn the_417_undo_refuses_a_staged_candidate_then_restores_262_and_386(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/417-undo.sql"),
    )
    .expect("417-undo.sql");
    let w = world(&pool).await;
    let staged = claim(&pool, w.author, w.group, "public", "candidate").await;

    // On its own connection: the refusal leaves the script's BEGIN aborted
    // there until a ROLLBACK, as psql would.
    let mut conn = pool.acquire().await.expect("a connection");
    let err = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("a staged candidate blocks the undo");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the aborted block");
    drop(conn);
    assert!(
        err.to_string().contains("still staged"),
        "the undo names why: {err}"
    );
    assert_eq!(
        claim_state(&pool, staged).await,
        "candidate",
        "a refused undo changes nothing"
    );

    sqlx::query("DELETE FROM claims WHERE id = $1")
        .bind(staged)
        .execute(&pool)
        .await
        .expect("drop the staged claim");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo applies with nothing staged");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo is idempotent");

    let md5 = |sig: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT md5(prosrc) FROM pg_proc WHERE oid = to_regprocedure($1)",
            )
            .bind(sig)
            .fetch_optional(&pool)
            .await
            .expect("read the body")
            .flatten()
        }
    };
    assert_eq!(
        md5("public.auto_create_factor_from_edge()")
            .await
            .as_deref(),
        Some("3420cbc025d6c3fd827006ea4da4094c"),
        "262's factor mint is back, verbatim"
    );
    assert_eq!(
        md5("public.epigraph_enqueue_belief_recompute_edges()")
            .await
            .as_deref(),
        Some("35225f9fc58289392573bb39c18f65c6"),
        "386's enqueue is back, verbatim"
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_attribute \
                  WHERE attrelid IN ('public.claims'::regclass, 'public.edges'::regclass) \
                    AND attname LIKE 'candidate\\_%' AND NOT attisdropped) \
              + (SELECT count(*) FROM pg_type WHERE typname = 'epigraph_candidate_state') \
              + (SELECT count(*) FROM pg_proc WHERE proname IN \
                   ('epigraph_candidate_state_guard', 'epigraph_mint_edge_factor', \
                    'epigraph_mint_factors_on_candidate_commit'))",
    )
    .fetch_one(&pool)
    .await
    .expect("count 417's objects");
    assert_eq!(left, 0, "no 417 column, type or function is left");
}
