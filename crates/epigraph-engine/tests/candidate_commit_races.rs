//! A link and its source claim committed at the same time (backlog d24e7189;
//! migration 417): the link is wired exactly once, whichever comes first.
//!
//! Each case runs two real transactions on two connections. The first does its
//! work and stays open; the second starts, and must WAIT for the first (a
//! statement of its own reads neither the other's uncommitted link nor its
//! uncommitted claim state, so without the wait each leaves the wire to the
//! other). Then the first commits and the second finishes. Afterwards the link
//! carries one edge-slot BBA and one factor, as the same two steps one after
//! the other leave it.
//!
//! The same holds when the link is one a supersession's cascade moves onto the
//! replacement while the claim at its other end is committed.
//!
//! Two more cases pin the order in which a commit takes its locks, by what it
//! does not hold while it waits.
//!
//! The waits are the per-claim link lock's
//! (`CandidateStateRepository::lock_claims_for_commit` states the order).

#[path = "viewer_fixture.rs"]
mod fixture;

use std::future::Future;
use std::time::Duration;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    CandidateStateRepository, ClaimRepository, EdgeRepository, ScopedPool, SessionGucMode,
    SupersedeActor, SupersedeTool,
};
use epigraph_engine::admin_cascade::{apply_after_supersede, CascadeCause, CascadeTrigger};
use epigraph_engine::candidate_review::{commit_claims, commit_edges, ReviewError};
use epigraph_engine::edge_factor::auto_wire_edge_if_epistemic;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

struct World {
    pool: PgPool,
    author: Uuid,
    group: Uuid,
    viewer: Viewer,
    app: ScopedPool,
}

async fn world(pool: PgPool) -> World {
    let (author, group) = fixture::seed_agent_with_group(&pool, "d24e7189-races").await;
    let viewer = Viewer::resolve(&pool, author).await.expect("viewer");
    let url = fixture::database_url_for(&pool).await;
    let app =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        pool,
        author,
        group,
        viewer,
        app,
    }
}

/// How a link is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writer {
    /// `link_epistemic`'s create-or-get, which takes the link locks before its
    /// INSERT.
    CreateOrGet,
    /// `POST /api/v1/edges` without `if_not_exists`: an unconditional INSERT
    /// after the check that takes the link locks.
    CheckedInsert,
    /// An unconditional INSERT that takes none: only the wire's own check
    /// waits.
    Unlocked,
}

impl World {
    /// A public claim the group owns, with a belief interval to restrict.
    async fn claim(&self, state: &str) -> Uuid {
        let content = format!("d24e7189 race {}", Uuid::new_v4());
        sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, candidate_state, belief, plausibility) \
             VALUES ($1, sha256($1::bytea), 0.6, $2, true, 'public', $3, \
                     $4::epigraph_candidate_state, 0.7, 0.9) RETURNING id",
        )
        .bind(&content)
        .bind(self.author)
        .bind(self.group)
        .bind(state)
        .fetch_one(&self.pool)
        .await
        .expect("seed claim")
    }

    /// Write and wire `source -corroborates-> target` on `conn`.
    async fn link(
        &self,
        conn: &mut PgConnection,
        writer: Writer,
        source: Uuid,
        target: Uuid,
    ) -> Uuid {
        const REL: &str = "corroborates";
        let edge = match writer {
            Writer::CreateOrGet => {
                let up = EdgeRepository::create_symmetric_if_absent_oriented_conn(
                    &mut *conn,
                    source,
                    target,
                    REL,
                    serde_json::json!({}),
                )
                .await
                .expect("write the link");
                assert!(up.was_created, "PREMISE: a fresh link");
                up.edge_id
            }
            Writer::CheckedInsert | Writer::Unlocked => {
                if writer == Writer::CheckedInsert {
                    EdgeRepository::refuse_waiting_claim_link_conn(&mut *conn, source, target, REL)
                        .await
                        .expect("no waiting link");
                }
                EdgeRepository::create_signed_conn(
                    &mut *conn, None, source, "claim", target, "claim", REL, None, None, None,
                )
                .await
                .expect("write the link")
            }
        };
        auto_wire_edge_if_epistemic(
            conn,
            &self.viewer,
            true,
            edge,
            source,
            "claim",
            target,
            "claim",
            REL,
            self.author,
        )
        .await;
        edge
    }

    async fn staged_link(&self, source: Uuid, target: Uuid) -> Uuid {
        let mut tx = self.app.begin_as(&self.viewer).await.expect("begin");
        CandidateStateRepository::arm_candidate_writes(&mut tx)
            .await
            .expect("arm");
        let edge = self
            .link(&mut tx, Writer::CreateOrGet, source, target)
            .await;
        tx.commit().await.expect("commit the staged link");
        edge
    }

    async fn commit_claim(&self, conn: &mut PgConnection, claim: Uuid) {
        let out = commit_claims(conn, &self.viewer, &[claim], None)
            .await
            .expect("commit the claim");
        assert_eq!(out.decided, [claim]);
    }

    async fn commit_link(&self, conn: &mut PgConnection, edge: Uuid) {
        let out = commit_edges(conn, &self.viewer, &[edge], None)
            .await
            .expect("commit the link");
        assert_eq!(out.decided, [edge]);
    }

    /// (edge-slot BBAs on the target, factors) of the link.
    async fn wired(&self, edge: Uuid, target: Uuid) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM mass_functions \
                      WHERE slot_kind = 'edge' AND slot_id = $1 AND claim_id = $2 \
                        AND retracted_at IS NULL), \
                    (SELECT count(*) FROM factors \
                      WHERE properties->>'source_edge_id' = $1::text)",
        )
        .bind(edge)
        .bind(target)
        .fetch_one(&self.pool)
        .await
        .expect("read the wiring")
    }
}

/// `second` starts while `first` is open, must wait for it, and ends after it
/// commits.
async fn waits_for<T>(
    w: &World,
    case: &str,
    first: epigraph_db::ScopedTx<'_>,
    second: impl Future<Output = T>,
) -> T {
    while_waiting(w, case, first, second, |first| async { first }).await
}

/// [`waits_for`], where the first does `then` while the second waits.
async fn while_waiting<'a, T, F: Future<Output = epigraph_db::ScopedTx<'a>>>(
    w: &World,
    case: &str,
    first: epigraph_db::ScopedTx<'a>,
    second: impl Future<Output = T>,
    then: impl FnOnce(epigraph_db::ScopedTx<'a>) -> F,
) -> T {
    blocked_until(w, case, second, async {
        then(first).await.commit().await.expect("commit the first");
    })
    .await
}

/// `second` must wait for another session until `release` has run.
async fn blocked_until<T>(
    w: &World,
    case: &str,
    second: impl Future<Output = T>,
    release: impl Future<Output = ()>,
) -> T {
    tokio::pin!(second);
    let blocked = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() \
                                   AND wait_event_type = 'Lock')",
            )
            .fetch_one(&w.pool)
            .await
            .expect("read the waits");
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = &mut second => panic!("{case}: the second did not wait for the first"),
        () = blocked => {}
    }
    release.await;
    second.await
}

/// The replacement of a retired claim, whose links the cascade has not moved.
async fn superseded(w: &World, old: Uuid) -> Uuid {
    let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
    let (new, _) = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(old),
        &format!("a restatement of {old}"),
        TruthValue::clamped(0.6),
        "restated",
        SupersedeActor::new(w.author, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("the supersede act");
    tx.commit().await.expect("commit the act");
    new
}

/// A claim that waits for review is committed while the cascade moves its link
/// from a superseded claim onto the replacement: whichever comes first, the
/// moved link has its factor once, and its mass function when the commit found
/// it at the replacement.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_the_cascade_moves_from_a_claim_being_committed_is_wired_once(pool: PgPool) {
    let w = world(pool).await;
    let maintenance = fixture::downgraded_pool(&w.pool, "epigraph_maintenance").await;
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    for (into_old, commit_first) in [(true, true), (true, false), (false, true), (false, false)] {
        let case = format!("into the old claim: {into_old}, commit first: {commit_first}");
        let waiting = w.claim("candidate").await;
        let old = w.claim("committed").await;
        let (source, target) = if into_old {
            (waiting, old)
        } else {
            (old, waiting)
        };
        let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
        let edge = w.link(&mut tx, Writer::CreateOrGet, source, target).await;
        tx.commit().await.expect("commit the link");
        let new = superseded(&w, old).await;
        let target = if into_old { new } else { target };

        let mut conn = maintenance.acquire().await.expect("acquire maintenance");
        if commit_first {
            let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
            w.commit_claim(&mut first, waiting).await;
            let trigger = CascadeTrigger::new(
                CascadeCause::Supersede,
                Some(w.author),
                None,
                old,
                Some(new),
            );
            let cascade = apply_after_supersede(&mut conn, &bypass, &w.viewer, &trigger, old, new);
            let (_, report) = waits_for(&w, &case, first, cascade).await;
            assert!(report.errors.is_empty(), "{case}: {:?}", report.errors);
        } else {
            // The cascade's first transaction: the move, and the factors of
            // what it moved.
            let mut cascade = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let (moved, _) = ClaimRepository::migrate_superseded_edges_to_head_conn(
                &mut cascade,
                &bypass,
                old,
                new,
            )
            .await
            .expect("move the links");
            let moved: Vec<Uuid> = moved
                .retargeted
                .iter()
                .chain(&moved.resourced)
                .copied()
                .collect();
            assert_eq!(moved, [edge], "PREMISE: {case}");
            ClaimRepository::regenerate_superseded_edge_factors_conn(&mut cascade, new, &moved)
                .await
                .expect("the moved links' factors");
            let commit = async {
                let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
                w.commit_claim(&mut tx, waiting).await;
                tx.commit().await.expect("commit the claim");
            };
            blocked_until(&w, &case, commit, async {
                cascade.commit().await.expect("commit the cascade");
            })
            .await;
        }
        let (bbas, factors) = w.wired(edge, target).await;
        assert_eq!(factors, 1, "{case}");
        // A commit that came first wrote its mass on the retired claim, where
        // the link still ended.
        if into_old && !commit_first {
            assert_eq!(bbas, 1, "{case}");
        }
    }
}

/// The cascade takes its link locks in id order, whether the replacement's id
/// or the waiting claim's is the first: while it waits for the first it does not
/// hold the second.
#[sqlx::test(migrations = "../../migrations")]
async fn the_cascade_locks_its_links_ends_in_id_order(pool: PgPool) {
    const TRY_LOCK: &str = "SELECT pg_try_advisory_xact_lock( \
         hashtext('epigraph.link_endpoint'), hashtext($1::uuid::text))";
    let w = world(pool).await;
    let maintenance = fixture::downgraded_pool(&w.pool, "epigraph_maintenance").await;
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    for replacement_first in [true, false] {
        let case = format!("the replacement's id first: {replacement_first}");
        let (old, new, waiting) = loop {
            let old = w.claim("committed").await;
            let waiting = w.claim("candidate").await;
            let new = superseded(&w, old).await;
            if (new < waiting) == replacement_first {
                break (old, new, waiting);
            }
        };
        let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
        w.link(&mut tx, Writer::CreateOrGet, waiting, old).await;
        tx.commit().await.expect("commit the link");

        let mut holder = w.pool.begin().await.expect("begin");
        let held: bool = sqlx::query_scalar(TRY_LOCK)
            .bind(new.min(waiting))
            .fetch_one(&mut *holder)
            .await
            .expect("hold the first claim's lock");
        assert!(held, "PREMISE: {case}");
        let cascade = async {
            let mut conn = maintenance.acquire().await.expect("acquire maintenance");
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            ClaimRepository::migrate_superseded_edges_to_head_conn(&mut tx, &bypass, old, new)
                .await
                .expect("move the links");
            tx.commit().await.expect("commit the cascade");
        };
        blocked_until(&w, &case, cascade, async {
            let free: bool = sqlx::query_scalar(TRY_LOCK)
                .bind(new.max(waiting))
                .fetch_one(&mut *holder)
                .await
                .expect("try the second claim's lock");
            holder.rollback().await.expect("let the cascade go on");
            assert!(free, "{case}: the second claim's lock is held");
        })
        .await;
    }
}

/// Lock one row, or fail at once if another session holds it.
async fn lock_row(tx: &mut PgConnection, table: &str, id: Uuid) {
    sqlx::query(&format!(
        "SELECT id FROM {table} WHERE id = $1 FOR UPDATE NOWAIT"
    ))
    .bind(id)
    .fetch_one(tx)
    .await
    .unwrap_or_else(|e| panic!("the {table} row is free: {e}"));
}

/// Fail a lock wait of this transaction that would otherwise be a deadlock.
async fn impatient(tx: &mut PgConnection) {
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(tx)
        .await
        .expect("lock timeout");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_link_and_its_source_committed_together_are_wired_once_in_either_order(pool: PgPool) {
    let w = world(pool).await;
    for link_first in [true, false] {
        let case = if link_first {
            "the link, then the claim"
        } else {
            "the claim, then the link"
        };
        let source = w.claim("candidate").await;
        let target = w.claim("committed").await;
        let edge = w.staged_link(source, target).await;

        let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
        if link_first {
            w.commit_link(&mut first, edge).await;
        } else {
            w.commit_claim(&mut first, source).await;
        }
        waits_for(&w, case, first, async {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            if link_first {
                w.commit_claim(&mut tx, source).await;
            } else {
                w.commit_link(&mut tx, edge).await;
            }
            tx.commit().await.expect("commit the second");
        })
        .await;
        assert_eq!(w.wired(edge, target).await, (1, 1), "{case}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_live_link_out_of_a_claim_being_committed_is_wired_once_in_either_order(pool: PgPool) {
    let w = world(pool).await;
    for writer in [Writer::CreateOrGet, Writer::CheckedInsert, Writer::Unlocked] {
        // A writer that takes no lock before its INSERT is not told of the
        // claim's commit until its wire: the BBA is what that wait protects.
        let expected = |(bbas, factors)| match writer {
            Writer::CreateOrGet | Writer::CheckedInsert => {
                assert_eq!((bbas, factors), (1, 1));
            }
            Writer::Unlocked => assert_eq!(bbas, 1),
        };

        let source = w.claim("candidate").await;
        let target = w.claim("committed").await;
        let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
        w.commit_claim(&mut first, source).await;
        let edge = waits_for(&w, "the claim, then the live link", first, async {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            let edge = w.link(&mut tx, writer, source, target).await;
            tx.commit().await.expect("commit the second");
            edge
        })
        .await;
        expected(w.wired(edge, target).await);

        let source = w.claim("candidate").await;
        let target = w.claim("committed").await;
        let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
        let edge = w.link(&mut first, writer, source, target).await;
        waits_for(&w, "the live link, then the claim", first, async {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            w.commit_claim(&mut tx, source).await;
            tx.commit().await.expect("commit the second");
        })
        .await;
        expected(w.wired(edge, target).await);
    }
}

/// The factor needs both ends committed, so the commits of the two ends see
/// each other too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_links_two_ends_committed_together_mint_its_factor_once(pool: PgPool) {
    let w = world(pool).await;
    for source_first in [true, false] {
        let source = w.claim("candidate").await;
        let target = w.claim("candidate").await;
        let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
        let edge = w.link(&mut tx, Writer::CreateOrGet, source, target).await;
        tx.commit().await.expect("commit the link");
        assert_eq!(w.wired(edge, target).await, (0, 0), "PREMISE: it waits");

        let (one, other) = if source_first {
            (source, target)
        } else {
            (target, source)
        };
        let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
        w.commit_claim(&mut first, one).await;
        waits_for(&w, "the two ends", first, async {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            w.commit_claim(&mut tx, other).await;
            tx.commit().await.expect("commit the second");
        })
        .await;
        assert_eq!(
            w.wired(edge, target).await,
            (1, 1),
            "source first: {source_first}"
        );
    }
}

/// The order `lock_edges_for_commit` states: while the commit of a link waits
/// for its target claim it holds no edge row, so whoever holds the claim can
/// still lock the link.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_commit_locks_its_target_before_any_edge(pool: PgPool) {
    let w = world(pool).await;
    let source = w.claim("committed").await;
    let target = w.claim("committed").await;
    let edge = w.staged_link(source, target).await;

    let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
    lock_row(&mut first, "claims", target).await;
    let commit = async {
        let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
        w.commit_link(&mut tx, edge).await;
        tx.commit().await.expect("commit the link");
    };
    while_waiting(&w, "the commit", first, commit, |mut first| async move {
        lock_row(&mut first, "edges", edge).await;
        first
    })
    .await;
    assert_eq!(w.wired(edge, target).await, (1, 1));
}

/// Both commits take the pair lock of a symmetric link before any claim's row:
/// while one waits for the pair, which another writer of the fact holds, that
/// writer can still lock the target.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commit_waits_for_a_symmetric_pair_before_it_holds_a_claim(pool: PgPool) {
    let w = world(pool).await;
    for of_claim in [true, false] {
        let source = w
            .claim(if of_claim { "candidate" } else { "committed" })
            .await;
        let target = w.claim("committed").await;
        let edge = if of_claim {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            let edge = w.link(&mut tx, Writer::CreateOrGet, source, target).await;
            tx.commit().await.expect("commit the link");
            edge
        } else {
            w.staged_link(source, target).await
        };
        // The copy that makes the wire ask.
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'corroborates')",
        )
        .bind(target)
        .bind(source)
        .execute(&w.pool)
        .await
        .expect("store the link the other way round");

        let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
        EdgeRepository::lock_symmetric_pairs_conn(&mut first, &[(target, source, "corroborates")])
            .await
            .expect("hold the pair");
        let commit = async {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            if of_claim {
                w.commit_claim(&mut tx, source).await;
            } else {
                w.commit_link(&mut tx, edge).await;
            }
            tx.commit().await.expect("commit");
        };
        while_waiting(&w, "the commit", first, commit, |mut first| async move {
            lock_row(&mut first, "claims", target).await;
            first
        })
        .await;
        assert_eq!(w.wired(edge, target).await.0, 1, "of_claim: {of_claim}");
    }
}

/// The order `lock_claims_for_commit` states: claims are locked in id order,
/// as every link writer locks its two ends. While the commit waits for the
/// lower claim it does not hold the higher one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_commit_locks_its_claims_in_id_order(pool: PgPool) {
    let w = world(pool).await;
    let one = w.claim("candidate").await;
    let two = w.claim("candidate").await;
    let (low, high) = (one.min(two), one.max(two));

    for ids in [[high, low], [low, high]] {
        let mut first = w.app.begin_as(&w.viewer).await.expect("begin");
        impatient(&mut first).await;
        EdgeRepository::lock_link_endpoints_shared(&mut first, &[low])
            .await
            .expect("lock the lower claim");
        let commit = async {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            let out = commit_claims(&mut tx, &w.viewer, &ids, None)
                .await
                .expect("commit the claims");
            assert_eq!(out.decided.len(), 2);
            // Rolled back, so the second order finds them waiting again.
            tx.rollback().await.expect("roll back");
        };
        while_waiting(&w, "the commit", first, commit, |mut first| async move {
            EdgeRepository::lock_link_endpoints_shared(&mut first, &[high])
                .await
                .expect("the higher claim is free");
            first
        })
        .await;
    }
}

/// Every BBA written on `pool` ends as `sqlstate` / `message`.
async fn wire_fault(pool: &PgPool, sqlstate: &str, message: &str) {
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION test_wire_fault() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{sqlstate}', MESSAGE = '{message}'; END $$; \
         CREATE OR REPLACE TRIGGER zz_test_wire_fault BEFORE INSERT OR UPDATE ON mass_functions \
         FOR EACH ROW EXECUTE FUNCTION test_wire_fault()"
    ))
    .execute(pool)
    .await
    .expect("wire fault");
}

/// A commit whose link gets no evidence is an error, not a commit: the row
/// still waits, and the same call wires it once the fault is gone. A live
/// write keeps its rule, that the edge stands without its evidence.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commit_whose_wire_fails_is_an_error_and_the_row_still_waits(pool: PgPool) {
    let w = world(pool).await;
    let target = w.claim("committed").await;
    let live_source = w.claim("committed").await;
    let staged = w.staged_link(live_source, target).await;
    let waiting_source = w.claim("candidate").await;
    let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
    let from_waiting = w
        .link(&mut tx, Writer::CreateOrGet, waiting_source, target)
        .await;
    tx.commit().await.expect("commit the live link");

    for (sqlstate, message) in [("40P01", "deadlock detected"), ("XX000", "wire marker")] {
        wire_fault(&w.pool, sqlstate, message).await;
        for (table, id, edge) in [
            ("edges", staged, staged),
            ("claims", waiting_source, from_waiting),
        ] {
            let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
            let out = if table == "edges" {
                commit_edges(&mut tx, &w.viewer, &[id], None).await
            } else {
                commit_claims(&mut tx, &w.viewer, &[id], None).await
            };
            tx.rollback().await.expect("the caller rolls back");
            match out {
                Err(ReviewError::Wire { edge: named, cause }) => {
                    assert_eq!(named, edge, "{cause}");
                    assert!(cause.contains(message), "{cause}");
                }
                other => panic!("{table} {sqlstate}: {other:?}"),
            }
            let state: String = sqlx::query_scalar(&format!(
                "SELECT candidate_state::text FROM {table} WHERE id = $1"
            ))
            .bind(id)
            .fetch_one(&w.pool)
            .await
            .expect("read the state");
            assert_eq!(state, "candidate", "{table} {sqlstate}");
        }
        let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
        let source = w.claim("committed").await;
        let live = w.link(&mut tx, Writer::CreateOrGet, source, target).await;
        tx.commit().await.expect("commit the live link");
        // Its factor comes from the edge insert itself.
        assert_eq!(w.wired(live, target).await, (0, 1), "{sqlstate}");
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
            .bind(live)
            .fetch_one(&w.pool)
            .await
            .expect("read the edge");
        assert_eq!(kept, 1, "a live link stands without its evidence");
    }

    sqlx::query("DROP FUNCTION test_wire_fault() CASCADE")
        .execute(&w.pool)
        .await
        .expect("drop the fault");
    let mut tx = w.app.begin_as(&w.viewer).await.expect("begin");
    w.commit_link(&mut tx, staged).await;
    w.commit_claim(&mut tx, waiting_source).await;
    tx.commit().await.expect("commit both");
    assert_eq!(w.wired(staged, target).await, (1, 1));
    assert_eq!(w.wired(from_waiting, target).await, (1, 1));
}
