//! A connection returns to a [`ScopedPool`] with no transaction open and no
//! viewer's stamp, whatever its last user left, including a caller cancelled
//! between any two polls.

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use viewer_fixture::{
    all_released, in_transaction, one_connection_pool, seed_agent_with_group, DroppedAfter,
};

const MODES: [SessionGucMode; 2] = [SessionGucMode::Session, SessionGucMode::Transaction];

/// `(backend pid, principal stamp, a transaction is open)` of the next
/// checkout.
async fn next_checkout(scoped: &ScopedPool) -> (i32, String, bool) {
    let mut conn = scoped.inner().acquire().await.expect("acquire");
    let (pid, principal): (i32, String) = sqlx::query_as(
        "SELECT pg_backend_pid(), coalesce(current_setting('epigraph.principal_id', true), '')",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("pid and stamp");
    let open = in_transaction(&mut conn).await;
    (pid, principal, open)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_begin_dropped_at_any_poll_leaves_no_transaction(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "dropped begin").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let mut left_open = vec![];
    for mode in MODES {
        for read_only in [false, true] {
            let what = format!("{mode:?}, read only: {read_only}");
            let scoped = one_connection_pool(&pool, mode, None).await;
            let mut finished = false;
            for polls in 1..80 {
                all_released(&scoped).await;
                let begin = async {
                    let tx = if read_only {
                        scoped.begin_read_as(&viewer).await
                    } else {
                        scoped.begin_as(&viewer).await
                    };
                    drop(tx.expect("begin"));
                };
                finished = DroppedAfter::new(polls, begin).await.is_some();
                all_released(&scoped).await;
                let (_, principal, open) = next_checkout(&scoped).await;
                assert_eq!(principal, "", "{what}: stamp left at poll {polls}");
                if open {
                    left_open.push(format!("{what}, poll {polls}"));
                }
                if finished {
                    assert!(polls > 3, "CALIBRATION: {what}: only {polls} polls");
                    break;
                }
            }
            assert!(finished, "CALIBRATION: {what}: never ran to the end");
        }
    }
    assert!(left_open.is_empty(), "open after {left_open:#?}");
}

/// What each state of a released connection comes back as. The hook keeps a
/// healthy connection and discards one whose transaction had failed.
#[sqlx::test(migrations = "../../migrations")]
async fn every_released_state_comes_back_clean(pool: PgPool) {
    let mut left_open = vec![];
    for mode in MODES {
        for (state, sql, kept) in [
            ("no transaction", "SELECT 1", true),
            ("open", "BEGIN", true),
            ("failed", "BEGIN; SELECT 1/0", false),
        ] {
            let scoped = one_connection_pool(&pool, mode, None).await;
            let (before, _, _) = next_checkout(&scoped).await;
            {
                let mut conn = scoped.inner().acquire().await.expect("acquire");
                let ran = sqlx::raw_sql(sql).execute(&mut *conn).await;
                assert_eq!(ran.is_ok(), kept, "CALIBRATION: {state}: {ran:?}");
            }
            let (after, _, open) = next_checkout(&scoped).await;
            if open {
                left_open.push((mode, state));
            }
            assert_eq!(before == after, kept, "{mode:?}: {state}: same connection");
        }
    }
    assert!(left_open.is_empty(), "open after {left_open:?}");
}
