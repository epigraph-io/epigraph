//! The ONE definition of `split_state`, the instrument of the scoped-read
//! tests, and of its privatization variant.
//!
//! `split_state_single_source.rs` fails if a second one is added to
//! `crates/epigraph-api/tests/`. The directory form (`split_state/mod.rs`)
//! keeps cargo from compiling this file as a test crate of its own.
//!
//! A test file declares both modules beside each other:
//!
//! ```ignore
//! mod split_state;
//! mod viewer_fixture;
//! use split_state::split_state;
//! ```
//!
//! The fixture is reached through `super::viewer_fixture`, so a helper module
//! that has its own `viewer_fixture` in scope (`privatization_fixture.rs`,
//! `search_fixture/mod.rs`) can declare this one as its child.
//!
//! # Why two pools
//!
//! `#[sqlx::test]` connects as `epigraph`, which is superuser, `BYPASSRLS` and
//! the table owner, so no policy filters anything on the pool it hands out, and
//! `AppState::with_scoped_pool` makes `db_pool` the scoped pool itself. On that
//! fixture a converted read and one reverted to `&state.db_pool` return the
//! same rows. Here the two arms are different sessions, so the revert shows.

#![allow(dead_code)]

use super::viewer_fixture::{downgraded_pool, scoped_pool};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::ScopedPool;
use sqlx::PgPool;

/// An `AppState` whose `scoped` pool is stamped-but-superuser and whose raw
/// `db_pool` is filtered-but-unstamped.
///
/// The asymmetry is the instrument: a converted site reads through `scoped` and
/// works; the same site reverted to `&state.db_pool` reads through a session the
/// RLS policies filter, with no `epigraph.group_ids` to admit the viewer's own
/// group, and loses the rows.
pub async fn split_state(pool: &PgPool) -> AppState {
    calibrated(pool, scoped_pool(pool).await).await
}

/// [`split_state`] with the superuser pool ATTACHED as the maintenance pool.
///
/// Under operator decision D9 (batch W12a) `bin/server.rs` attaches none, so on
/// a real server every privatization lifecycle route answers 501 MOVED
/// (`privatization_routes.rs::the_lifecycle_is_not_served_without_a_maintenance_pool`).
/// The privatization suites exercise the lifecycle's handlers behind that gate,
/// for the design that brings it back.
pub async fn split_state_with_maintenance(pool: &PgPool) -> AppState {
    let scoped = scoped_pool(pool).await.with_maintenance_pool(pool.clone());
    calibrated(pool, scoped).await
}

/// The state over `scoped` and a downgraded raw pool, with every property the
/// callers' proofs rest on asserted first.
async fn calibrated(pool: &PgPool, scoped: ScopedPool) -> AppState {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());

    let (raw_user, raw_is_privileged) = session_role(&state.db_pool).await;
    assert_eq!(
        raw_user, "epigraph_app",
        "CALIBRATION: AppState.db_pool must be DOWNGRADED, or reverting a converted \
         site to it is invisible and the mutation proof is vacuous"
    );
    // Role IDENTITY is not role PRIVILEGE, and only the second is what makes
    // this instrument work. If `epigraph_app` were ever granted BYPASSRLS or
    // superuser, the raw arm would stop being filtered and every mutation proof
    // built on it would pass while proving nothing.
    assert!(
        !raw_is_privileged,
        "CALIBRATION: the raw pool's role must be subject to RLS -- neither superuser \
         nor BYPASSRLS"
    );
    let (scoped_user, scoped_is_privileged) = session_role(scoped.inner()).await;
    assert_ne!(
        scoped_user, raw_user,
        "CALIBRATION: the scoped and raw arms must not be the same session -- that \
         sameness is exactly what makes with_scoped_pool useless as a conversion fixture"
    );
    assert!(
        scoped_is_privileged,
        "CALIBRATION: the scoped pool must bypass RLS, so that only the in-query \
         predicate can hide a row from a stranger"
    );

    state.scoped = Some(scoped);
    state
}

/// `(current_user, whether that role is superuser or BYPASSRLS)` on `pool`.
///
/// Runtime `query_as`, deliberately not the macro, so `.sqlx/` is unaffected.
async fn session_role(pool: &PgPool) -> (String, bool) {
    sqlx::query_as(
        "SELECT rolname::text, rolsuper OR rolbypassrls FROM pg_roles \
         WHERE rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .expect("the session's role")
}
