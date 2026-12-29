//! A stored `perspective` or `community` belief (`ds_combined_beliefs`) never
//! outlives what it folded, however the evidence route overlaps a retraction
//! or a membership removal (backlog 8d720490, part 3).
//!
//! `POST /api/v1/frames/:id/evidence` writes those rows after the submission
//! commits. Both acts delete the rows that counted what they take away; a
//! route that read its inputs before the act and stored its fold after it
//! would put such a row back, and nothing would clear it again.
//!
//! # How the interleave is made deterministic
//!
//! The route and the application role are real. A GATE holds the route at its
//! write: the test inserts the community's row itself, uncommitted, so the
//! route's upsert waits for that transaction; rolling it back lets the route
//! go on. The act starts while the route is held. It either waits for the route
//! (which locked what it read) or, on a route that holds nothing, runs to its
//! commit; both reach the assertion, so a missing lock is a wrong row and never
//! a hang.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    CommunityRepository, MassFunctionRepository, MembershipOutcome, ScopedBeliefRepository,
    ScopedPool, SessionGucMode,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use uuid::Uuid;

struct World {
    pool: PgPool,
    /// `epigraph_app`, stamped per transaction.
    scoped: ScopedPool,
    addr: SocketAddr,
    frame: Uuid,
    community: Uuid,
    /// The submitting member, the owner of every claim, and its perspective.
    stays: Uuid,
    stays_group: Uuid,
    stays_view: Uuid,
    /// The other member and its perspective.
    leaves: Uuid,
    leaves_view: Uuid,
}

async fn app_role_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn world(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) -> World {
    let pool = pool_opts
        .max_connections(12)
        // The tests of this binary share their connections, and one that finds none
        // free waits until another test ends.
        .acquire_timeout(Duration::from_secs(180))
        .connect_with(conn_opts)
        .await
        .expect("test pool");
    let (stays, stays_group) = fixture::seed_human_operator(&pool, "scope-stays").await;
    let (leaves, _) = fixture::seed_agent_with_group(&pool, "scope-leaves").await;
    let community = common::seed_community_with_member(&pool, stays).await;
    let stays_view: Uuid =
        sqlx::query_scalar("SELECT perspective_id FROM community_members WHERE community_id = $1")
            .bind(community)
            .fetch_one(&pool)
            .await
            .expect("the fixture's own membership");
    // No calibration discount: the stored masses are the submitted ones.
    sqlx::query("UPDATE perspectives SET confidence_calibration = 1.0 WHERE id = $1")
        .bind(stays_view)
        .execute(&pool)
        .await
        .expect("calibrate the submitting perspective");
    let leaves_view: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(format!("scope-leaves-{}", Uuid::new_v4()))
    .bind(leaves)
    .fetch_one(&pool)
    .await
    .expect("seed the other perspective");
    sqlx::query("INSERT INTO community_members (community_id, perspective_id) VALUES ($1, $2)")
        .bind(community)
        .bind(leaves_view)
        .execute(&pool)
        .await
        .expect("seed the other membership");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(community)
    .bind(leaves)
    .execute(&pool)
    .await
    .expect("project the other membership");
    let frame = epigraph_db::FrameRepository::create(
        &pool,
        "scoped_beliefs_follow_frame",
        None,
        &["h0".to_string(), "h1".to_string()],
    )
    .await
    .expect("create frame")
    .id;

    let mut state = AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(app_role_scoped(&pool).await);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app.into_make_service()).await });

    World {
        scoped: app_role_scoped(&pool).await,
        pool,
        addr,
        frame,
        community,
        stays,
        stays_group,
        stays_view,
        leaves,
        leaves_view,
    }
}

/// A public claim of the submitter's group that the leaving member already
/// has a BBA on.
async fn claim_with_the_leavers_bba(w: &World, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, 'public', $5)",
    )
    .bind(id)
    .bind(format!("scoped belief {tag} {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(w.stays)
    .bind(w.stays_group)
    .execute(&w.pool)
    .await
    .expect("seed claim");
    MassFunctionRepository::store_with_perspective(
        &w.pool,
        id,
        w.frame,
        Some(w.leaves),
        Some(w.leaves_view),
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("discount"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("the leaver's BBA");
    id
}

/// The submitter's evidence on `claim`, over HTTP, in a task; insists on 201.
fn submit(w: &World, claim: Uuid) -> tokio::task::JoinHandle<()> {
    submit_masses(w, claim, serde_json::json!({"0": 0.5, "0,1": 0.5}))
}

fn submit_masses(w: &World, claim: Uuid, masses: serde_json::Value) -> tokio::task::JoinHandle<()> {
    let request = reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/frames/{}/evidence",
            w.addr, w.frame
        ))
        .bearer_auth(common::mint_token_with_agent(
            &["claims:write", "evidence:write"],
            w.stays,
        ))
        .timeout(Duration::from_secs(90))
        .json(&serde_json::json!({
            "claim_id": claim, "agent_id": w.stays, "perspective_id": w.stays_view,
            "reliability": 1.0, "masses": masses,
        }));
    tokio::spawn(async move {
        let resp = request.send().await.expect("the route answers");
        let status = resp.status().as_u16();
        let body = resp.text().await.expect("body");
        assert_eq!(status, 201, "POST evidence must be 201: {body}");
    })
}

async fn finish<T>(task: tokio::task::JoinHandle<T>, what: &str) -> T {
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .unwrap_or_else(|_| panic!("{what} hung"))
        .unwrap_or_else(|e| panic!("{what} failed: {e}"))
}

/// The database's process id of the session behind `conn`.
async fn session(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("the session's id")
}

/// Sees who waits for whom, on a connection of its own. The pools of one test
/// binary share their connections, so a poll on `World::pool` may itself wait
/// longer than a session under test does. Open it before those sessions start.
struct Watcher(PgConnection);

impl Watcher {
    async fn open(w: &World) -> Self {
        let url = fixture::database_url_for(&w.pool).await;
        Self(PgConnection::connect(&url).await.expect("the watcher"))
    }

    /// Wait until a session waits for a lock that one of `holders` has, and return
    /// that session; or until `task` ends without one (`None`).
    async fn waits_for<T>(
        &mut self,
        holders: &[i32],
        task: &tokio::task::JoinHandle<T>,
    ) -> Option<i32> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !task.is_finished() {
            let waiting: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock' \
                    AND pid <> ALL($1) AND pg_blocking_pids(pid) && $1 LIMIT 1",
            )
            .bind(holders)
            .fetch_optional(&mut self.0)
            .await
            .expect("who waits");
            if waiting.is_some() {
                return waiting;
            }
            assert!(Instant::now() < deadline, "nobody waits for {holders:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }
}

/// The stored belief of `claim` in `(scope_type, scope)`, if any.
async fn stored(w: &World, claim: Uuid, scope_type: &str, scope: Uuid) -> Option<f64> {
    sqlx::query_scalar(
        "SELECT belief FROM ds_combined_beliefs \
          WHERE claim_id = $1 AND frame_id = $2 AND scope_type = $3 AND scope_id = $4",
    )
    .bind(claim)
    .bind(w.frame)
    .bind(scope_type)
    .bind(scope)
    .fetch_optional(&w.pool)
    .await
    .expect("read a stored scoped belief")
}

/// The gate: the community's row for `claim`, inserted and not committed.
async fn hold_the_community_write(
    w: &World,
    claim: Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut gate = w.pool.begin().await.expect("begin the gate");
    ScopedBeliefRepository::upsert(
        &mut *gate,
        w.frame,
        claim,
        "community",
        Some(w.community),
        0.0,
        1.0,
        0.0,
        0.0,
        None,
        None,
        Some(0.5),
    )
    .await
    .expect("insert the gate row");
    gate
}

/// The leaving member removes its own perspective, on the open transaction.
async fn leave(w: &World) -> epigraph_db::ScopedTx<'_> {
    let viewer = Viewer::resolve(&w.pool, w.leaves).await.expect("resolve");
    leave_on(&w.scoped, &viewer, w.community, w.leaves_view).await
}

/// The same, whole, to be run in a task. What it needs of the shared pool it has
/// before it runs.
async fn leaving(w: &World) -> impl std::future::Future<Output = ()> + Send + 'static {
    let viewer = Viewer::resolve(&w.pool, w.leaves).await.expect("resolve");
    let scoped = app_role_scoped(&w.pool).await;
    let (community, view) = (w.community, w.leaves_view);
    async move {
        let removal = leave_on(&scoped, &viewer, community, view).await;
        removal.commit().await.expect("commit the removal");
    }
}

async fn leave_on<'a>(
    scoped: &'a ScopedPool,
    viewer: &Viewer,
    community: Uuid,
    view: Uuid,
) -> epigraph_db::ScopedTx<'a> {
    let mut tx = scoped.begin_as(viewer).await.expect("begin the removal");
    let outcome = CommunityRepository::remove_member(&mut *tx, viewer.principal(), community, view)
        .await
        .expect("remove the member");
    assert_eq!(outcome, MembershipOutcome::Applied);
    tx
}

/// Calibration for the two gated tests: with nothing in the way, the route
/// stores both rows, and the community's folds both members.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submission_stores_its_perspective_and_its_communitys_fold(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "plain").await;
    finish(submit(&w, claim), "the submission").await;
    let own = stored(&w, claim, "perspective", w.stays_view)
        .await
        .expect("the perspective's row");
    let community = stored(&w, claim, "community", w.community)
        .await
        .expect("the community's row");
    assert!((own - 0.5).abs() < 1e-9, "one BBA of 0.5: {own}");
    assert!(
        (community - 0.8).abs() < 1e-9,
        "0.5 and 0.6 for h0 fold to 1 - 0.5 * 0.4: {community}"
    );
}

/// The submitted BBA is retracted while the route stores the rows folding it:
/// neither row stands afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retraction_during_the_write_leaves_no_row_that_folds_the_retracted_bba(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "retracted").await;
    let mut watcher = Watcher::open(&w).await;
    let mut gate = hold_the_community_write(&w, claim).await;
    let holder = session(&mut gate).await;
    let route = submit(&w, claim);
    let writer = (watcher.waits_for(&[holder], &route).await)
        .expect("the route never reached the community's row");

    let bba: Uuid = sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE claim_id = $1 AND perspective_id = $2",
    )
    .bind(claim)
    .bind(w.stays_view)
    .fetch_one(&w.pool)
    .await
    .expect("the submission itself is committed");
    let viewer = Viewer::resolve(&w.pool, w.stays).await.expect("resolve");
    let scoped = app_role_scoped(&w.pool).await;
    let retraction = tokio::spawn(async move {
        let mut tx = scoped.begin_as(&viewer).await.expect("begin");
        epigraph_engine::bba_retract::lock_claim_of_bba(&mut tx, &viewer, bba)
            .await
            .expect("lock the claim, as the route and the tool do");
        MassFunctionRepository::retract_conn(&mut tx, bba, "overlap", None)
            .await
            .expect("retract");
        tx.commit().await.expect("commit the retraction");
    });
    watcher.waits_for(&[holder, writer], &retraction).await;
    gate.rollback().await.expect("open the gate");
    finish(route, "the submission").await;
    finish(retraction, "the retraction").await;

    assert_eq!(
        stored(&w, claim, "community", w.community).await,
        None,
        "the community's row folds a retracted BBA"
    );
    assert_eq!(
        stored(&w, claim, "perspective", w.stays_view).await,
        None,
        "the perspective's row folds a retracted BBA"
    );
}

/// A member leaves while the route stores the row that counts it: the row does
/// not stand afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_during_the_write_leaves_no_row_that_counts_the_removed_member(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "left").await;
    let mut watcher = Watcher::open(&w).await;
    let mut gate = hold_the_community_write(&w, claim).await;
    let holder = session(&mut gate).await;
    let route = submit(&w, claim);
    let writer = (watcher.waits_for(&[holder], &route).await)
        .expect("the route never reached the community's row");

    let removal = tokio::spawn(leaving(&w).await);
    watcher.waits_for(&[holder, writer], &removal).await;
    gate.rollback().await.expect("open the gate");
    finish(route, "the submission").await;
    finish(removal, "the removal").await;

    assert_eq!(
        stored(&w, claim, "community", w.community).await,
        None,
        "the community's row counts a member that left"
    );
    assert!(
        stored(&w, claim, "perspective", w.stays_view)
            .await
            .is_some(),
        "the submitter's own row does not depend on the community"
    );
}

/// A removal that is open when the submission arrives: the route waits for it
/// and folds the members that remain, as it does after a finished removal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submission_during_a_removal_folds_the_members_that_remain(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "during").await;
    let mut watcher = Watcher::open(&w).await;
    let mut removal = leave(&w).await;
    let holder = session(&mut removal).await;
    let route = submit(&w, claim);
    watcher.waits_for(&[holder], &route).await;
    removal.commit().await.expect("commit the removal");
    finish(route, "the submission").await;

    let belief = stored(&w, claim, "community", w.community)
        .await
        .expect("the remaining member's community row");
    assert!(
        (belief - 0.5).abs() < 1e-9,
        "only the remaining member's 0.5 is folded, not the removed member's BBA: {belief}"
    );
}

/// The lock order: the community's group row, then its memberships, as a
/// removal takes them. The route waiting for the first holds none of the
/// second, or the two would deadlock.
#[sqlx::test(migrations = "../../migrations")]
async fn the_route_holds_no_membership_row_while_it_waits_for_the_community(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "order").await;
    let mut a = w.pool.begin().await.expect("begin A");
    sqlx::query("SELECT 1 FROM groups WHERE id = $1 FOR UPDATE")
        .bind(w.community)
        .execute(&mut *a)
        .await
        .expect("A locks the group row");
    let mut watcher = Watcher::open(&w).await;
    let holder = session(&mut a).await;
    let route = submit(&w, claim);
    let waits = watcher.waits_for(&[holder], &route).await;
    assert!(waits.is_some(), "the route never waited for the community");
    let committed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND perspective_id = $2",
    )
    .bind(claim)
    .bind(w.stays_view)
    .fetch_one(&w.pool)
    .await
    .expect("count");
    assert_eq!(committed, 1, "it waits after its submission is committed");
    sqlx::query("SELECT 1 FROM community_members WHERE community_id = $1 FOR UPDATE NOWAIT")
        .bind(w.community)
        .execute(&mut *a)
        .await
        .expect("no membership row is held by the waiting route");
    a.commit().await.expect("commit A");
    finish(route, "the submission").await;
    assert!(stored(&w, claim, "community", w.community).await.is_some());
}

/// The submitter's own membership ends while its submission waits for the
/// removal: the community it has left gets no row from it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submission_that_waited_for_its_own_removal_writes_no_community_row(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "own").await;
    let viewer = Viewer::resolve(&w.pool, w.stays).await.expect("resolve");
    let mut removal = leave_on(&w.scoped, &viewer, w.community, w.stays_view).await;
    let holder = session(&mut removal).await;
    let mut watcher = Watcher::open(&w).await;
    let route = submit(&w, claim);
    let waits = watcher.waits_for(&[holder], &route).await;
    assert!(waits.is_some(), "the route never waited for the removal");
    removal.commit().await.expect("commit the removal");
    finish(route, "the submission").await;

    assert_eq!(
        stored(&w, claim, "community", w.community).await,
        None,
        "a community the submitter has left gets no row from it"
    );
    assert!(
        stored(&w, claim, "perspective", w.stays_view)
            .await
            .is_some(),
        "its own row is written"
    );
}

/// The submitter is outside the community's group, so row security hides the
/// `groups` row from its session: the membership rows alone hold the removal
/// off.
#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_waits_for_a_submitter_outside_the_communitys_group(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let revoked = sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.community)
    .bind(w.stays)
    .execute(&w.pool)
    .await
    .expect("take the submitter out of the group")
    .rows_affected();
    assert_eq!(revoked, 1, "CALIBRATION: it was in the group");
    let claim = claim_with_the_leavers_bba(&w, "outside").await;
    let mut watcher = Watcher::open(&w).await;
    let mut gate = hold_the_community_write(&w, claim).await;
    let holder = session(&mut gate).await;
    let route = submit(&w, claim);
    let writer = (watcher.waits_for(&[holder], &route).await)
        .expect("the route never reached the community's row");

    let removal = tokio::spawn(leaving(&w).await);
    watcher.waits_for(&[holder, writer], &removal).await;
    gate.rollback().await.expect("open the gate");
    finish(route, "the submission").await;
    finish(removal, "the removal").await;

    assert_eq!(
        stored(&w, claim, "community", w.community).await,
        None,
        "the community's row counts a member that left"
    );
}

/// Every BBA of both scopes is narrowed to a group while the claim stays
/// public, so neither scope has a row the stored beliefs may fold: the next
/// submission takes the two stored rows away instead of leaving them as they
/// were. A stored mass override folds no BBA and stays.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submission_whose_scopes_have_nothing_to_fold_clears_their_rows(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = claim_with_the_leavers_bba(&w, "narrowed").await;
    let overridden = claim_with_the_leavers_bba(&w, "overridden").await;
    for c in [claim, overridden] {
        finish(submit(&w, c), "the first submission").await;
        for (scope_type, scope) in [("perspective", w.stays_view), ("community", w.community)] {
            assert!(
                stored(&w, c, scope_type, scope).await.is_some(),
                "CALIBRATION: the {scope_type} row is stored"
            );
        }
        let narrowed =
            sqlx::query("UPDATE mass_functions SET visibility = 'group' WHERE claim_id = $1")
                .bind(c)
                .execute(&w.pool)
                .await
                .expect("narrow the BBAs")
                .rows_affected();
        assert_eq!(narrowed, 2, "CALIBRATION: both members' BBAs");
    }
    sqlx::query(
        "UPDATE ds_combined_beliefs SET strategy_used = 'override' \
          WHERE claim_id = $1 AND scope_type = 'community'",
    )
    .bind(overridden)
    .execute(&w.pool)
    .await
    .expect("make one community row an override");

    for c in [claim, overridden] {
        finish(
            submit_masses(&w, c, serde_json::json!({"0": 0.1, "0,1": 0.9})),
            "the second submission",
        )
        .await;
        let live: Vec<String> = sqlx::query_scalar(
            "SELECT visibility FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL",
        )
        .bind(c)
        .fetch_all(&w.pool)
        .await
        .expect("read the BBAs");
        assert_eq!(
            live,
            ["group", "group"],
            "CALIBRATION: the second submission stays in its narrowed slot"
        );
    }

    assert_eq!(
        stored(&w, claim, "perspective", w.stays_view).await,
        None,
        "the perspective's row outlived its last foldable BBA"
    );
    assert_eq!(
        stored(&w, claim, "community", w.community).await,
        None,
        "the community's row outlived its last foldable BBA"
    );
    assert_eq!(
        stored(&w, overridden, "community", w.community).await,
        Some(0.8),
        "an override is no fold and stays"
    );
}

/// The two widening acts, on the caller's own stamped transaction.
#[derive(Clone, Copy, Debug)]
enum Act {
    Publicize,
    Share,
}

impl Act {
    /// The team a share goes to: the submitter writes it, whoever else
    /// belongs to it. `None` for a publicize.
    async fn target(self, w: &World) -> Option<Uuid> {
        if matches!(self, Self::Publicize) {
            return None;
        }
        let team = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
             VALUES ($1, 'scope team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
        )
        .bind(team)
        .bind(team.as_bytes().repeat(2))
        .execute(&w.pool)
        .await
        .expect("seed team");
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(team)
        .bind(w.stays)
        .execute(&w.pool)
        .await
        .expect("join the team");
        Some(team)
    }
}

/// The act on `claim` as the submitter, in a transaction left open.
async fn act_on<'a>(
    scoped: &'a ScopedPool,
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
    team: Option<Uuid>,
) -> epigraph_db::ScopedTx<'a> {
    use epigraph_engine::visibility_act::{publicize_claims, share_claims_with_team};
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin the act");
    match team {
        None => {
            let done = publicize_claims(&mut tx, &viewer, &[claim], "open it up")
                .await
                .expect("publicize");
            assert_eq!(done[0].outcome, "publicized");
        }
        Some(team) => {
            let done =
                share_claims_with_team(&mut tx, &viewer, &[claim], team, "share", false, None)
                    .await
                    .expect("share");
            assert_eq!(done.results[0].outcome, "shared");
        }
    }
    tx
}

/// A claim private to the submitter's group with a BBA of each member (0.5 and
/// 0.6 for h0) and the community's stored row that folds both.
async fn private_claim_both_members_fed(w: &World, tag: &str) -> Uuid {
    let claim = claim_with_the_leavers_bba(w, tag).await;
    MassFunctionRepository::store_with_perspective(
        &w.pool,
        claim,
        w.frame,
        Some(w.stays),
        Some(w.stays_view),
        &serde_json::json!({"0": 0.5, "0,1": 0.5}),
        None,
        Some("discount"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("the submitter's BBA");
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(claim)
        .execute(&w.pool)
        .await
        .expect("make it private");
    let gate = hold_the_community_write(w, claim).await;
    gate.commit().await.expect("store the community's row");
    claim
}

/// The stored BetP of the community's row for `claim`, if any.
async fn community_betp<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    w: &World,
    claim: Uuid,
) -> Option<f64> {
    sqlx::query_scalar(
        "SELECT pignistic_prob FROM ds_combined_beliefs \
          WHERE claim_id = $1 AND scope_type = 'community' AND scope_id = $2",
    )
    .bind(claim)
    .bind(w.community)
    .fetch_optional(executor)
    .await
    .expect("read the community's row")
}

/// A member leaves while a publicize or a share that folded it is still open:
/// the community's row does not outlive the membership.
#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_during_a_widening_act_leaves_no_row_that_counts_the_removed_member(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    for act in [Act::Publicize, Act::Share] {
        // The second round needs the member back.
        sqlx::query(
            "INSERT INTO community_members (community_id, perspective_id) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(w.community)
        .bind(w.leaves_view)
        .execute(&w.pool)
        .await
        .expect("the member is there");
        let claim = private_claim_both_members_fed(&w, "act first").await;
        let team = act.target(&w).await;
        let mut watcher = Watcher::open(&w).await;
        let mut open = act_on(&w.scoped, &w.pool, w.stays, claim, team).await;
        let holder = session(&mut open).await;
        // h0 has 1 - 0.5 * 0.4 = 0.8, the frame 0.2: BetP 0.8 + 0.2 / 2.
        let folded = community_betp(&mut *open, &w, claim)
            .await
            .expect("CALIBRATION: the act writes the community's row afresh");
        assert!((folded - 0.9).abs() < 1e-9, "{act:?}: {folded}");

        let removal = tokio::spawn(leaving(&w).await);
        watcher.waits_for(&[holder], &removal).await;
        open.commit().await.expect("commit the act");
        finish(removal, "the removal").await;
        assert_eq!(
            community_betp(&w.pool, &w, claim).await,
            None,
            "{act:?}: the community's row counts a member that left"
        );
        sqlx::query(
            "UPDATE group_memberships SET revoked_at = NULL WHERE group_id = $1 AND agent_id = $2",
        )
        .bind(w.community)
        .bind(w.leaves)
        .execute(&w.pool)
        .await
        .expect("let the member come back");
    }
}

/// The other order: the act finds a removal open, waits for it, and folds the
/// members that remain. It ends, so the two take their locks in one order.
#[sqlx::test(migrations = "../../migrations")]
async fn a_widening_act_during_a_removal_folds_the_members_that_remain(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let claim = private_claim_both_members_fed(&w, "removal first").await;
    let mut watcher = Watcher::open(&w).await;
    let mut removal = leave(&w).await;
    let holder = session(&mut removal).await;
    let (scoped, pool, agent) = (app_role_scoped(&w.pool).await, w.pool.clone(), w.stays);
    let act = tokio::spawn(async move {
        act_on(&scoped, &pool, agent, claim, None)
            .await
            .commit()
            .await
            .expect("commit the act");
    });
    let waits = watcher.waits_for(&[holder], &act).await;
    assert!(waits.is_some(), "the act waits for the removal");
    removal.commit().await.expect("commit the removal");
    finish(act, "the act").await;
    // One BBA of 0.5: BetP 0.5 + 0.5 / 2.
    let left = community_betp(&w.pool, &w, claim)
        .await
        .expect("the remaining member's row");
    assert!((left - 0.75).abs() < 1e-9, "{left}");
}

/// A claim with a stored community fold, fed by a claim whose move the replay is
/// to follow up. Returns the moved one and the fed one.
async fn fed_by_a_moved_claim(w: &World, tag: &str) -> (Uuid, Uuid) {
    use epigraph_engine::edge_factor::{
        auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief,
        EdgeFactorOutcome,
    };
    let claim = claim_with_the_leavers_bba(w, tag).await;
    MassFunctionRepository::store_with_perspective(
        &w.pool,
        claim,
        w.frame,
        Some(w.stays),
        Some(w.stays_view),
        &serde_json::json!({"0": 0.5, "0,1": 0.5}),
        None,
        Some("discount"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("the submitter's BBA");
    let source = fixture::seed_public_claim(&w.pool, w.stays, tag).await;
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.95, pignistic_prob = 0.875 WHERE id = $1",
    )
    .bind(source)
    .execute(&w.pool)
    .await
    .expect("the source's cache");
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    ensure_binary_frame(&mut conn, &bypass)
        .await
        .expect("binary_truth");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(claim)
    .fetch_one(&w.pool)
    .await
    .expect("supports");
    let wired = auto_wire_ds_for_edge(&mut conn, &bypass, edge, w.stays, source, claim, "supports")
        .await
        .expect("wire");
    assert_eq!(wired, EdgeFactorOutcome::Wired, "PREMISE");
    recompute_claim_cached_belief(&mut conn, &bypass, claim)
        .await
        .expect("refold");
    hold_the_community_write(w, claim)
        .await
        .commit()
        .await
        .expect("the community fold");
    (source, claim)
}

/// The replay has written the community fold of one claim and waits for that of
/// another when a member leaves. The removal waits for the replay's transaction
/// and drops both folds, which count the member; a later pass of the replay may
/// have stored one without them, 1 - 0.5 / 2 = 0.75 from the submitter's 0.5.
/// Without the replay's lock on the membership each waits for the other.
#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_during_a_replay_waits_for_it(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let (s1, c1) = fed_by_a_moved_claim(&w, "race a").await;
    let (s2, c2) = fed_by_a_moved_claim(&w, "race b").await;
    epigraph_db::repos::admin_cascade::record_operator_move(
        &mut w.pool.acquire().await.expect("acquire"),
        "test",
        &[s1, s2],
        &[],
    )
    .await
    .expect("record");
    // The replay gives up after 15 seconds at the gate, so all that the sessions
    // need of the shared pool is there before it starts.
    let mut watcher = Watcher::open(&w).await;
    let removal = leaving(&w).await;
    let (_scoped, bypass) = fixture::bypass(&w.pool).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    let replaying = session(&mut conn).await;
    // It writes the folds in claim order: it waits at the second.
    let mut gate = w.pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM ds_combined_beliefs WHERE claim_id = $1 FOR UPDATE")
        .bind(c1.max(c2))
        .execute(&mut *gate)
        .await
        .expect("hold the second fold");
    let holder = session(&mut gate).await;
    let replay = tokio::spawn(async move {
        epigraph_engine::admin_cascade::replay_deferred(&mut conn, &bypass, "test", 1_000, 5)
            .await
            .expect("replay")
    });
    let waits = watcher.waits_for(&[holder], &replay).await;
    if waits.is_none() {
        let report = finish(replay, "replay").await;
        panic!("PREMISE: the replay waits at the gate: {report:?}");
    }
    assert_eq!(waits, Some(replaying), "PREMISE: it is the replay");
    let removal = tokio::spawn(removal);
    let waits = watcher.waits_for(&[replaying], &removal).await;
    assert!(waits.is_some(), "the removal waits for the replay");
    gate.rollback().await.expect("open the gate");
    let report = finish(replay, "replay").await;
    finish(removal, "removal").await;
    assert_eq!(report.failed, 0, "{report:?}");
    for c in [c1, c2] {
        let left = community_betp(&w.pool, &w, c).await;
        assert!(
            !left.is_some_and(|l| (l - 0.75).abs() > 1e-9),
            "it counts the one who left: {left:?}"
        );
    }
}
