//! Overlapping evidence writes on ONE claim end with every one of them in the
//! claim's cached belief, over HTTP (backlog a9fb90d0; the MCP twin is
//! `epigraph-mcp/tests/evidence_submissions_serialize_per_claim.rs`).
//!
//! `POST /api/v1/frames/:id/evidence` stores its BBA, reads the claim's BBAs
//! and writes their fold on one READ COMMITTED transaction. With no lock on the
//! claim before the store, two overlapping submissions each read before the
//! other committed; the second then waited on the claim row only at its cache
//! UPDATE and wrote a fold without the first one's evidence. The same held for
//! an overlapping BBA retraction, whose retracted row came back into the cache.
//!
//! # How the interleave is made deterministic
//!
//! Connection A runs the first write (the store and the refold, the calls the
//! route makes, or a retraction and its refold) as `epigraph_app` and stays
//! open. The real route then runs in a task. The test commits A only once a
//! backend of this database is seen waiting on a lock (`pg_stat_activity`, with
//! a deadline): the route has got as far as it can. The oracle is a TWIN claim
//! given the same writes one after the other: equal caches mean nothing was
//! lost, whatever the combination rule is.
//!
//! [`the_route_holds_no_bba_row_while_it_waits_for_the_claim`] is the lock-order
//! half: a writer that takes the claim row first and its BBAs after it (a seal,
//! a visibility change) must not deadlock with a resubmission, which updates an
//! existing BBA row.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{MassFunctionRepository, ScopedPool, SessionGucMode};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// belief, plausibility, pignistic, the frame the cache records.
type Cache = (Option<f64>, Option<f64>, Option<f64>, Option<Uuid>);

struct World {
    pool: PgPool,
    /// `epigraph_app`, stamped per transaction.
    scoped: ScopedPool,
    addr: SocketAddr,
    /// Three writers of the claims' owner group, and one agent outside it.
    writers: [Uuid; 3],
    stranger: Uuid,
    frame: Uuid,
    claim: Uuid,
    twin: Uuid,
}

async fn app_role_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn seed_claim(pool: &PgPool, owner: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, 'public', $5)",
    )
    .bind(id)
    .bind(format!("serialized evidence {tag} {id}"))
    .bind(hash)
    .bind(owner)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// Two claims with the same first submission (by `writers[0]`), so the frame
/// link and the cache exist before the overlap and neither can order it.
async fn world(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) -> World {
    let pool = pool_opts
        .max_connections(12)
        .connect_with(conn_opts)
        .await
        .expect("test pool");
    let (owner, group) = fixture::seed_agent_with_group(&pool, "serial-owner").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "serial-writer-b").await;
    let (c, _) = fixture::seed_agent_with_group(&pool, "serial-writer-c").await;
    for agent in [b, c] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(group)
        .bind(agent)
        .execute(&pool)
        .await
        .expect("seed membership");
    }
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "serial-stranger").await;
    let frame = epigraph_db::FrameRepository::create(
        &pool,
        "serialized_evidence_frame",
        None,
        &["h0".to_string(), "h1".to_string()],
    )
    .await
    .expect("create frame")
    .id;
    let claim = seed_claim(&pool, owner, group, "claim").await;
    let twin = seed_claim(&pool, owner, group, "twin").await;

    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(app_role_scoped(&pool).await);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app.into_make_service()).await });

    let w = World {
        scoped: app_role_scoped(&pool).await,
        pool,
        addr,
        writers: [owner, b, c],
        stranger,
        frame,
        claim,
        twin,
    };
    for id in [w.claim, w.twin] {
        submit(&w, id, w.writers[0], 0.3).await;
    }
    w
}

/// The request behind [`submit`], owned so a task can run it.
fn request(w: &World, claim: Uuid, agent: Uuid, support: f64) -> reqwest::RequestBuilder {
    let token = common::mint_token_with_agent(&["claims:write"], agent);
    reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/frames/{}/evidence",
            w.addr, w.frame
        ))
        .bearer_auth(&token)
        .timeout(Duration::from_secs(90))
        .json(&serde_json::json!({
            "claim_id": claim, "agent_id": agent, "reliability": 1.0,
            "masses": {"0": support, "0,1": 1.0 - support},
        }))
}

async fn insist_created(request: reqwest::RequestBuilder) {
    let resp = request.send().await.expect("the route answers");
    let status = resp.status();
    let text = resp.text().await.expect("body");
    assert_eq!(status, 201, "POST evidence must be 201: {text}");
}

/// `POST /frames/:id/evidence` with `{0: support, Θ: 1 - support}`; insist on
/// 201.
async fn submit(w: &World, claim: Uuid, agent: Uuid, support: f64) {
    insist_created(request(w, claim, agent, support)).await;
}

type Tx<'a> = epigraph_db::ScopedTx<'a>;

/// The first write of an overlap, left OPEN: `agent`'s BBA stored and the
/// claim refolded, by the calls the route makes.
async fn open_submission<'a>(
    w: &'a World,
    viewer: &Viewer,
    claim: Uuid,
    agent: Uuid,
    support: f64,
) -> Tx<'a> {
    let mut tx = w.scoped.begin_as(viewer).await.expect("begin A");
    MassFunctionRepository::store_with_perspective(
        &mut *tx,
        claim,
        w.frame,
        Some(agent),
        None,
        &serde_json::json!({"0": support, "0,1": 1.0 - support}),
        None,
        Some("discount"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("A stores its BBA");
    epigraph_engine::edge_factor::recompute_claim_belief_on_frame(&mut tx, viewer, claim, w.frame)
        .await
        .expect("A refolds");
    tx
}

async fn cache(w: &World, claim: Uuid) -> Cache {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, belief_frame_id FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&w.pool)
    .await
    .expect("read the cache")
}

/// Wait until a backend of this database waits on a lock; panic when the task
/// finishes first (it never overlapped A) or the deadline passes.
async fn until_blocked<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND pid <> pg_backend_pid()",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting >= 1 {
            return;
        }
        assert!(
            !task.is_finished(),
            "the second write finished while the first was still open: nothing overlapped"
        );
        assert!(
            Instant::now() < deadline,
            "the second write never reached a lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// `second`'s HTTP submission overlapping `first`'s open one, against the twin
/// given the same two in sequence.
async fn overlap(w: &World, first: Uuid, second: Uuid) {
    let viewer = Viewer::resolve(&w.pool, first).await.expect("resolve A");

    open_submission(w, &viewer, w.twin, first, 0.6)
        .await
        .commit()
        .await
        .expect("the twin's first");
    let first_only = cache(w, w.twin).await;
    submit(w, w.twin, second, 0.5).await;
    let both = cache(w, w.twin).await;
    assert_ne!(
        first_only.0, both.0,
        "CALIBRATION: the second submission moves the belief"
    );

    let a = open_submission(w, &viewer, w.claim, first, 0.6).await;
    let b = tokio::spawn(insist_created(request(w, w.claim, second, 0.5)));
    until_blocked(&w.pool, &b).await;
    a.commit().await.expect("commit A");
    tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the route hung")
        .expect("the route's submission");

    assert_eq!(
        cache(w, w.claim).await,
        both,
        "the overlapping submissions must end where the sequential ones did"
    );
}

/// Two writers of the claim's owner group.
#[sqlx::test(migrations = "../../migrations")]
async fn two_overlapping_submissions_are_both_folded(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    overlap(&w, w.writers[1], w.writers[2]).await;
}

/// A caller who does not own the public claim is first, then an owner; and
/// the other way round.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_owners_overlapping_submission_is_folded_too(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    overlap(&w, w.stranger, w.writers[1]).await;
}

/// A guard, not a red-first proof: migration 114's attach trigger already took
/// the claim's row lock when a non-owner stored its BBA, so this order was
/// serialized before the route locked the claim itself.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submission_overlapping_a_non_owners_is_folded_too(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    overlap(&w, w.writers[1], w.stranger).await;
}

/// A retraction (and its refold) is open while a submission arrives: the
/// retracted BBA must not come back into the cache.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submission_overlapping_a_retraction_does_not_refold_the_retracted_row(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let [_, retracted_by, second] = w.writers;
    let viewer = Viewer::resolve(&w.pool, retracted_by)
        .await
        .expect("resolve A");
    for id in [w.claim, w.twin] {
        submit(&w, id, retracted_by, 0.6).await;
    }

    let retract = |claim: Uuid| {
        let (w, viewer) = (&w, &viewer);
        async move {
            let row: Uuid = sqlx::query_scalar(
                "SELECT id FROM mass_functions WHERE claim_id = $1 AND source_agent_id = $2",
            )
            .bind(claim)
            .bind(retracted_by)
            .fetch_one(&w.pool)
            .await
            .expect("the row to retract");
            let mut tx = w.scoped.begin_as(viewer).await.expect("begin A");
            MassFunctionRepository::retract_conn(&mut tx, row, "overlap fixture", None)
                .await
                .expect("retract");
            epigraph_engine::edge_factor::recompute_claim_belief_on_frame(
                &mut tx, viewer, claim, w.frame,
            )
            .await
            .expect("A refolds without it");
            tx
        }
    };

    retract(w.twin).await.commit().await.expect("the twin's");
    submit(&w, w.twin, second, 0.5).await;
    let sequential = cache(&w, w.twin).await;

    let a = retract(w.claim).await;
    let b = tokio::spawn(insist_created(request(&w, w.claim, second, 0.5)));
    until_blocked(&w.pool, &b).await;
    a.commit().await.expect("commit A");
    tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the route hung")
        .expect("the route's submission");
    assert_eq!(
        cache(&w, w.claim).await,
        sequential,
        "the retracted BBA is back in the cache"
    );
}

/// No deadlock with a writer that locks the claim row and then its BBAs (a
/// seal, a visibility change, whose trigger updates the claim's
/// `mass_functions`): the route waits for the claim holding no BBA row. The
/// caller RESUBMITS, so its store updates a row the other writer also needs.
#[sqlx::test(migrations = "../../migrations")]
async fn the_route_holds_no_bba_row_while_it_waits_for_the_claim(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let agent = w.writers[0];

    let mut a = w.pool.begin().await.expect("begin A");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(w.claim)
        .execute(&mut *a)
        .await
        .expect("A locks the claim");
    let b = tokio::spawn(insist_created(request(&w, w.claim, agent, 0.7)));
    until_blocked(&w.pool, &b).await;
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(w.claim)
        .execute(&mut *a)
        .await
        .expect("A changes the claim and its BBAs while the route waits");
    a.commit().await.expect("commit A");
    tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the route hung")
        .expect("the route's resubmission");

    let rows: Vec<(String, f64)> = sqlx::query_as(
        "SELECT visibility::text, (masses->>'0')::float8 FROM mass_functions WHERE claim_id = $1",
    )
    .bind(w.claim)
    .fetch_all(&w.pool)
    .await
    .expect("read the BBAs");
    assert_eq!(
        rows,
        vec![("group".to_string(), 0.7)],
        "both writes landed: the visibility reached the BBA and the resubmission replaced it"
    );
}
