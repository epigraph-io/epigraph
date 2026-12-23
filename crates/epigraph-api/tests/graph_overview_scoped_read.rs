//! `GET /graph/communities/overview` and `/graph/communities/:id/expand` serve
//! cluster aggregates over the members the caller can read, never the stored
//! ones, which the clustering job computes over every member (backlog
//! 82d84fc9).
//!
//! The statements' markers are pinned one by one in
//! `epigraph-db/tests/graph_cluster_overview_scope.rs`, where nothing else can
//! hide a row. Here the HANDLERS run with the split state of
//! `graph_expand_scoped_read.rs` (copied, as every such file does): the raw
//! `db_pool` is the downgraded, unstamped application role and only
//! `AppState::read_as` carries the caller's groups, so a handler put back on
//! the raw pool loses the caller's own private members and fails too.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::graph::{
    expand, overview, ExpandParams, OverviewParams, OverviewResponse,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_jobs::cluster_graph::runner::{run_clustering, RunConfig};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;
use viewer_fixture::{
    all_released, downgraded_pool, in_transaction, one_connection_pool, scoped_pool,
    seed_agent_with_group, seed_group_claim, seed_public_claim, DroppedAfter,
};

/// `scoped` is stamped-but-superuser and the raw `db_pool` is
/// filtered-but-unstamped.
async fn split_state(pool: &PgPool) -> AppState {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let scoped = scoped_pool(pool).await;

    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);

    assert!(
        state.scoped.is_some(),
        "CALIBRATION: AppState.scoped must be populated, or read_as refuses and the \
         handler cannot serve at all"
    );
    let raw_user: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&state.db_pool)
        .await
        .expect("current_user on the raw pool");
    assert_eq!(
        raw_user, "epigraph_app",
        "CALIBRATION: AppState.db_pool must be DOWNGRADED, or reverting a converted \
         site to it is invisible and the mutation proof is vacuous"
    );
    // Role IDENTITY is not role PRIVILEGE, and only the second makes this
    // instrument work: if `epigraph_app` were ever granted BYPASSRLS or
    // superuser the raw arm would stop being filtered, every negative arm here
    // would pass while proving nothing, and no other assertion would notice.
    let raw_is_privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&state.db_pool)
    .await
    .expect("role privileges on the raw pool");
    assert!(
        !raw_is_privileged,
        "CALIBRATION: the raw pool's role must be subject to RLS — neither superuser \
         nor BYPASSRLS"
    );

    state
}

/// An agent to resolve a fresh `Viewer` for: the handlers consume theirs.
#[derive(Clone, Copy)]
struct Caller<'a>(&'a PgPool, Uuid);

impl Caller<'_> {
    async fn resolve(self) -> Viewer {
        Viewer::resolve(self.0, self.1).await.expect("resolve")
    }
}

const NO_BOUND: OverviewParams = OverviewParams {
    color_by: None,
    limit: None,
    min_size: None,
    include_edges: None,
    edge_limit: None,
    timeout_ms: None,
};

async fn get_overview(state: &AppState, viewer: Caller<'_>, params: OverviewParams) -> Value {
    let body: OverviewResponse = overview(
        ViewerExtractor(viewer.resolve().await),
        State(state.clone()),
        Query(params),
    )
    .await
    .expect("overview")
    .0;
    serde_json::to_value(body).expect("serialize")
}

async fn get_expand(
    state: &AppState,
    viewer: Caller<'_>,
    cluster: Uuid,
) -> Result<Value, (StatusCode, String)> {
    let params = ExpandParams {
        budget: 200,
        relationships: None,
    };
    expand(
        ViewerExtractor(viewer.resolve().await),
        State(state.clone()),
        Path(cluster),
        Query(params),
    )
    .await
    .map(|b| serde_json::to_value(b.0).expect("serialize"))
}

async fn seed_run(pool: &PgPool, degraded: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 3, $2)",
    )
    .bind(id)
    .bind(degraded)
    .execute(pool)
    .await
    .expect("seed run");
    id
}

/// A cluster holding `members`, with stored aggregates no test expects.
async fn seed_cluster(pool: &PgPool, run: Uuid, members: &[(Uuid, f64)]) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_clusters (id, run_id, label, size, mean_betp, dominant_type, \
                                     dominant_frame_id) \
         VALUES ($1, $2, 'STORED', 999, 0.999, 'claim', $3)",
    )
    .bind(id)
    .bind(run)
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .expect("seed cluster");
    for (claim, betp) in members {
        sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
            .bind(claim)
            .bind(betp)
            .execute(pool)
            .await
            .expect("set betp");
        sqlx::query(
            "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(claim)
        .bind(id)
        .bind(run)
        .execute(pool)
        .await
        .expect("seed membership");
    }
    id
}

async fn seed_edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3)",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("seed edge");
}

/// The whole overview body, and each cluster's expand, for a caller who can
/// read none of the owner's private claims and for the owner.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_sees_the_run_as_if_unreadable_members_did_not_exist(pool: PgPool) {
    let (outsider, mine) = seed_agent_with_group(&pool, "gos-mine").await;
    let (owner, theirs) = seed_agent_with_group(&pool, "gos-theirs").await;
    let p1 = seed_public_claim(&pool, outsider, "gos public in mixed").await;
    let p2 = seed_public_claim(&pool, outsider, "gos public in open").await;
    let own = seed_group_claim(&pool, outsider, mine, "gos the outsider's own").await;
    let mut hidden = Vec::new();
    for i in 0..4 {
        let content = format!("gos {i} hidden from the outsider");
        hidden.push(seed_group_claim(&pool, owner, theirs, &content).await);
    }

    let run = seed_run(&pool, false).await;
    let mixed = seed_cluster(
        &pool,
        run,
        &[
            (p1, 0.25),
            (hidden[0], 0.75),
            (hidden[1], 0.75),
            (hidden[2], 0.75),
        ],
    )
    .await;
    let open = seed_cluster(&pool, run, &[(p2, 0.25), (own, 0.75)]).await;
    let sealed = seed_cluster(&pool, run, &[(hidden[3], 0.5)]).await;
    // mixed-open: one public edge, one that ends at a hidden claim, and a
    // stored weight that counts neither. mixed-sealed: hidden.
    seed_edge(&pool, p1, p2, "supports").await;
    seed_edge(&pool, hidden[0], p2, "supports").await;
    seed_edge(&pool, p1, hidden[3], "supports").await;
    let (a, b) = (mixed.min(open), mixed.max(open));
    sqlx::query(
        "INSERT INTO cluster_edges (run_id, cluster_a, cluster_b, weight) VALUES ($1, $2, $3, 777)",
    )
    .bind(run)
    .bind(a)
    .bind(b)
    .execute(&pool)
    .await
    .expect("stored edge");

    let state = split_state(&pool).await;
    let outsider = Caller(&pool, outsider);
    let owner = Caller(&pool, owner);

    let supernode = |id: Uuid, label: &str, size: i32, betp: f64| {
        json!({
            "cluster_id": id, "label": label, "size": size, "mean_betp": betp,
            "dominant_type": "claim", "dominant_frame_id": null,
        })
    };
    let mut body = get_overview(&state, outsider, NO_BOUND).await;
    let generated_at = body["generated_at"].take();
    assert!(generated_at.is_string());
    assert_eq!(
        body,
        json!({
            "run_id": run, "generated_at": null, "degraded": false,
            "supernodes": [
                supernode(open, "cluster-1", 2, 0.5),
                supernode(mixed, "cluster-2", 1, 0.25),
            ],
            "cluster_edges": [{"a": a, "b": b, "weight": 1}],
        }),
        "the whole body: nothing stored, nothing about the owner's members, and \
         the outsider's own private member counted"
    );

    // Bounded: the sealed cluster is not "cut", and does not count.
    let bounded = get_overview(
        &state,
        outsider,
        OverviewParams {
            limit: Some(2),
            ..NO_BOUND
        },
    )
    .await;
    assert_eq!(bounded["total_supernodes"], 2);
    assert_eq!(bounded["truncated"], false);
    assert_eq!(bounded["supernodes"], body["supernodes"]);

    let owners = get_overview(&state, owner, NO_BOUND).await;
    let sizes: Vec<(&str, i64)> = owners["supernodes"]
        .as_array()
        .expect("supernodes")
        .iter()
        .map(|s| {
            (
                s["cluster_id"].as_str().unwrap(),
                s["size"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(sizes[0], (mixed.to_string().as_str(), 4));
    assert_eq!(owners["supernodes"][0]["mean_betp"], 0.625);
    assert_eq!(
        sizes.len(),
        3,
        "CALIBRATION: the owner sees the sealed cluster"
    );
    let mut weights: Vec<i64> = owners["cluster_edges"]
        .as_array()
        .expect("edges")
        .iter()
        .map(|e| e["weight"].as_i64().unwrap())
        .collect();
    weights.sort_unstable();
    assert_eq!(
        weights,
        [1, 2],
        "CALIBRATION: the owner's edges count for it"
    );

    // expand: `total_size` is the caller's, and a cluster it can read nothing
    // of is the same answer as one that does not exist.
    for (viewer, cluster, size) in [
        (outsider, mixed, 1),
        (outsider, open, 2),
        (owner, mixed, 4),
        (owner, sealed, 1),
    ] {
        let body = get_expand(&state, viewer, cluster).await.expect("expand");
        assert_eq!(body["total_size"], size);
        assert_eq!(body["nodes"].as_array().expect("nodes").len(), size);
    }
    let refused = get_expand(&state, outsider, sealed).await.expect_err("404");
    let unknown = get_expand(&state, outsider, Uuid::new_v4())
        .await
        .expect_err("404");
    assert_eq!(refused.0, StatusCode::NOT_FOUND);
    assert_eq!(refused, unknown);
}

/// The job stores no inter-cluster edges for a degraded run, so none are
/// recomputed for one, and its frameless cluster is `unframed`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_degraded_run_has_no_cluster_edges(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "gos-degraded").await;
    let x = seed_public_claim(&pool, agent, "gos degraded one").await;
    let y = seed_public_claim(&pool, agent, "gos degraded two").await;
    let run = seed_run(&pool, true).await;
    seed_cluster(&pool, run, &[(x, 0.5)]).await;
    seed_cluster(&pool, run, &[(y, 0.5)]).await;
    seed_edge(&pool, x, y, "supports").await;

    let state = split_state(&pool).await;
    let body = get_overview(&state, Caller(&pool, Uuid::nil()), NO_BOUND).await;
    assert_eq!(body["degraded"], true);
    assert_eq!(body["cluster_edges"], json!([]));
    let labels: Vec<&Value> = body["supernodes"]
        .as_array()
        .expect("supernodes")
        .iter()
        .map(|s| &s["label"])
        .collect();
    assert_eq!(labels, ["unframed", "unframed"]);
}

/// On an all-public corpus the recomputed aggregates ARE the ones the real
/// clustering job stored: same sizes, means, frames and edge weights.
#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_who_reads_everything_gets_what_the_job_stored(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "gos-parity").await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('gos', ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let mut cliques: Vec<Vec<Uuid>> = Vec::new();
    for (k, relationship) in ["SUPPORTS", "contradicts"].into_iter().enumerate() {
        let mut clique = Vec::new();
        for i in 0..4 - k {
            let id = seed_public_claim(&pool, agent, &format!("gos clique {k} member {i}")).await;
            sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
                .bind(id)
                .bind([0.25, 0.5, 0.75, 1.0][i])
                .execute(&pool)
                .await
                .expect("set betp");
            for earlier in &clique {
                seed_edge(&pool, *earlier, id, relationship).await;
            }
            clique.push(id);
        }
        cliques.push(clique);
    }
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(cliques[0][0])
    .bind(frame)
    .execute(&pool)
    .await
    .expect("seed claim_frames");
    seed_edge(&pool, cliques[0][1], cliques[1][1], "supports").await;

    let summary = run_clustering(
        &pool,
        &RunConfig {
            resolution: 1.0,
            retain_runs: 3,
        },
    )
    .await
    .expect("run_clustering");
    assert_eq!(summary.cluster_count, 2, "CALIBRATION: two cliques");
    let stored: Value = sqlx::query_scalar(
        "SELECT jsonb_agg(jsonb_build_object('cluster_id', id, 'size', size, \
                    'mean_betp', mean_betp, 'dominant_type', dominant_type, \
                    'dominant_frame_id', dominant_frame_id) ORDER BY size DESC) \
         FROM graph_clusters WHERE run_id = $1",
    )
    .bind(summary.run_id)
    .fetch_one(&pool)
    .await
    .expect("stored clusters");
    let stored_edges: Value = sqlx::query_scalar(
        "SELECT jsonb_agg(jsonb_build_object('a', cluster_a, 'b', cluster_b, 'weight', weight)) \
         FROM cluster_edges WHERE run_id = $1",
    )
    .bind(summary.run_id)
    .fetch_one(&pool)
    .await
    .expect("stored edges");

    let state = split_state(&pool).await;
    let mut body = get_overview(&state, Caller(&pool, Uuid::nil()), NO_BOUND).await;
    assert_eq!(body["supernodes"][0]["label"], frame.to_string());
    for s in body["supernodes"].as_array_mut().expect("supernodes") {
        s.as_object_mut().expect("object").remove("label");
    }
    assert_eq!(body["supernodes"], stored);
    assert_eq!(body["cluster_edges"], stored_edges);
}

/// Statements of other sessions on this database that wait for a lock.
async fn waiting(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_stat_activity \
         WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    .fetch_one(pool)
    .await
    .expect("read pg_stat_activity")
}

/// `timeout_ms` stops the query in the database: for a caller that waits, who
/// gets a 503, and for one that hung up, whose dropped request leaves no query
/// behind and no bound on the pooled connection. A lock wait stands in for a
/// slow aggregation: `statement_timeout` covers both.
#[sqlx::test(migrations = "../../migrations")]
async fn an_overview_past_its_timeout_stops_its_query(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "gos-timeout").await;
    let claim = seed_public_claim(&pool, agent, "gos timed").await;
    let run = seed_run(&pool, false).await;
    seed_cluster(&pool, run, &[(claim, 0.5)]).await;
    let state = split_state(&pool).await;
    let caller = Caller(&pool, agent);
    let request = |timeout_ms: i64, viewer: Viewer| {
        overview(
            ViewerExtractor(viewer),
            State(state.clone()),
            Query(OverviewParams {
                timeout_ms: Some(timeout_ms),
                ..NO_BOUND
            }),
        )
    };

    let (waits, hangs_up) = (caller.resolve().await, caller.resolve().await);
    let mut locker = pool.begin().await.expect("locker");
    sqlx::query("LOCK TABLE claims IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locker)
        .await
        .expect("hold claims");

    let refused = tokio::time::timeout(Duration::from_secs(10), request(300, waits))
        .await
        .expect("the overview outlived its timeout_ms")
        .expect_err("claims are locked");
    assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{refused:?}");

    let gave_up = tokio::time::timeout(Duration::from_millis(500), request(2_000, hangs_up)).await;
    assert!(gave_up.is_err(), "CALIBRATION: the caller hung up first");
    assert_eq!(
        waiting(&pool).await,
        1,
        "CALIBRATION: its query is still running"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(waiting(&pool).await, 0, "the query outlived its timeout_ms");
    locker.rollback().await.expect("release claims");

    // Every connection the pool hands out is back to its own bound.
    let viewer = caller.resolve().await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut read = state.read_as(&viewer).await.expect("read_as");
        let bound: String = sqlx::query_scalar("SHOW statement_timeout")
            .fetch_one(&mut *read)
            .await
            .expect("SHOW");
        assert_eq!(bound, "0");
        held.push(read);
    }
    drop(held);
    let body = get_overview(&state, caller, NO_BOUND).await;
    assert_eq!(body["supernodes"][0]["size"], 1);
}

/// `timeout_ms` cannot raise the database's own limit: a request that asks for
/// 8 s is still cancelled at the 300 ms every connection was given.
#[sqlx::test(migrations = "../../migrations")]
async fn a_long_timeout_does_not_raise_the_databases_own(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "gos-limit").await;
    let claim = seed_public_claim(&pool, agent, "gos limited").await;
    let run = seed_run(&pool, false).await;
    seed_cluster(&pool, run, &[(claim, 0.5)]).await;
    let viewer = Caller(&pool, agent).resolve().await;
    let mut locker = pool.begin().await.expect("locker");
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut *locker)
        .await
        .expect("database name");
    // For connections opened from here on: the state's.
    sqlx::query(&format!(
        "ALTER DATABASE \"{database}\" SET statement_timeout = '300ms'"
    ))
    .execute(&pool)
    .await
    .expect("set the database's limit");
    let state = split_state(&pool).await;
    sqlx::query("LOCK TABLE claims IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locker)
        .await
        .expect("hold claims");

    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        overview(
            ViewerExtractor(viewer),
            State(state),
            Query(OverviewParams {
                timeout_ms: Some(8_000),
                ..NO_BOUND
            }),
        ),
    )
    .await
    .expect("the request raised the database's own limit")
    .expect_err("claims are locked");
    assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{refused:?}");
    locker.rollback().await.expect("release claims");
}

/// [`split_state`] with one downgraded scoped connection, limited to 4 s.
async fn one_connection_state(pool: &PgPool, mode: SessionGucMode) -> (AppState, ScopedPool) {
    let scoped = one_connection_pool(pool, mode, Some(Duration::from_secs(4))).await;
    let mut state = split_state(pool).await;
    state.scoped = Some(scoped.clone());
    (state, scoped)
}

/// Two agents, and a run with one cluster the first can read.
async fn two_agents_and_a_run(pool: &PgPool) -> (Uuid, Uuid) {
    let (a, group) = seed_agent_with_group(pool, "first").await;
    let (b, _) = seed_agent_with_group(pool, "second").await;
    let claim = seed_group_claim(pool, a, group, "a private member").await;
    let run = seed_run(pool, false).await;
    seed_cluster(pool, run, &[(claim, 0.5)]).await;
    (a, b)
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_overview_dropped_at_any_poll_returns_a_clean_connection(pool: PgPool) {
    let (a, _) = two_agents_and_a_run(&pool).await;
    let mut left_open = vec![];
    for mode in [SessionGucMode::Session, SessionGucMode::Transaction] {
        let (state, scoped) = one_connection_state(&pool, mode).await;
        for timeout_ms in [Some(1_500), None] {
            let what = format!("{mode:?}, timeout {timeout_ms:?}");
            let mut finished = false;
            for polls in 1..80 {
                let viewer = Caller(&pool, a).resolve().await;
                all_released(&scoped).await;
                let request = overview(
                    ViewerExtractor(viewer),
                    State(state.clone()),
                    Query(OverviewParams {
                        limit: Some(5),
                        timeout_ms,
                        ..NO_BOUND
                    }),
                );
                let outcome = DroppedAfter::new(polls, request).await;
                finished = outcome.is_some();
                if let Some(served) = outcome {
                    drop(served.expect("overview"));
                }

                let mut next = scoped.inner().acquire().await.expect("next checkout");
                let (limit, principal): (String, String) = sqlx::query_as(
                    "SELECT current_setting('statement_timeout'), \
                            coalesce(current_setting('epigraph.principal_id', true), '')",
                )
                .fetch_one(&mut *next)
                .await
                .expect("settings");
                assert_eq!(limit, "4s", "{what}: time limit after poll {polls}");
                assert_eq!(principal, "", "{what}: stamp after poll {polls}");
                if in_transaction(&mut next).await {
                    left_open.push(format!("{what}, poll {polls}"));
                }
                if finished {
                    assert!(polls > 5, "CALIBRATION: {what}: only {polls} polls");
                    break;
                }
            }
            assert!(finished, "CALIBRATION: {what}: never ran to the end");
        }
    }
    assert!(left_open.is_empty(), "open after {left_open:#?}");
}

/// The statement after a dropped request commits on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_after_a_dropped_overview_is_kept(pool: PgPool) {
    let (a, b) = two_agents_and_a_run(&pool).await;
    sqlx::raw_sql("CREATE TABLE kept (n int); GRANT ALL ON kept TO epigraph_app")
        .execute(&pool)
        .await
        .expect("table");
    let mut lost = vec![];
    for mode in [SessionGucMode::Session, SessionGucMode::Transaction] {
        let (state, scoped) = one_connection_state(&pool, mode).await;
        for polls in 1..12_u32 {
            let viewer = Caller(&pool, a).resolve().await;
            all_released(&scoped).await;
            let request = overview(
                ViewerExtractor(viewer),
                State(state.clone()),
                Query(NO_BOUND),
            );
            let _ = DroppedAfter::new(polls, request).await;
            sqlx::query("INSERT INTO kept VALUES ($1)")
                .bind(polls as i32)
                .execute(scoped.inner())
                .await
                .expect("write");
            get_overview(&state, Caller(&pool, b), NO_BOUND).await;
            all_released(&scoped).await;
            let kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM kept WHERE n = $1)")
                .bind(polls as i32)
                .fetch_one(&pool)
                .await
                .expect("read");
            if !kept {
                lost.push((mode, polls));
            }
        }
        sqlx::query("TRUNCATE kept")
            .execute(&pool)
            .await
            .expect("truncate");
    }
    assert!(lost.is_empty(), "lost after {lost:?}");
}
