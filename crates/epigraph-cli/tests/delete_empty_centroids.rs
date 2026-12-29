//! `delete_empty_centroids` driven as a real process on real LOGIN roles, in
//! the deployed shape: `DATABASE_URL` is an `epigraph_app` login and
//! `MAINTENANCE_DATABASE_URL` an `epigraph_maintenance` login. Neither is a
//! superuser, so `--apply` works only by migration 560's grant.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::process::Command;

use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const REASON: &str = "their members moved to a later run";

async fn login(pool: &PgPool, parent: &str) -> String {
    let role = format!("centroids_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'probe-only' IN ROLE {parent}"
    ))
    .execute(pool)
    .await
    .expect("create the login");
    let base = viewer_fixture::database_url_for(pool).await;
    let (scheme, rest) = base.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    format!("{scheme}://{role}:probe-only@{host}")
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn summary(&self) -> Value {
        assert_eq!(self.code, Some(0), "{}\n{}", self.stdout, self.stderr);
        serde_json::from_str(&self.stdout).expect("stdout is one JSON object")
    }
}

fn command(args: &[&str], app: &str, maintenance: Option<&str>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_delete_empty_centroids"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", app)
        .env("RUST_LOG", "warn")
        .args(args)
        .current_dir(std::env::temp_dir());
    if let Some(m) = maintenance {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    cmd
}

fn run(args: &[&str], app: &str, maintenance: Option<&str>) -> Run {
    let out = command(args, app, maintenance).output();
    ended(out.expect("run delete_empty_centroids"))
}

fn ended(out: std::process::Output) -> Run {
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `(cluster, claim_count)` centroids of one run, `days` old.
async fn centroids(pool: &PgPool, run: Uuid, days: i32, clusters: &[(i32, i32)]) {
    for (cluster, count) in clusters {
        sqlx::query(
            "INSERT INTO cluster_centroids \
                 (cluster_run_id, cluster_id, umap_centroid, claim_count, created_at) \
             VALUES ($1, $2, array_fill(0.5::real, ARRAY[32])::vector, $3, \
                     now() - make_interval(days => $4))",
        )
        .bind(run)
        .bind(cluster)
        .bind(count)
        .bind(days)
        .execute(pool)
        .await
        .expect("seed the centroid");
    }
}

/// Place `claim` in a cluster, as the clustering scripts do: one row per claim.
async fn assign(db: impl sqlx::PgExecutor<'_>, claim: Uuid, cluster: i32, run: Uuid) {
    sqlx::query(
        "INSERT INTO claim_clusters (claim_id, cluster_id, centroid_distance, \
            second_centroid_dist, boundary_ratio, silhouette_score, cluster_run_id) \
         VALUES ($1, $2, 0.1, 0.2, 0.5, 0.5, $3) \
         ON CONFLICT (claim_id) DO UPDATE SET cluster_id = EXCLUDED.cluster_id, \
            cluster_run_id = EXCLUDED.cluster_run_id",
    )
    .bind(claim)
    .bind(cluster)
    .bind(run)
    .execute(db)
    .await
    .expect("assign the claim");
}

async fn stored(pool: &PgPool) -> Vec<(Uuid, i32)> {
    sqlx::query_as("SELECT cluster_run_id, cluster_id FROM cluster_centroids ORDER BY 1, 2")
        .fetch_all(pool)
        .await
        .expect("read the centroids")
}

async fn audited(pool: &PgPool) -> Vec<Value> {
    sqlx::query_scalar("SELECT details FROM security_events WHERE event_type = $1")
        .bind(epigraph_cli::empty_centroids::DELETED_EVENT)
        .fetch_all(pool)
        .await
        .expect("audit rows")
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_memberless_centroids_go_and_only_with_apply(pool: PgPool) {
    // Fixed so that the output's order (by run id) is known.
    let old = Uuid::from_u128(1);
    let newest = Uuid::from_u128(2);
    let (author, group) = viewer_fixture::seed_agent_with_group(&pool, "centroids").await;
    // Old run: 0 has a member of a PRIVATE group, 1 never had one, 2 lost its
    // members. Newest run: 0 is seeded and waits, 1 was split away.
    centroids(&pool, old, 9, &[(0, 1), (1, 0), (2, 5)]).await;
    centroids(&pool, newest, 1, &[(0, 0), (1, 4)]).await;
    let member = viewer_fixture::seed_group_claim(&pool, author, group, "member").await;
    assign(&pool, member, 0, old).await;
    let before = stored(&pool).await;
    assert_eq!(before.len(), 5, "CALIBRATION");

    let app = login(&pool, "epigraph_app").await;
    let maint = login(&pool, "epigraph_maintenance").await;
    let row = |run: Uuid, cluster: i32, count: i32| json!({"cluster_run_id": run, "cluster_id": cluster, "claim_count": count});
    let expected = |applied: bool| {
        json!({
            "applied": applied,
            "count": 3,
            "centroids": [row(old, 1, 0), row(old, 2, 5), row(newest, 1, 4)],
            "kept": [{
                "cluster_run_id": newest, "cluster_id": 0, "claim_count": 0,
                "why": "waits for its first assignment",
            }],
        })
    };

    assert_eq!(run(&[], &app, Some(&maint)).summary(), expected(false));
    assert_eq!(stored(&pool).await, before, "a dry run deletes nothing");

    // Refused: no reason, a blank one, no maintenance DSN (even when the
    // application DSN would do), an application login as the maintenance one.
    let apply = ["--apply", "--reason", REASON];
    for (args, dsn, maintenance, code, says) in [
        (&["--apply"][..], &app, Some(&maint), 2, "--reason"),
        (
            &["--apply", "--reason", " "],
            &app,
            Some(&maint),
            1,
            "--reason",
        ),
        (&apply, &maint, None, 1, "it is unset"),
        (
            &apply,
            &app,
            Some(&app),
            1,
            "does not satisfy epigraph_bypass()",
        ),
    ] {
        let refused = run(args, dsn, maintenance.map(String::as_str));
        assert_eq!(refused.code, Some(code), "{args:?}: {}", refused.stderr);
        assert!(
            refused.stderr.contains(says),
            "{args:?}: {}",
            refused.stderr
        );
    }
    assert_eq!(stored(&pool).await, before);
    assert_eq!(audited(&pool).await, Vec::<Value>::new());

    assert_eq!(run(&apply, &app, Some(&maint)).summary(), expected(true));
    assert_eq!(stored(&pool).await, [(old, 0), (newest, 0)]);
    let audit = audited(&pool).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["reason"], REASON);
    assert_eq!(audit[0]["deleted"], expected(true)["centroids"]);

    // Nothing left to do: no second audit row.
    assert_eq!(run(&apply, &app, Some(&maint)).summary()["count"], 0);
    assert_eq!(audited(&pool).await.len(), 1);
}

/// 560's undo takes the grant back, and with it only `--apply`.
#[sqlx::test(migrations = "../../migrations")]
async fn without_the_grant_apply_fails_and_deletes_nothing(pool: PgPool) {
    centroids(&pool, Uuid::from_u128(1), 9, &[(0, 3)]).await;
    centroids(&pool, Uuid::from_u128(2), 1, &[(0, 0)]).await;
    let undo = include_str!("../../../docs/runbooks/560-undo.sql");
    sqlx::raw_sql(undo).execute(&pool).await.expect("the undo");
    let app = login(&pool, "epigraph_app").await;
    let maint = login(&pool, "epigraph_maintenance").await;

    assert_eq!(run(&[], &app, Some(&maint)).summary()["count"], 1);
    let refused = run(&["--apply", "--reason", REASON], &app, Some(&maint));
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("permission denied for table cluster_centroids"),
        "{}",
        refused.stderr
    );
    assert_eq!(stored(&pool).await.len(), 2);
    assert_eq!(audited(&pool).await, Vec::<Value>::new());
}

/// A run that stores no centroids took every member of the newest run. The
/// newest run keeps its centroids, or `--assign-only` would go on with an older
/// run; the older run loses its own as usual.
#[sqlx::test(migrations = "../../migrations")]
async fn the_newest_run_never_loses_its_last_centroids(pool: PgPool) {
    let (old, newest, later) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let (author, group) = viewer_fixture::seed_agent_with_group(&pool, "centroids").await;
    centroids(&pool, old, 9, &[(0, 2), (1, 2)]).await;
    centroids(&pool, newest, 1, &[(0, 1), (1, 3)]).await;
    let one = viewer_fixture::seed_group_claim(&pool, author, group, "one").await;
    let two = viewer_fixture::seed_group_claim(&pool, author, group, "two").await;
    assign(&pool, one, 0, old).await;
    assign(&pool, two, 0, later).await;
    let app = login(&pool, "epigraph_app").await;
    let maint = login(&pool, "epigraph_maintenance").await;
    let apply = ["--apply", "--reason", REASON];

    let dry = run(&[], &app, Some(&maint)).summary();
    let done = run(&apply, &app, Some(&maint));
    assert_eq!(
        stored(&pool).await,
        [(old, 0), (newest, 0), (newest, 1)],
        "{}",
        done.stdout
    );
    let summary = done.summary();
    assert_eq!(dry["kept"], summary["kept"], "the dry run says the same");
    let kept: Vec<_> = summary["kept"].as_array().expect("kept").iter().collect();
    assert_eq!(kept.len(), 2, "{summary}");
    for row in kept {
        assert_eq!(row["cluster_run_id"], json!(newest));
        assert_eq!(row["why"], "the newest run would keep no centroid", "{row}");
    }

    // One member back: the other cluster was split away and goes.
    assign(&pool, two, 0, newest).await;
    assert_eq!(run(&apply, &app, Some(&maint)).summary()["count"], 1);
    assert_eq!(stored(&pool).await, [(old, 0), (newest, 0)]);
}

/// An apply waits for an assignment that has not committed, then counts it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_waits_for_an_assignment_in_progress(pool: PgPool) {
    let (old, newest) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let (author, group) = viewer_fixture::seed_agent_with_group(&pool, "centroids").await;
    centroids(&pool, old, 9, &[(0, 1), (1, 1)]).await;
    centroids(&pool, newest, 1, &[(0, 0)]).await;
    let member = viewer_fixture::seed_group_claim(&pool, author, group, "member").await;
    let app = login(&pool, "epigraph_app").await;
    let maint = login(&pool, "epigraph_maintenance").await;

    let mut writer = pool.begin().await.expect("begin");
    assign(&mut *writer, member, 0, old).await;
    let mut child = command(&["--apply", "--reason", REASON], &app, Some(&maint))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start delete_empty_centroids");
    let mut waiting = false;
    while !waiting && child.try_wait().expect("poll the child").is_none() {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
                             WHERE relation = 'claim_clusters'::regclass AND NOT granted)",
        )
        .fetch_one(&pool)
        .await
        .expect("read the locks");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    writer.commit().await.expect("commit the assignment");
    let done = ended(child.wait_with_output().expect("the apply ends"));
    assert_eq!(
        stored(&pool).await,
        [(old, 0), (newest, 0)],
        "the cluster got a member: {}",
        done.stdout
    );
    assert!(waiting, "the apply waited for the writer");
    assert_eq!(done.summary()["count"], 1);
}
