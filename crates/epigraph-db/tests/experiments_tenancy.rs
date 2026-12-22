//! Migration 426 (backlog 75d6dd3c, NRS T1 first slice): `experiments`
//! carries the tenancy of its hypothesis claim and `experiment_results` the
//! tenancy of its experiment, under FORCEd row security, measured AS the
//! application role under real stamps.
//!
//! An experiment's row holds its protocol and method choice; a result's row
//! its raw and processed measurements. Before 426 neither table had tenancy or
//! row security (069 ledgered `experiments` in `tenancy_exempt`), so ANY
//! application session read every experiment and result of every hypothesis,
//! group-private ones included, and an edge onto one met it as public.
//!
//! * A non-member, stamped or unstamped, reads no experiment or result of a
//!   group hypothesis; a member reads them; everyone reads a public one's.
//! * Both follow the hypothesis: narrowing the claim hides them, restoring it
//!   shows them again.
//! * A session writes an experiment or result only into a group it writes
//!   (the routes' hypothesis write gate), never re-points one and never
//!   changes its visibility; the row's pair is its parent's whatever the
//!   writer declared.
//! * An edge onto a group experiment or result is a group edge, at write time
//!   and (for an edge written before 426) after the migration's re-meet.
//!
//! # Verified to fail
//!
//! The first four tests and the edge test name no column 426 adds, so they
//! run on a pre-426 schema. With `migrations/426_experiments_tenancy.sql` moved
//! out of the directory: `a_non_member_reads_no_experiment_of_a_group_hypothesis`
//! fails on the unstamped read (it reads all four protocols),
//! `experiments_and_results_follow_their_hypothesis` on the first
//! post-narrowing read, `a_session_writes_an_experiment_only_into_a_group_it_writes`
//! on the stranger's insert (`Ok(1)`, not 42501), and
//! `an_edge_onto_a_group_experiment_is_a_group_edge` on the result edge's
//! visibility (`public`). With the two follow triggers dropped, the follow test
//! fails the same way; with the `epigraph_node_tenancy` arms reverted, the edge
//! test does.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

struct World {
    scoped: ScopedPool,
    /// An UNSTAMPED `epigraph_app` session: the raw application DSN.
    plain: PgPool,
    member: Viewer,
    stranger: Viewer,
    author: Uuid,
    group: Uuid,
    private_hypothesis: Uuid,
    public_hypothesis: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (m, g) = fixture::seed_agent_with_group(pool, "exp-member").await;
    let (s, _) = fixture::seed_agent_with_group(pool, "exp-stranger").await;
    let private_hypothesis = fixture::seed_group_claim(pool, m, g, "exp private hypothesis").await;
    // A public hypothesis OWNED by the member's group (public claims written
    // by an agent belong to its group; the stranger reads but does not write it).
    let public_hypothesis = fixture::seed_group_claim(pool, m, g, "exp public hypothesis").await;
    set_claim_visibility(pool, public_hypothesis, "public").await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        member: Viewer::resolve(pool, m).await.expect("member viewer"),
        stranger: Viewer::resolve(pool, s).await.expect("stranger viewer"),
        author: m,
        group: g,
        private_hypothesis,
        public_hypothesis,
    }
}

/// Set a claim's visibility on the harness superuser, as a maintenance
/// re-tenant does (a widening through the declassification switch 238 reads).
async fn set_claim_visibility(pool: &PgPool, claim: Uuid, visibility: &str) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query("UPDATE claims SET visibility = $2 WHERE id = $1")
        .bind(claim)
        .bind(visibility)
        .execute(&mut *tx)
        .await
        .expect("re-tenant the claim");
    tx.commit().await.expect("commit");
}

/// One experiment on `hypothesis` with `protocol`, and one result of it whose
/// `data_source` is `manual`, written on the harness superuser with no tenancy
/// columns named (the shape every writer in the tree uses). Returns
/// `(experiment, result)`.
async fn seeded_experiment(
    pool: &PgPool,
    hypothesis: Uuid,
    author: Uuid,
    protocol: &str,
) -> (Uuid, Uuid) {
    let x: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(hypothesis)
    .bind(author)
    .bind(protocol)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    let r: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements) \
         VALUES ($1, 'manual', jsonb_build_array($2::text)) RETURNING id",
    )
    .bind(x)
    .bind(protocol)
    .fetch_one(pool)
    .await
    .expect("seed result");
    (x, r)
}

/// The protocols of the experiments, and the first raw measurement of the
/// results, that `conn` reads, each sorted.
async fn read_on(conn: &mut sqlx::PgConnection) -> (Vec<String>, Vec<String>) {
    let xs: Vec<String> = sqlx::query_scalar("SELECT protocol FROM experiments ORDER BY protocol")
        .fetch_all(&mut *conn)
        .await
        .expect("read experiments");
    let rs: Vec<String> =
        sqlx::query_scalar("SELECT raw_measurements->>0 FROM experiment_results ORDER BY 1")
            .fetch_all(&mut *conn)
            .await
            .expect("read experiment_results");
    (xs, rs)
}

async fn read_as(w: &World, viewer: &Viewer) -> (Vec<String>, Vec<String>) {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let out = read_on(&mut read).await;
    read.commit().await.expect("close read");
    out
}

async fn read_unstamped(w: &World) -> (Vec<String>, Vec<String>) {
    let mut conn = w.plain.acquire().await.expect("unstamped connection");
    read_on(&mut conn).await
}

fn both(v: &[&str]) -> (Vec<String>, Vec<String>) {
    let s: Vec<String> = v.iter().map(|s| (*s).to_string()).collect();
    (s.clone(), s)
}

/// `Err(SQLSTATE)` or `Ok(rows affected)` of `sql` (binding `id`, then
/// `author`) on a transaction stamped from `viewer`, rolled back.
async fn write_as(
    w: &World,
    viewer: &Viewer,
    sql: &str,
    id: Uuid,
    author: Uuid,
) -> Result<u64, String> {
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let r = sqlx::query(sql)
        .bind(id)
        .bind(author)
        .execute(&mut *tx)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| {
            e.as_database_error()
                .and_then(|d| d.code().map(|c| c.to_string()))
                .unwrap_or_else(|| e.to_string())
        });
    drop(tx);
    r
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_non_member_reads_no_experiment_of_a_group_hypothesis(pool: PgPool) {
    let w = world(&pool).await;
    seeded_experiment(&pool, w.private_hypothesis, w.author, "b private").await;
    seeded_experiment(&pool, w.public_hypothesis, w.author, "a public").await;

    assert_eq!(
        read_unstamped(&w).await,
        both(&["a public"]),
        "an unstamped application session (the raw application DSN) must read the experiments \
         and results of public hypotheses only"
    );
    assert_eq!(
        read_as(&w, &w.stranger).await,
        both(&["a public"]),
        "a stamped non-member must read no experiment or result of a group hypothesis"
    );
    assert_eq!(
        read_as(&w, &w.member).await,
        both(&["a public", "b private"]),
        "a member of the owner group reads its group's experiments and every public one"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn experiments_and_results_follow_their_hypothesis(pool: PgPool) {
    let w = world(&pool).await;
    seeded_experiment(&pool, w.public_hypothesis, w.author, "a run").await;
    assert_eq!(
        read_as(&w, &w.stranger).await,
        both(&["a run"]),
        "public before"
    );

    // restrict-claims / the privatization batch: a maintenance write on the
    // CLAIM; nothing touches the experiment or its result directly.
    set_claim_visibility(&pool, w.public_hypothesis, "group").await;
    assert_eq!(
        read_unstamped(&w).await,
        both(&[]),
        "after its hypothesis is narrowed, neither row stays readable to an unstamped session"
    );
    assert_eq!(
        read_as(&w, &w.stranger).await,
        both(&[]),
        "after its hypothesis is narrowed, neither row stays readable to a non-member"
    );
    assert_eq!(
        read_as(&w, &w.member).await,
        both(&["a run"]),
        "the member still reads both"
    );

    // The privatization RESTORE.
    set_claim_visibility(&pool, w.public_hypothesis, "public").await;
    assert_eq!(
        read_as(&w, &w.stranger).await,
        both(&["a run"]),
        "a restored hypothesis's experiment and result are public again"
    );
}

/// The author publicizing its group hypothesis through the real definer, on
/// the application role under its own stamp: the follow re-stamps the
/// experiment and result (the row guard admits the follow's frame, not the
/// app session), so a non-member reads both afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn an_app_publicize_of_the_hypothesis_takes_its_experiments_with_it(pool: PgPool) {
    let w = world(&pool).await;
    seeded_experiment(&pool, w.private_hypothesis, w.author, "a run").await;
    assert_eq!(read_as(&w, &w.stranger).await, both(&[]), "private before");

    let v = Viewer::resolve(&pool, w.author)
        .await
        .expect("author viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    let principal = w.author.to_string();
    let claims = vec![w.private_hypothesis];
    let out: Vec<(Uuid, String)> = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', $2, false), \
                    set_config('epigraph.principal_id', $3, false)",
        )
        .bind(&groups)
        .bind(&writable)
        .bind(&principal)
        .execute(&mut *conn)
        .await
        .expect("stamp the author");
        let out = sqlx::query_as(
            "SELECT claim_id, outcome FROM public.epigraph_publicize_claims($1, 'open it up')",
        )
        .bind(&claims)
        .fetch_all(&mut *conn)
        .await
        .expect("publicize on the app role (no EXP04 from the follow)");
        (conn, out)
    })
    .await;
    assert_eq!(
        out,
        vec![(w.private_hypothesis, "publicized".to_string())],
        "the author publicizes its own group hypothesis"
    );

    assert_eq!(
        read_as(&w, &w.stranger).await,
        both(&["a run"]),
        "an app-initiated publicize carries the experiment and its result to public"
    );
    let pairs: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT visibility, owner_group_id FROM experiments \
         UNION ALL SELECT visibility, owner_group_id FROM experiment_results",
    )
    .fetch_all(&pool)
    .await
    .expect("read pairs");
    assert_eq!(pairs.len(), 2, "{pairs:?}");
    assert!(
        pairs
            .iter()
            .all(|(vis, g)| vis == "public" && *g == w.group),
        "{pairs:?}"
    );
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_session_writes_an_experiment_only_into_a_group_it_writes(pool: PgPool) {
    let w = world(&pool).await;
    let stranger = w.stranger.principal().expect("stranger principal");
    let insert = "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
                  VALUES ($1, $2, 'p')";
    assert_eq!(
        write_as(&w, &w.member, insert, w.private_hypothesis, w.author).await,
        Ok(1),
        "a writer of the owner group records an experiment on its private hypothesis"
    );
    assert_eq!(
        write_as(&w, &w.member, insert, w.public_hypothesis, w.author).await,
        Ok(1),
        "and on its public one"
    );
    assert_eq!(
        write_as(&w, &w.stranger, insert, w.private_hypothesis, stranger).await,
        Err("42501".into()),
        "a stranger cannot record an experiment on a hypothesis it does not read"
    );
    assert_eq!(
        write_as(&w, &w.stranger, insert, w.public_hypothesis, stranger).await,
        Err("42501".into()),
        "a READER of a public hypothesis outside its owner group cannot record an experiment \
         on it either: the routes' hypothesis write gate, now the row's own rule"
    );

    let (x, r) = seeded_experiment(&pool, w.public_hypothesis, w.author, "seeded").await;
    for (sql, id) in [
        (
            "UPDATE experiments SET status = 'running' WHERE id = $1 AND $2::uuid IS NOT NULL",
            x,
        ),
        (
            "UPDATE experiment_results SET status = 'complete' \
             WHERE id = $1 AND $2::uuid IS NOT NULL",
            r,
        ),
    ] {
        assert_eq!(
            write_as(&w, &w.stranger, sql, id, stranger).await,
            Err("42501".into()),
            "a non-writer cannot edit a public experiment or result it reads: {sql}"
        );
        assert_eq!(
            write_as(&w, &w.member, sql, id, w.author).await,
            Ok(1),
            "a writer of the owner group edits it: {sql}"
        );
    }
    for (sql, id) in [
        (
            "DELETE FROM experiment_results WHERE id = $1 AND $2::uuid IS NOT NULL",
            r,
        ),
        (
            "DELETE FROM experiments WHERE id = $1 AND $2::uuid IS NOT NULL",
            x,
        ),
    ] {
        assert_eq!(
            write_as(&w, &w.stranger, sql, id, stranger).await,
            Ok(0),
            "a non-writer deletes nothing: {sql}"
        );
    }
}

/// A READER of the owner group (a member whose role does not write) reads the
/// group's experiments and results but writes none: the row policy's WITH
/// CHECK is the group's WRITABLE set, not the set it reads.
///
/// Verified to fail: with 426's `<t>_tenancy` WITH CHECK changed from
/// `epigraph_writable_groups()` to `epigraph_session_groups()`, the reader's
/// experiment insert returns `Ok(1)` instead of 42501.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_of_the_owner_group_reads_its_experiments_but_writes_none(pool: PgPool) {
    let w = world(&pool).await;
    let (reader_agent, _) = fixture::seed_agent_with_group(&pool, "exp-reader").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(w.group)
    .bind(reader_agent)
    .execute(&pool)
    .await
    .expect("a reader joins the owner group");
    let reader = Viewer::resolve(&pool, reader_agent)
        .await
        .expect("reader viewer");
    let (x, r) = seeded_experiment(&pool, w.private_hypothesis, w.author, "reader-reads").await;
    assert_eq!(
        read_as(&w, &reader).await,
        both(&["reader-reads"]),
        "CALIBRATION: a reader of the owner group reads its private experiment and result, \
         so a refusal below is the write rule and not an unreadable row"
    );

    for (sql, id, what) in [
        (
            "INSERT INTO experiments (hypothesis_id, created_by, protocol) VALUES ($1, $2, 'r')",
            w.private_hypothesis,
            "record an experiment",
        ),
        (
            "INSERT INTO experiment_results (experiment_id, data_source) \
             VALUES ($1, 'manual') RETURNING $2::uuid",
            x,
            "record a result",
        ),
        (
            "UPDATE experiments SET status = 'running' WHERE id = $1 AND $2::uuid IS NOT NULL",
            x,
            "edit an experiment",
        ),
        (
            "UPDATE experiment_results SET status = 'complete' \
             WHERE id = $1 AND $2::uuid IS NOT NULL",
            r,
            "edit a result",
        ),
    ] {
        assert_eq!(
            write_as(&w, &reader, sql, id, reader_agent).await,
            Err("42501".into()),
            "a reader of the owner group cannot {what}"
        );
        assert_eq!(
            write_as(&w, &w.member, sql, id, w.author).await,
            Ok(1),
            "CALIBRATION: a writer of the owner group can {what}"
        );
    }
}

/// Two result submissions to ONE experiment at once, each as
/// `submit_results` runs it: insert the result, then set the experiment's
/// status, in one transaction stamped from a writer. The second waits for the
/// first and both commit.
///
/// Verified to fail: with the result stamp's parent lock back to `FOR SHARE`,
/// each transaction holds a share lock on the experiment that the other's
/// status UPDATE waits on, and one is aborted with 40P01.
#[sqlx::test(migrations = "../../migrations")]
async fn two_result_submissions_to_one_experiment_queue_and_do_not_deadlock(pool: PgPool) {
    use epigraph_db::{ExperimentRepository, ExperimentResultRepository};
    use std::sync::atomic::{AtomicBool, Ordering};

    let w = world(&pool).await;
    let (x, _) = seeded_experiment(&pool, w.private_hypothesis, w.author, "queued").await;
    let raw = serde_json::json!([1.0]);

    let mut a = w.scoped.begin_as(&w.member).await.expect("A's stamped tx");
    sqlx::query("SET LOCAL lock_timeout = '30s'")
        .execute(&mut *a)
        .await
        .expect("A lock_timeout");
    ExperimentResultRepository::create(&mut *a, x, "manual", &raw, 1)
        .await
        .expect("A: the first result");

    let mut b = w.scoped.begin_as(&w.member).await.expect("B's stamped tx");
    sqlx::query("SET LOCAL lock_timeout = '30s'")
        .execute(&mut *b)
        .await
        .expect("B lock_timeout");
    let b_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *b)
        .await
        .expect("B's pid");

    let b_done = AtomicBool::new(false);
    let (raw_ref, done_ref, pool_ref) = (&raw, &b_done, &pool);
    let second = async move {
        let out = async {
            ExperimentResultRepository::create(&mut *b, x, "manual", raw_ref, 1).await?;
            ExperimentRepository::update_status(&mut *b, x, "collecting").await?;
            b.commit().await
        }
        .await
        .map_err(|e| e.to_string());
        done_ref.store(true, Ordering::SeqCst);
        out
    };
    let first = async move {
        // B either queues behind A's lock (at its insert, or at its status
        // UPDATE) or has finished; A goes on only once B is in one of those.
        let mut waited = false;
        for _ in 0..500 {
            if done_ref.load(Ordering::SeqCst) {
                break;
            }
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE pid = $1 AND wait_event_type = 'Lock')",
            )
            .bind(b_pid)
            .fetch_one(pool_ref)
            .await
            .expect("read pg_stat_activity");
            if blocked {
                waited = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let out = async {
            ExperimentRepository::update_status(&mut *a, x, "collecting").await?;
            a.commit().await
        }
        .await
        .map_err(|e| e.to_string());
        (waited, out)
    };
    let ((waited, first), second) =
        tokio::time::timeout(std::time::Duration::from_secs(90), async {
            tokio::join!(first, second)
        })
        .await
        .expect("the two submissions finish (no hang)");
    assert!(
        waited,
        "CALIBRATION: the second submission waited on the first's lock"
    );
    assert!(
        first.is_ok() && second.is_ok(),
        "both submissions commit, neither is a deadlock victim: first {first:?}, \
         second {second:?}"
    );
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM experiment_results WHERE experiment_id = $1")
            .bind(x)
            .fetch_one(&pool)
            .await
            .expect("count results");
    assert_eq!(n, 3, "the seeded result and both submitted ones");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_onto_a_group_experiment_is_a_group_edge(pool: PgPool) {
    let w = world(&pool).await;
    let (x, r) = seeded_experiment(&pool, w.private_hypothesis, w.author, "edge").await;
    // The CLI's `result_of` edge (bin/experiment.rs): neither end is a claim.
    let (vis, owner): (String, Uuid) = sqlx::query_as(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'experiment_result', $2, 'experiment', 'result_of') \
         RETURNING visibility::text, owner_group_id",
    )
    .bind(r)
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("result_of edge");
    assert_eq!(
        (vis.as_str(), owner),
        ("group", w.group),
        "an edge between a private experiment and its result takes their group, never \
         ('public', world)"
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE relationship = 'result_of'")
        .fetch_one(&w.plain)
        .await
        .expect("unstamped edge read");
    assert_eq!(
        n, 0,
        "an unstamped session reads no edge of a private experiment"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_stamp_is_the_parent_pair_and_a_row_is_never_moved(pool: PgPool) {
    let w = world(&pool).await;
    let world_group = fixture::world_group(&pool).await;
    // A writer that DECLARES ('public', world) gets its parent's pair.
    let (x, vis, owner): (Uuid, String, Uuid) = sqlx::query_as(
        "INSERT INTO experiments (hypothesis_id, created_by, visibility, owner_group_id) \
         VALUES ($1, $2, 'public', $3) RETURNING id, visibility::text, owner_group_id",
    )
    .bind(w.private_hypothesis)
    .bind(w.author)
    .bind(world_group)
    .fetch_one(&pool)
    .await
    .expect("stamped experiment insert");
    assert_eq!(
        (vis.as_str(), owner),
        ("group", w.group),
        "the hypothesis's pair"
    );
    let (r, vis, owner): (Uuid, String, Uuid) = sqlx::query_as(
        "INSERT INTO experiment_results (experiment_id, data_source, visibility, owner_group_id) \
         VALUES ($1, 'manual', 'public', $2) RETURNING id, visibility::text, owner_group_id",
    )
    .bind(x)
    .bind(world_group)
    .fetch_one(&pool)
    .await
    .expect("stamped result insert");
    assert_eq!(
        (vis.as_str(), owner),
        ("group", w.group),
        "the experiment's pair"
    );

    let code = |e: sqlx::Error| {
        e.as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()))
    };
    // Not even the harness superuser re-points a row: it would keep its old
    // parent's pair.
    let repoint = sqlx::query("UPDATE experiments SET hypothesis_id = $2 WHERE id = $1")
        .bind(x)
        .bind(w.public_hypothesis)
        .execute(&pool)
        .await
        .expect_err("an experiment is never re-pointed");
    assert_eq!(code(repoint), Some("42501".into()));
    let (x2, _) = seeded_experiment(&pool, w.public_hypothesis, w.author, "other").await;
    let repoint = sqlx::query("UPDATE experiment_results SET experiment_id = $2 WHERE id = $1")
        .bind(r)
        .bind(x2)
        .execute(&pool)
        .await
        .expect_err("a result is never re-pointed");
    assert_eq!(code(repoint), Some("42501".into()));

    // A writer of the owner group cannot widen its own private experiment.
    assert_eq!(
        write_as(
            &w,
            &w.member,
            "UPDATE experiments SET visibility = 'public' WHERE id = $1 AND $2::uuid IS NOT NULL",
            x,
            w.author,
        )
        .await,
        Err("42501".into()),
        "an experiment's visibility is its hypothesis's; no application session changes it"
    );
    // The same guard (EXP04) on the result table. The writer passes the row
    // policy (its group owns the row), so only the guard refuses this.
    assert_eq!(
        write_as(
            &w,
            &w.member,
            "UPDATE experiment_results SET visibility = 'public' \
             WHERE id = $1 AND $2::uuid IS NOT NULL",
            r,
            w.author,
        )
        .await,
        Err("42501".into()),
        "a result's visibility is its experiment's; no application session changes it"
    );

    for (sql, id) in [
        (
            "INSERT INTO experiments (hypothesis_id, created_by) VALUES ($1, $2)",
            Uuid::new_v4(),
        ),
        (
            "INSERT INTO experiment_results (experiment_id, data_source) \
             VALUES ($1, 'manual') RETURNING $2::uuid",
            Uuid::new_v4(),
        ),
    ] {
        let err = sqlx::query(sql)
            .bind(id)
            .bind(w.author)
            .execute(&pool)
            .await
            .expect_err("a row of no parent is refused");
        assert_eq!(code(err), Some("23503".into()), "{sql}");
    }
}

/// The migrations up to and including `version`.
fn migrator_through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

#[sqlx::test(migrations = false)]
async fn the_backfill_takes_each_parents_pair_and_re_meets_the_edges(pool: PgPool) {
    migrate(&pool, &migrator_through(425)).await;
    let (m, g) = fixture::seed_agent_with_group(&pool, "exp-bf").await;
    let private_h = fixture::seed_group_claim(&pool, m, g, "bf private").await;
    let public_h = fixture::seed_public_claim(&pool, m, "bf public").await;
    let (px, pr) = seeded_experiment(&pool, private_h, m, "bf private run").await;
    let (qx, qr) = seeded_experiment(&pool, public_h, m, "bf public run").await;
    let mut edges = Vec::new();
    for (s, t) in [(pr, px), (qr, qx)] {
        let e: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'experiment_result', $2, 'experiment', 'result_of') RETURNING id",
        )
        .bind(s)
        .bind(t)
        .fetch_one(&pool)
        .await
        .expect("pre-426 edge");
        edges.push(e);
    }
    let pre: String = sqlx::query_scalar("SELECT visibility::text FROM edges WHERE id = $1")
        .bind(edges[0])
        .fetch_one(&pool)
        .await
        .expect("pre-426 edge pair");
    assert_eq!(
        pre, "public",
        "CALIBRATION: below 426 a private experiment's edge is public"
    );

    migrate(&pool, &MIGRATOR).await;

    let world_group = fixture::world_group(&pool).await;
    let pair = |table: &'static str, id: Uuid| {
        let pool = pool.clone();
        async move {
            let (v, o): (String, Uuid) = sqlx::query_as(&format!(
                "SELECT visibility::text, owner_group_id FROM {table} WHERE id = $1"
            ))
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("pair");
            (v, o)
        }
    };
    let grp = ("group".to_string(), g);
    let publ = ("public".to_string(), world_group);
    assert_eq!(pair("experiments", px).await, grp);
    assert_eq!(pair("experiment_results", pr).await, grp);
    assert_eq!(pair("experiments", qx).await, publ);
    assert_eq!(pair("experiment_results", qr).await, publ);
    assert_eq!(
        pair("edges", edges[0]).await,
        grp,
        "the private experiment's edge is re-met into its group"
    );
    assert_eq!(
        pair("edges", edges[1]).await,
        publ,
        "the public one's is left as it was"
    );
}

/// The `public` catalog by name: relations with their row-security flags,
/// functions (definition md5, owner, ACL), policies, triggers, constraints,
/// the two tables' columns, the entity-type tiers and the exemption registry.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || c.relrowsecurity::text || ' ' || c.relforcerowsecurity::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || a.attrelid::regclass::text || '.' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull::text \
           FROM pg_attribute a \
          WHERE a.attrelid IN ('public.experiments'::regclass, \
                               'public.experiment_results'::regclass) \
            AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname || ' ' || pol.polcmd::text || ' ' \
                || COALESCE(pg_get_expr(pol.polqual, pol.polrelid), '-') || ' ' \
                || COALESCE(pg_get_expr(pol.polwithcheck, pol.polrelid), '-') \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname || ' ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'tier ' || type_name || ' ' || tenancy_tier FROM entity_types \
         UNION ALL \
         SELECT 'exempt ' || table_name || ' ' || md5(reason || residual || reviewed_by) \
           FROM tenancy_exempt",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

/// `docs/runbooks/426-undo.sql` returns the catalog exactly to the one below
/// 426 (069's registry row and 405's oracle restored), and a second run
/// changes nothing.
#[sqlx::test(migrations = false)]
async fn the_426_undo_returns_the_catalog_below_426(pool: PgPool) {
    migrate(&pool, &migrator_through(425)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &migrator_through(426)).await;
    let through = catalog(&pool).await;
    assert!(
        through
            .difference(&before)
            .any(|e| e.starts_with("pol experiments.experiments_tenancy ")),
        "CALIBRATION: 426 adds the tenancy policy"
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/426-undo.sql"),
    )
    .expect("426-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 426"
        );
    }
}

/// `docs/runbooks/426-undo.sql` refuses (55000, nothing changed) when a later
/// migration has re-stated `epigraph_node_tenancy`: restoring 405's body over
/// it would silently drop that migration's arm.
///
/// Verified to fail: without the undo's prosrc md5 check, the undo applies
/// over the re-stated oracle and replaces it.
#[sqlx::test(migrations = false)]
async fn the_426_undo_refuses_an_oracle_a_later_migration_re_stated(pool: PgPool) {
    migrate(&pool, &migrator_through(426)).await;
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_node_tenancy(uuid, text)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("the oracle's definition");
    // A later migration's re-statement: the same function with one more line.
    let restated = def.replacen("BEGIN", "BEGIN\n    -- a later migration's arm", 1);
    assert_ne!(
        restated, def,
        "CALIBRATION: the re-statement changes the body"
    );
    sqlx::raw_sql(&restated)
        .execute(&pool)
        .await
        .expect("re-state the oracle");
    let before = catalog(&pool).await;

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/426-undo.sql"),
    )
    .expect("426-undo.sql");
    let mut conn = pool.acquire().await.expect("undo connection");
    let err = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses a re-stated oracle");
    assert_eq!(
        err.as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string())),
        Some("55000".into()),
        "{err}"
    );
    let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
    drop(conn);
    assert_eq!(
        catalog(&pool)
            .await
            .symmetric_difference(&before)
            .collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "the refused undo changed nothing"
    );
}
