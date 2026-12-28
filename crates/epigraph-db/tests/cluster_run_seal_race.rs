//! A clustering run places no claim that was sealed while it ran.
//!
//! The nightly job reads its claims, clusters them for as long as that takes,
//! and only then writes the membership rows. A seal deletes the rows that
//! exist when it runs, so a row written after it, from a list read before it,
//! would stay until the run is retired. The bridge route does the same within
//! one request. Every writer therefore looks again inside its own transaction,
//! under a lock on the claim rows, and keeps no row of a sealed claim.
//!
//! Three orders are pinned for each writer: the seal committed before the
//! write, the seal still open when the write starts, and the write open when
//! the seal starts. No sleep decides an order: a transaction is committed when
//! a backend of the test database is seen waiting for a lock.
//!
//! The lock also stops edits of the claims that take the row `FOR UPDATE`, so
//! it comes last: while a run's rows are still being written, its claims are
//! free.
//!
//! The writers run here as in production: the nightly ones as the maintenance
//! role, which may delete only what it was granted, and the bridge writer as
//! the application role, on a transaction stamped for a member of the claims'
//! group, so row security filters its lock, its look and its delete.
//!
//! # Verified to fail
//!
//! Without the second look, every writer places the sealed claim in the first
//! two orders. With the look and the lock in one statement, the second order
//! fails: the statement's snapshot is older than the seal it waited for.
//! Without the lock, the third fails for the two cluster writers: the seal
//! looks for rows before the write has committed them. (A neighbourhood row
//! has a foreign key to its claim, so writing it locks the claim too.) With
//! the lock ahead of the inserts, the claims are not free.

mod viewer_fixture;

use epigraph_db::repos::cluster_neighborhood::{ClusterNeighborhoodRepository, NewNeighborhood};
use epigraph_db::repos::cluster_run::{ClusterRunRepository, NewGraphCluster};
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{DbError, RefusalKind, ScopedPool, SessionGucMode};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

const CLUSTERS: &str = "claim_cluster_membership";
const NEIGHBORHOODS: &str = "claim_neighborhood_membership";

/// The writers under test.
#[derive(Clone, Copy)]
enum Writer {
    Louvain,
    Neighborhoods,
    Bridge,
}

impl Writer {
    /// The membership table it writes.
    fn table(self) -> &'static str {
        match self {
            Self::Louvain | Self::Bridge => CLUSTERS,
            Self::Neighborhoods => NEIGHBORHOODS,
        }
    }
}

/// The two claims of a run: `open` stays as it is, `sealed` gets sealed.
#[derive(Clone)]
struct Seeded {
    agent: Uuid,
    group: Uuid,
    open: Uuid,
    sealed: Uuid,
    theme: Uuid,
}

async fn seed(pool: &PgPool) -> Seeded {
    let (agent, group) = viewer_fixture::seed_agent_with_group(pool, "run-seal-race").await;
    let open = viewer_fixture::seed_group_claim(pool, agent, group, "an open claim").await;
    let sealed = viewer_fixture::seed_group_claim(pool, agent, group, "a claim to seal").await;
    let theme = sqlx::query_scalar("INSERT INTO claim_themes (label) VALUES ('t') RETURNING id")
        .fetch_one(pool)
        .await
        .expect("seed a theme");
    Seeded {
        agent,
        group,
        open,
        sealed,
        theme,
    }
}

/// The seal of one claim as the commit route runs it: its lock, then the seal.
async fn seal(tx: &mut Transaction<'static, Postgres>, s: &Seeded) {
    PrivatizationRepository::lock_claims_for_seal_conn(&mut *tx, &[s.sealed])
        .await
        .expect("lock the claim for the seal");
    viewer_fixture::seal_bare_claim(&mut *tx, s.group, s.sealed).await;
}

/// Write one run placing both claims in one cluster and one neighbourhood.
async fn write_run(pool: &PgPool, s: &Seeded, writer: Writer) -> Uuid {
    let nightly = viewer_fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    let run_id = Uuid::new_v4();
    let id = Uuid::new_v4();
    match writer {
        Writer::Louvain => {
            let cluster = NewGraphCluster {
                id,
                label: "cluster-0".into(),
                size: 2,
                mean_betp: None,
                dominant_frame_id: None,
            };
            let rows = [(s.sealed, id), (s.open, id)];
            ClusterRunRepository::write_louvain_clusters(
                &nightly,
                run_id,
                &[cluster],
                false,
                &rows,
                Some(&["supports"]),
            )
            .await
            .expect("write the clusters");
        }
        Writer::Bridge => return write_bridge_run(pool, s).await,
        Writer::Neighborhoods => {
            ClusterRunRepository::write_louvain_clusters(&nightly, run_id, &[], false, &[], None)
                .await
                .expect("write the run the neighbourhoods belong to");
            let hood = NewNeighborhood {
                id,
                label: "neighborhood-1".into(),
                mean_betp: None,
                dominant_frame_id: None,
                members: vec![s.sealed, s.open],
            };
            ClusterNeighborhoodRepository::write_neighborhoods(&nightly, run_id, s.theme, &[hood])
                .await
                .expect("write the neighbourhoods");
        }
    }
    run_id
}

/// Write one bridge run placing both claims in one community, as the route
/// does: on the application role, stamped for the claims' author.
async fn write_bridge_run(pool: &PgPool, s: &Seeded) -> Uuid {
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("application-role ScopedPool");
    let viewer = Viewer::resolve(pool, s.agent).await.expect("the author");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    let run_id = ClusterRunRepository::insert_bridge_run(&mut tx, &[(s.sealed, 0), (s.open, 0)])
        .await
        .expect("write the bridge run");
    tx.commit().await.expect("commit the bridge run");
    run_id
}

async fn placed(pool: &PgPool, table: &str, run_id: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(&format!("SELECT claim_id FROM {table} WHERE run_id = $1"))
        .bind(run_id)
        .fetch_all(pool)
        .await
        .expect("the run's members")
}

/// Commit `tx` once `waiters` other backends of this database wait for a lock
/// (bounded at about 10 s). Returns whether they were seen.
fn commit_once_backends_wait(
    pool: &PgPool,
    tx: Transaction<'static, Postgres>,
    waiters: i64,
) -> tokio::task::JoinHandle<bool> {
    let watcher = pool.clone();
    tokio::spawn(async move {
        let seen = backends_wait(&watcher, waiters).await;
        tx.commit().await.expect("commit the open transaction");
        seen
    })
}

/// Whether `waiters` other backends of this database came to wait for a lock.
async fn backends_wait(pool: &PgPool, waiters: i64) -> bool {
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND pid <> pg_backend_pid() \
                AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting >= waiters {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

async fn a_seal_before_the_write(pool: PgPool, writer: Writer) {
    let s = seed(&pool).await;
    let run = write_run(&pool, &s, writer).await;
    assert_eq!(
        placed(&pool, writer.table(), run).await.len(),
        2,
        "CALIBRATION: with no seal both claims are placed"
    );
    let mut tx = pool.begin().await.expect("begin the seal");
    seal(&mut tx, &s).await;
    tx.commit().await.expect("commit the seal");
    assert_eq!(
        placed(&pool, writer.table(), run).await,
        [s.open],
        "PREMISE"
    );

    let run = write_run(&pool, &s, writer).await;
    assert_eq!(placed(&pool, writer.table(), run).await, [s.open]);
}

async fn a_seal_open_when_the_write_starts(pool: PgPool, writer: Writer) {
    let s = seed(&pool).await;
    let mut tx = pool.begin().await.expect("begin the seal");
    seal(&mut tx, &s).await;
    let committer = commit_once_backends_wait(&pool, tx, 1);
    let run = write_run(&pool, &s, writer).await;
    assert!(
        committer.await.expect("the committer"),
        "the write never waited for the seal, so the order was not exercised"
    );
    assert_eq!(placed(&pool, writer.table(), run).await, [s.open]);
}

/// The write holds its claims until it commits, so a seal that starts after it
/// waits, and then finds the rows and deletes them. A deferred trigger keeps
/// the write open at its commit, after its lock and its look.
async fn a_seal_that_starts_while_the_write_is_open(pool: PgPool, writer: Writer) {
    let s = seed(&pool).await;
    for ddl in [
        "CREATE FUNCTION public.test_gate() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock_shared(4242); RETURN NULL; END $$"
            .to_string(),
        format!(
            "CREATE CONSTRAINT TRIGGER test_gate AFTER INSERT ON public.{} \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.test_gate()",
            writer.table()
        ),
    ] {
        sqlx::query(&ddl).execute(&pool).await.expect("the gate");
    }
    let mut gate = pool.begin().await.expect("begin the gate");
    sqlx::query("SELECT pg_advisory_xact_lock(4242)")
        .execute(&mut *gate)
        .await
        .expect("hold the commit off");
    let write = tokio::spawn({
        let (pool, s) = (pool.clone(), s.clone());
        async move { write_run(&pool, &s, writer).await }
    });
    assert!(
        backends_wait(&pool, 1).await,
        "the write never reached its commit"
    );
    let gate = commit_once_backends_wait(&pool, gate, 2);
    let mut tx = pool.begin().await.expect("begin the seal");
    seal(&mut tx, &s).await;
    tx.commit().await.expect("commit the seal");
    assert!(
        gate.await.expect("the gate"),
        "the seal never waited, so the order was not exercised"
    );
    let run = write.await.expect("the write");
    assert_eq!(placed(&pool, writer.table(), run).await, [s.open]);
}

/// While the write is still inserting into `table`, its claims are free: an
/// edit that takes the row `FOR UPDATE`, as a seal does, gets it at once.
async fn claims_are_free_while_a_run_writes(pool: PgPool, writer: Writer, table: &str) {
    let s = seed(&pool).await;
    let mut gate = pool.begin().await.expect("begin the gate");
    sqlx::query(&format!("LOCK TABLE {table} IN SHARE MODE"))
        .execute(&mut *gate)
        .await
        .expect("hold inserts off");
    let write = tokio::spawn({
        let (pool, s) = (pool.clone(), s.clone());
        async move { write_run(&pool, &s, writer).await }
    });
    assert!(
        backends_wait(&pool, 1).await,
        "the write never reached its insert into {table}"
    );
    let mut edit = pool.begin().await.expect("begin the edit");
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) FOR UPDATE NOWAIT")
        .bind([s.open, s.sealed])
        .execute(&mut *edit)
        .await
        .unwrap_or_else(|e| panic!("the claims are held during the insert into {table}: {e}"));
    edit.rollback().await.expect("end the edit");
    gate.commit().await.expect("release the gate");
    let run = write.await.expect("the write");
    assert_eq!(placed(&pool, writer.table(), run).await.len(), 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_are_free_while_clusters_are_written(pool: PgPool) {
    claims_are_free_while_a_run_writes(pool, Writer::Louvain, CLUSTERS).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_are_free_while_cluster_edges_are_counted(pool: PgPool) {
    claims_are_free_while_a_run_writes(pool, Writer::Louvain, "cluster_edges").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_are_free_while_neighborhoods_are_written(pool: PgPool) {
    claims_are_free_while_a_run_writes(pool, Writer::Neighborhoods, "graph_neighborhoods").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_are_free_while_a_bridge_run_is_written(pool: PgPool) {
    claims_are_free_while_a_run_writes(pool, Writer::Bridge, CLUSTERS).await;
}

/// Seal the claim, and keep every membership row from being deleted. (Row
/// security leaves a refused row out of a `DELETE` in silence; a trigger does
/// the same here.)
async fn a_sealed_claim_whose_rows_stay(pool: &PgPool) -> Seeded {
    let s = seed(pool).await;
    let mut tx = pool.begin().await.expect("begin the seal");
    seal(&mut tx, &s).await;
    tx.commit().await.expect("commit the seal");
    for ddl in [
        "CREATE FUNCTION public.test_keep() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RETURN NULL; END $$",
        "CREATE TRIGGER test_keep BEFORE DELETE ON public.claim_cluster_membership \
         FOR EACH ROW EXECUTE FUNCTION public.test_keep()",
    ] {
        sqlx::query(ddl).execute(pool).await.expect("the trigger");
    }
    s
}

/// The refusal is one the repository wrote (`DbError::Refused`), not a driver
/// error, and it names the run and no claim.
fn assert_refused(refused: &DbError, run_id: Option<Uuid>, s: &Seeded) {
    assert!(
        matches!(
            refused,
            DbError::Refused {
                kind: RefusalKind::State,
                ..
            }
        ),
        "{refused:?}"
    );
    let text = refused.to_string();
    assert!(text.contains("sealed"), "{text}");
    if let Some(run_id) = run_id {
        assert!(text.contains(&run_id.to_string()), "{text}");
    }
    for claim in [s.sealed, s.open] {
        assert!(!text.contains(&claim.to_string()), "{text}");
    }
}

/// Every row that says a clustering run exists.
async fn runs(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM graph_cluster_runs")
        .fetch_one(pool)
        .await
        .expect("count the runs")
}

/// A sealed claim whose row a run cannot delete fails the run: nothing of it is
/// stored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_that_cannot_unplace_a_sealed_claim_is_not_stored(pool: PgPool) {
    let s = a_sealed_claim_whose_rows_stay(&pool).await;
    let before = runs(&pool).await;
    let nightly = viewer_fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let (run_id, id) = (Uuid::new_v4(), Uuid::new_v4());
    let cluster = NewGraphCluster {
        id,
        label: "cluster-0".into(),
        size: 2,
        mean_betp: None,
        dominant_frame_id: None,
    };
    let refused = ClusterRunRepository::write_louvain_clusters(
        &nightly,
        run_id,
        &[cluster],
        false,
        &[(s.sealed, id), (s.open, id)],
        Some(&["supports"]),
    )
    .await
    .expect_err("the sealed claim's row is still there");
    assert_refused(&refused, Some(run_id), &s);
    assert!(placed(&pool, CLUSTERS, run_id).await.is_empty());
    assert_eq!(runs(&pool).await, before, "no run row is stored either");
}

/// The bridge run gives its caller the same refusal, before the caller commits.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bridge_run_that_cannot_unplace_a_sealed_claim_is_refused(pool: PgPool) {
    let s = a_sealed_claim_whose_rows_stay(&pool).await;
    let before = runs(&pool).await;
    let mut tx = pool.begin().await.expect("begin the run");
    let refused = ClusterRunRepository::insert_bridge_run(&mut tx, &[(s.sealed, 0), (s.open, 0)])
        .await
        .expect_err("the sealed claim's row is still there");
    assert_refused(&refused, None, &s);
    drop(tx);
    assert_eq!(runs(&pool).await, before);
}

macro_rules! orders {
    ($($name:ident: $body:ident($writer:ident);)*) => {$(
        #[sqlx::test(migrations = "../../migrations")]
        async fn $name(pool: PgPool) {
            $body(pool, Writer::$writer).await;
        }
    )*};
}

orders! {
    clusters_after_a_seal: a_seal_before_the_write(Louvain);
    neighborhoods_after_a_seal: a_seal_before_the_write(Neighborhoods);
    clusters_wait_for_an_open_seal: a_seal_open_when_the_write_starts(Louvain);
    neighborhoods_wait_for_an_open_seal:
        a_seal_open_when_the_write_starts(Neighborhoods);
    a_seal_waits_for_open_clusters:
        a_seal_that_starts_while_the_write_is_open(Louvain);
    a_seal_waits_for_open_neighborhoods:
        a_seal_that_starts_while_the_write_is_open(Neighborhoods);
    a_bridge_run_after_a_seal: a_seal_before_the_write(Bridge);
    a_bridge_run_waits_for_an_open_seal: a_seal_open_when_the_write_starts(Bridge);
    a_seal_waits_for_an_open_bridge_run: a_seal_that_starts_while_the_write_is_open(Bridge);
}
