//! Migration 403 (backlog 79c0fb86): the ten parked Praxis tables are dropped,
//! guarded by the row counts of the offline archive taken before the drop.
//!
//! The tables were created by the separate Praxis service's own migrations,
//! never by this ledger, so a database built from these migrations alone has
//! none of them. Each test below that needs them first creates STAND-INS:
//! tables of the real names carrying the foreign keys BETWEEN the ten and
//! the ones the deployed tables point OUT with (to `claims` and `agents`;
//! nothing points in). The inter-table keys are what make the drop order
//! matter: `DROP TABLE` is RESTRICT, so a parent dropped before its child
//! fails with 2BP01. The outward keys are what make the drop lock `claims`
//! and `agents` (it removes their triggers from those tables); they are
//! nullable here, unlike the deployed NOT NULL columns, so the seeds need no
//! claim or agent row, and the triggers (hence the locks) are the same.
//!
//! [`migration_403_applies_on_a_database_without_the_tables`]: a fresh
//! database migrates through 403, which records success and leaves no
//! `praxis_*` relation.
//! [`migration_403_drops_the_ten_tables_at_the_archived_counts`]: with all
//! ten present at exactly the archived counts, 403 applies and drops them
//! (children first, or it would fail on a foreign key).
//! [`migration_403_drops_whichever_tables_are_present`]: an absent table is
//! skipped, not refused.
//! [`migration_403_refuses_a_count_that_differs_from_the_archive`]: one row
//! more in any of the ten, or one fewer in a non-empty one, refuses with
//! 55000 and nothing dropped; through the migrator, 403 is not recorded.
//! [`migration_403_refuses_a_session_that_cannot_read_every_row`]: a session
//! that row security would hide rows from refuses with 42501 rather than
//! counting what it can see.
//! [`migration_403_counts_a_row_committed_while_it_runs`]: 403 locks the
//! present tables before counting, so a writer committing mid-migration is
//! refused rather than dropped.
//! [`migration_403_takes_the_kernel_parents_before_any_praxis_table`]: while
//! another session holds `claims`, 403 waits for it holding no Praxis
//! table, so a kernel writer that needs a Praxis table is never stuck
//! behind it; once released, 403 applies.
//! [`migration_403_gives_up_on_a_held_kernel_parent_with_nothing_changed`]:
//! a `claims` lock held past `lock_timeout` makes 403 fail with 55P03,
//! unrecorded and with the ten intact.
//! [`the_403_undo_verifies_a_complete_restore`]: `docs/runbooks/403-undo.sql`
//! (the check run after the operator restores the schema dump and the
//! archived rows) passes over the ten tables at the archived counts and
//! refuses, naming each, an absent table or a count that differs.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

use sqlx::PgPool;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The ten tables with the row counts of the archive, children before
/// parents (the order 403 drops them in).
const MANIFEST: [(&str, i64); 10] = [
    ("praxis_conflict_scans", 30),
    ("praxis_counterfactuals", 0),
    ("praxis_corroboration_targets", 1),
    ("praxis_agent_affiliations", 0),
    ("praxis_access_log", 0),
    ("praxis_compliance_requirements", 0),
    ("praxis_claims", 98),
    ("praxis_interviews", 28),
    ("praxis_surfaced_topics", 0),
    ("praxis_departments", 8),
];

/// Every migration strictly below `version`.
fn below(version: i64) -> sqlx::migrate::Migrator {
    through(version - 1)
}

fn through(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = migrator.run(&mut *conn).await.map_err(|e| format!("{e:?}"));
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    out
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn migration_403() -> String {
    repo_file("migrations/403_drop_praxis_tables.sql")
}

/// The stand-in tables, parents first, with the foreign keys among the ten.
const STAND_INS: &str = "
CREATE TABLE public.praxis_departments (id varchar(100) PRIMARY KEY);
CREATE TABLE public.praxis_surfaced_topics (id uuid PRIMARY KEY DEFAULT gen_random_uuid());
CREATE TABLE public.praxis_claims (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epigraph_claim_id uuid REFERENCES public.claims(id) ON DELETE RESTRICT,
    department_id varchar(100) NOT NULL REFERENCES public.praxis_departments(id),
    parent_claim_id uuid REFERENCES public.praxis_claims(id));
CREATE TABLE public.praxis_interviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    participant_agent_id uuid REFERENCES public.agents(id),
    department_id varchar(100) REFERENCES public.praxis_departments(id),
    topic_id uuid REFERENCES public.praxis_surfaced_topics(id));
CREATE TABLE public.praxis_compliance_requirements (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    claim_id uuid REFERENCES public.claims(id));
CREATE TABLE public.praxis_access_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    accessor_agent_id uuid REFERENCES public.agents(id),
    target_agent_id uuid REFERENCES public.agents(id),
    justification_claim_id uuid REFERENCES public.claims(id));
CREATE TABLE public.praxis_agent_affiliations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid REFERENCES public.agents(id),
    source_interview_id uuid REFERENCES public.praxis_interviews(id));
CREATE TABLE public.praxis_corroboration_targets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid REFERENCES public.agents(id),
    source_interview_id uuid NOT NULL REFERENCES public.praxis_interviews(id));
CREATE TABLE public.praxis_counterfactuals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    claim_a_id uuid NOT NULL REFERENCES public.praxis_claims(id),
    claim_b_id uuid NOT NULL REFERENCES public.praxis_claims(id));
CREATE TABLE public.praxis_conflict_scans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    claim_id uuid NOT NULL REFERENCES public.praxis_claims(id));
";

/// Seed the stand-ins at exactly the archived counts.
const SEED_ARCHIVED_COUNTS: &str = "
INSERT INTO public.praxis_departments (id) SELECT 'd' || g FROM generate_series(1, 8) g;
INSERT INTO public.praxis_claims (department_id) SELECT 'd1' FROM generate_series(1, 98);
UPDATE public.praxis_claims
   SET parent_claim_id = (SELECT id FROM public.praxis_claims ORDER BY id LIMIT 1)
 WHERE id = (SELECT id FROM public.praxis_claims ORDER BY id DESC LIMIT 1);
INSERT INTO public.praxis_interviews (department_id) SELECT 'd2' FROM generate_series(1, 28);
INSERT INTO public.praxis_conflict_scans (claim_id)
    SELECT (SELECT id FROM public.praxis_claims ORDER BY id LIMIT 1) FROM generate_series(1, 30);
INSERT INTO public.praxis_corroboration_targets (source_interview_id)
    SELECT id FROM public.praxis_interviews ORDER BY id LIMIT 1;
";

/// One more row in `table`, whatever its foreign keys need.
fn insert_one(table: &str) -> String {
    match table {
        "praxis_departments" => {
            "INSERT INTO public.praxis_departments (id) VALUES ('extra')".into()
        }
        "praxis_claims" => "INSERT INTO public.praxis_claims (department_id) VALUES ('d1')".into(),
        "praxis_interviews" => {
            "INSERT INTO public.praxis_interviews (department_id) VALUES ('d1')".into()
        }
        "praxis_conflict_scans" => "INSERT INTO public.praxis_conflict_scans (claim_id) \
             SELECT id FROM public.praxis_claims ORDER BY id LIMIT 1"
            .into(),
        "praxis_counterfactuals" => "INSERT INTO public.praxis_counterfactuals \
             (claim_a_id, claim_b_id) SELECT id, id FROM public.praxis_claims ORDER BY id LIMIT 1"
            .into(),
        "praxis_corroboration_targets" | "praxis_agent_affiliations" => format!(
            "INSERT INTO public.{table} (source_interview_id) \
             SELECT id FROM public.praxis_interviews ORDER BY id LIMIT 1"
        ),
        _ => format!("INSERT INTO public.{table} DEFAULT VALUES"),
    }
}

async fn praxis_relations(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relname LIKE 'praxis\\_%' \
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("praxis relations")
}

async fn praxis_tables(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' \
            AND c.relname LIKE 'praxis\\_%' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("praxis tables")
}

async fn recorded_403(pool: &PgPool) -> Option<bool> {
    sqlx::query_scalar("SELECT success FROM _sqlx_migrations WHERE version = 403")
        .fetch_optional(pool)
        .await
        .expect("_sqlx_migrations")
}

async fn below_403_with_stand_ins(pool: &PgPool) {
    migrate(pool, &below(403)).await.expect("below 403");
    sqlx::raw_sql(STAND_INS)
        .execute(pool)
        .await
        .expect("stand-in tables");
    sqlx::raw_sql(SEED_ARCHIVED_COUNTS)
        .execute(pool)
        .await
        .expect("seed the archived counts");
}

fn all_ten_sorted() -> Vec<String> {
    let mut v: Vec<String> = MANIFEST.iter().map(|(t, _)| t.to_string()).collect();
    v.sort();
    v
}

/// A database built from this ledger alone has no Praxis table; 403 applies
/// there as a no-op and is recorded. Fails before 403: no row for 403.
#[sqlx::test(migrations = false)]
async fn migration_403_applies_on_a_database_without_the_tables(pool: PgPool) {
    migrate(&pool, &through(403)).await.expect("through 403");
    assert_eq!(recorded_403(&pool).await, Some(true), "403 is recorded");
    assert_eq!(praxis_relations(&pool).await, Vec::<String>::new());
}

/// All ten present at the archived counts: 403 applies and drops every one,
/// with their indexes. Mutation: a parent dropped before its child -> 2BP01
/// and the migration fails.
#[sqlx::test(migrations = false)]
async fn migration_403_drops_the_ten_tables_at_the_archived_counts(pool: PgPool) {
    below_403_with_stand_ins(&pool).await;
    assert_eq!(
        praxis_tables(&pool).await,
        all_ten_sorted(),
        "CALIBRATION: the ten stand-ins exist"
    );
    migrate(&pool, &through(403))
        .await
        .expect("403 applies at the archived counts");
    assert_eq!(recorded_403(&pool).await, Some(true));
    assert_eq!(praxis_relations(&pool).await, Vec::<String>::new());
}

/// Only some of the ten present (the leaves absent): 403 skips the absent
/// ones and drops the rest.
#[sqlx::test(migrations = false)]
async fn migration_403_drops_whichever_tables_are_present(pool: PgPool) {
    below_403_with_stand_ins(&pool).await;
    sqlx::raw_sql(
        "DROP TABLE public.praxis_conflict_scans, public.praxis_counterfactuals, \
                    public.praxis_corroboration_targets, public.praxis_agent_affiliations, \
                    public.praxis_access_log, public.praxis_compliance_requirements",
    )
    .execute(&pool)
    .await
    .expect("drop the leaves");
    migrate(&pool, &through(403))
        .await
        .expect("403 applies over the four present tables");
    assert_eq!(praxis_relations(&pool).await, Vec::<String>::new());
}

/// One row more in ANY of the ten (including the five archived empty), or
/// one row fewer in a non-empty one, refuses with 55000 naming the table and
/// both counts, and drops nothing. Through the migrator the refusal leaves
/// 403 unrecorded.
///
/// Mutation: a table left out of the guard -> its case applies; `<>` written
/// as `>` -> the one-fewer case applies; the guard removed -> every case
/// applies.
#[sqlx::test(migrations = false)]
async fn migration_403_refuses_a_count_that_differs_from_the_archive(pool: PgPool) {
    use sqlx::Connection;
    below_403_with_stand_ins(&pool).await;
    let file = migration_403();
    let mut conn = pool.acquire().await.expect("acquire");

    let mut cases: Vec<(String, String, i64, i64)> = MANIFEST
        .iter()
        .map(|(t, n)| (t.to_string(), insert_one(t), n + 1, *n))
        .collect();
    cases.push((
        "praxis_conflict_scans".into(),
        "DELETE FROM public.praxis_conflict_scans \
          WHERE id = (SELECT id FROM public.praxis_conflict_scans ORDER BY id LIMIT 1)"
            .into(),
        29,
        30,
    ));
    for (table, change, found, expected) in cases {
        let mut tx = conn.begin().await.expect("begin");
        sqlx::raw_sql(&change)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{change}: {e}"));
        let err = sqlx::raw_sql(&file)
            .execute(&mut *tx)
            .await
            .expect_err(&format!("403 must refuse {table} at {found} rows"));
        let db = err.as_database_error().expect("a database error");
        assert_eq!(db.code().as_deref(), Some("55000"), "{table}: {err}");
        let named = format!("{table} (found {found}, expected {expected})");
        assert!(db.message().contains(&named), "{named} in: {err}");
        tx.rollback().await.expect("rollback");
    }
    drop(conn);
    assert_eq!(
        praxis_tables(&pool).await,
        all_ten_sorted(),
        "nothing was dropped"
    );

    // Through the migrator: refused, unrecorded, nothing dropped, row kept.
    sqlx::query(&insert_one("praxis_access_log"))
        .execute(&pool)
        .await
        .expect("an access-log row after the archive");
    let err = migrate(&pool, &through(403))
        .await
        .expect_err("the migrator must stop at 403");
    assert!(err.contains("55000"), "{err}");
    assert!(
        err.contains("praxis_access_log (found 1, expected 0)"),
        "{err}"
    );
    assert_eq!(recorded_403(&pool).await, None, "403 is not recorded");
    assert_eq!(praxis_tables(&pool).await, all_ten_sorted());
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM public.praxis_access_log")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(kept, 1, "the row survives");
}

/// A session row security hides rows from (here: the tables' owner, on a
/// table with FORCE ROW LEVEL SECURITY and no policy, which counts 0 over a
/// row that is there) refuses with 42501 rather than matching an archived
/// count of 0 and dropping the row. The role owns all ten, so the lock and
/// the drops would otherwise succeed.
///
/// Mutation: the read-all check removed -> 403 applies and the row is
/// dropped with its table.
#[sqlx::test(migrations = false)]
async fn migration_403_refuses_a_session_that_cannot_read_every_row(pool: PgPool) {
    use sqlx::Connection;
    below_403_with_stand_ins(&pool).await;
    // Roles are cluster-wide: a name of this run's own, dropped at the end.
    let role = format!("p400_owner_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB"
    ))
    .execute(&pool)
    .await
    .expect("create the owner role");
    for (t, _) in MANIFEST {
        sqlx::query(&format!("ALTER TABLE public.{t} OWNER TO {role}"))
            .execute(&pool)
            .await
            .expect("hand the table to the owner role");
    }
    sqlx::raw_sql(&format!(
        "{}; ALTER TABLE public.praxis_access_log ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE public.praxis_access_log FORCE ROW LEVEL SECURITY",
        insert_one("praxis_access_log")
    ))
    .execute(&pool)
    .await
    .expect("one row, then row security with no policy");

    let mut conn = pool.acquire().await.expect("acquire");
    let mut tx = conn.begin().await.expect("begin");
    sqlx::query(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .expect("become the owner role");
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM public.praxis_access_log")
        .fetch_one(&mut *tx)
        .await
        .expect("count as the owner");
    assert_eq!(
        visible, 0,
        "CALIBRATION: the owner role counts 0 over 1 row"
    );
    let err = sqlx::raw_sql(&migration_403())
        .execute(&mut *tx)
        .await
        .expect_err("403 must refuse a session that cannot read every row");
    let db = err.as_database_error().expect("a database error");
    assert_eq!(db.code().as_deref(), Some("42501"), "{err}");
    assert!(db.message().contains("cannot read every row"), "{err}");
    tx.rollback().await.expect("rollback");
    drop(conn);

    assert_eq!(praxis_tables(&pool).await, all_ten_sorted());
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM public.praxis_access_log")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(kept, 1, "the row survives");
    sqlx::raw_sql(&format!(
        "DROP TABLE public.praxis_conflict_scans, public.praxis_counterfactuals, \
                    public.praxis_corroboration_targets, public.praxis_agent_affiliations, \
                    public.praxis_access_log, public.praxis_compliance_requirements, \
                    public.praxis_claims, public.praxis_interviews, \
                    public.praxis_surfaced_topics, public.praxis_departments; \
         DROP ROLE {role}"
    ))
    .execute(&pool)
    .await
    .expect("drop the tables and the role");
}

/// The undo's closing check: passes when the ten are back at the archived
/// counts, and names each absent table and each wrong count otherwise. A
/// verifier that passed over a partial restore would report a restore that
/// lost rows as complete.
#[sqlx::test(migrations = false)]
async fn the_403_undo_verifies_a_complete_restore(pool: PgPool) {
    below_403_with_stand_ins(&pool).await;
    let undo = repo_file("docs/runbooks/403-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run passes over a complete restore: {e}"));
    }

    sqlx::query("DELETE FROM public.praxis_corroboration_targets")
        .execute(&pool)
        .await
        .expect("lose the one corroboration target");
    let err = sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect_err("a lost row is reported");
    let db = err.as_database_error().expect("a database error");
    assert_eq!(db.code().as_deref(), Some("55000"), "{err}");
    assert!(
        db.message()
            .contains("praxis_corroboration_targets (found 0, expected 1)"),
        "{err}"
    );

    migrate(&pool, &through(403))
        .await
        .expect_err("CALIBRATION: 403 refuses the lost row too");
    sqlx::query(&insert_one("praxis_corroboration_targets"))
        .execute(&pool)
        .await
        .expect("put it back");
    migrate(&pool, &through(403)).await.expect("through 403");
    let err = sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect_err("absent tables are reported");
    let db = err.as_database_error().expect("a database error");
    assert_eq!(db.code().as_deref(), Some("55000"), "{err}");
    for (t, _) in MANIFEST {
        assert!(
            db.message().contains(&format!("{t} (absent)")),
            "{t} in: {err}"
        );
    }
}

/// A row whose writer commits while 403 runs is counted, not dropped: 403
/// holds the present tables before it counts. The writer inserts into a
/// table archived EMPTY and keeps its transaction open; 403 starts on another
/// connection and is observed waiting on a lock; the writer then commits.
/// 403 must refuse with 55000 naming that row, and the row must survive.
///
/// Mutation: the `LOCK TABLE` loop removed -> the count runs over the
/// uncommitted insert and reads 0, the `DROP TABLE` waits on the writer, and
/// once it commits 403 applies and drops the committed row with its table.
#[sqlx::test(migrations = false)]
async fn migration_403_counts_a_row_committed_while_it_runs(pool: PgPool) {
    use sqlx::Connection;
    below_403_with_stand_ins(&pool).await;
    let mut writer = pool.acquire().await.expect("writer connection");
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer)
        .await
        .expect("writer pid");
    let mut tx = writer.begin().await.expect("writer begin");
    sqlx::query(&insert_one("praxis_access_log"))
        .execute(&mut *tx)
        .await
        .expect("an uncommitted access-log row");

    let m403 = through(403);
    // Wait until 403's session is blocked behind the writer, then commit, so
    // the row lands while 403 is mid-flight (before the count, with the lock;
    // between the count and the drop, without it). Well inside 403's 3s
    // lock_timeout.
    let release = async {
        let mut blocked = false;
        for _ in 0..100 {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock' \
                    AND $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(writer_pid)
            .fetch_one(&pool)
            .await
            .expect("blocked sessions");
            if n > 0 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tx.commit().await.expect("writer commit");
        blocked
    };
    let (run, blocked) = tokio::join!(migrate(&pool, &m403), release);
    drop(writer);
    assert!(
        blocked,
        "PREMISE: 403 waited on the writer's open transaction"
    );
    let err = run.expect_err("403 must refuse the row committed while it ran");
    assert!(err.contains("55000"), "{err}");
    assert!(
        err.contains("praxis_access_log (found 1, expected 0)"),
        "{err}"
    );
    assert_eq!(recorded_403(&pool).await, None, "403 is not recorded");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM public.praxis_access_log")
        .fetch_one(&pool)
        .await
        .expect("the committed row is still there");
    assert_eq!(kept, 1);
}

/// The pid of the one session `holder_pid` is blocking, polled for up to 2s
/// (well inside 403's 3s `lock_timeout`).
async fn session_blocked_by(pool: &PgPool, holder_pid: i32) -> Option<i32> {
    for _ in 0..100 {
        let pid: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1",
        )
        .bind(holder_pid)
        .fetch_optional(pool)
        .await
        .expect("blocked sessions");
        if pid.is_some() {
            return pid;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    None
}

/// Open a transaction on its own connection that holds `claims` the way an
/// ordinary long read does (ACCESS SHARE), and return it with its pid.
async fn hold_claims(pool: &PgPool) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut tx = pool.begin().await.expect("holder begin");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("holder pid");
    sqlx::query("LOCK TABLE public.claims IN ACCESS SHARE MODE")
        .execute(&mut *tx)
        .await
        .expect("hold claims");
    (tx, pid)
}

/// Dropping a table with a foreign key to `claims` takes ACCESS EXCLUSIVE on
/// `claims`. 403 takes it, and `agents`', BEFORE locking any Praxis table:
/// while another session holds `claims`, 403 is observed waiting on `claims`
/// and holding no lock on any `praxis_*` relation, so a kernel writer that
/// must check a Praxis table (a `DELETE FROM claims` against
/// `praxis_claims`' RESTRICT key) is never queued behind 403 while 403
/// queues behind it. Once the holder commits, 403 applies.
///
/// Mutation: the kernel-parent `LOCK` loop removed -> 403 locks and counts
/// the ten, then its `DROP TABLE praxis_claims` waits on `claims` while it
/// holds all ten (the "holds no Praxis lock" assertion fails).
#[sqlx::test(migrations = false)]
async fn migration_403_takes_the_kernel_parents_before_any_praxis_table(pool: PgPool) {
    below_403_with_stand_ins(&pool).await;
    let (holder, holder_pid) = hold_claims(&pool).await;

    let m403 = through(403);
    let observe = async {
        let pid = session_blocked_by(&pool, holder_pid)
            .await
            .expect("PREMISE: 403 waits on the session holding claims");
        let waiting_on: Vec<String> = sqlx::query_scalar(
            "SELECT relation::regclass::text FROM pg_locks \
              WHERE pid = $1 AND NOT granted AND relation IS NOT NULL",
        )
        .bind(pid)
        .fetch_all(&pool)
        .await
        .expect("403's waiting lock");
        let held_praxis: Vec<String> = sqlx::query_scalar(
            "SELECT relation::regclass::text FROM pg_locks \
              WHERE pid = $1 AND granted AND relation IS NOT NULL \
                AND relation::regclass::text LIKE 'praxis\\_%' ORDER BY 1",
        )
        .bind(pid)
        .fetch_all(&pool)
        .await
        .expect("403's granted locks");
        holder.commit().await.expect("holder commit");
        (waiting_on, held_praxis)
    };
    let (run, (waiting_on, held_praxis)) = tokio::join!(migrate(&pool, &m403), observe);
    assert_eq!(
        waiting_on,
        vec!["claims".to_string()],
        "PREMISE: 403 is waiting on claims"
    );
    assert_eq!(
        held_praxis,
        Vec::<String>::new(),
        "403 must hold no Praxis table while it waits on claims"
    );
    run.expect("403 applies once claims is free");
    assert_eq!(recorded_403(&pool).await, Some(true));
    assert_eq!(praxis_relations(&pool).await, Vec::<String>::new());
}

/// A session that keeps `claims` past 403's 3s `lock_timeout` makes 403
/// fail with 55P03: unrecorded, the ten intact. A behaviour pin of the
/// deploy note (a long transaction on `claims` stops the migration run with
/// nothing changed), not a mutation proof: without the kernel-parent lock
/// the `DROP TABLE` would also wait on `claims` and time out the same way.
#[sqlx::test(migrations = false)]
async fn migration_403_gives_up_on_a_held_kernel_parent_with_nothing_changed(pool: PgPool) {
    below_403_with_stand_ins(&pool).await;
    let (holder, _) = hold_claims(&pool).await;
    let err = migrate(&pool, &through(403))
        .await
        .expect_err("403 must give up on a held claims table");
    assert!(err.contains("55P03"), "{err}");
    holder.rollback().await.expect("holder rollback");
    assert_eq!(recorded_403(&pool).await, None, "403 is not recorded");
    assert_eq!(praxis_tables(&pool).await, all_ten_sorted());

    migrate(&pool, &through(403))
        .await
        .expect("403 applies once claims is free");
    assert_eq!(praxis_relations(&pool).await, Vec::<String>::new());
}
