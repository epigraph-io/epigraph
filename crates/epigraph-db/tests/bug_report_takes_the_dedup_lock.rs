//! The bug-report intake takes the `(content_hash, agent_id)` dedup lock
//! (migration 513, backlog 5ff7a0c9).
//!
//! `epigraph_submit_bug_report` inserts a claim inside the database, so the
//! lock `ClaimRepository::lock_content_hash_agent` takes for every Rust claim
//! writer has to be taken there too, on the same key:
//!
//! * `both_sides_lock_the_same_key`: the advisory locks the function takes by
//!   itself, and those a report holds, are the Rust helper's for the same pair,
//!   modes included, plus 207's per-reporter one. Neither key is written down
//!   here: a change of either side alone fails.
//! * `a_create_or_get_waits_for_an_open_report_and_returns_it`: what the lock
//!   is for. Two sessions of the application role, one text, one agent.
//! * `a_report_waits_for_the_pair_before_its_reporter_lock`: the pair comes
//!   before every other lock of the call, as in the Rust writers.
//! * `a_report_waits_for_a_bulk_writer_of_its_agent`: a bulk writer's lock on
//!   the agent stands in for its pairs, and the function respects it.
//! * `a_report_is_refused_after_three_seconds`: through `submit_conn` the wait
//!   for either is as short as any other single writer's.
//! * `a_repeated_report_is_filed_again`: the lock adds no lookup. The answer
//!   to a report that already exists is what it was: a new receipt.
//! * `the_513_undo_and_redo`: `docs/runbooks/513-undo.sql` returns the catalog
//!   below 513, twice over; 513 applies again after it; `submit_conn` works on
//!   both bodies; and both files refuse a body they do not know.
//!
//! Every report and every create runs as `epigraph_app` on a stamped
//! connection; the superuser pool only seeds and observes.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;
use std::time::Duration;

use epigraph_core::{AgentId, Claim, ClaimId, TenancyDecl, TruthValue};
use epigraph_crypto::ContentHasher;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    BugReportInput, BugReportReceipt, BugReportRepository, ClaimRepository, ScopedPool,
    SessionGucMode,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// A human operator, with its personal group, who is an admin of the
/// configured intake group, so it can read the reports it files.
async fn intake_reporter(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (human, home) = fixture::seed_human_operator(pool, label).await;
    let intake = Uuid::new_v4();
    let key: Vec<u8> = intake.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, $2, 'did:test:team:' || $1::text, $3, 'team', $4)",
    )
    .bind(intake)
    .bind(label)
    .bind(&key)
    .bind(human)
    .execute(pool)
    .await
    .expect("intake group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(intake)
    .bind(human)
    .execute(pool)
    .await
    .expect("membership");
    sqlx::query("INSERT INTO bug_report_intake_settings (intake_group_id) VALUES ($1)")
        .bind(intake)
        .execute(pool)
        .await
        .expect("configure the intake");
    (human, home)
}

async fn app(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

fn report(title: &str) -> BugReportInput {
    BugReportInput {
        title: title.to_string(),
        description: format!("{title}: what happened"),
        ..Default::default()
    }
}

/// File `input` as `agent` in a transaction of its own.
async fn submit_as(pool: &PgPool, agent: Uuid, input: &BugReportInput) -> BugReportReceipt {
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve");
    let scoped = app(pool).await;
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped");
    let r = BugReportRepository::submit_conn(&mut tx, input)
        .await
        .expect("filed");
    tx.commit().await.expect("commit");
    r
}

/// Call the function alone, without what `submit_conn` does before it.
async fn submit_by_sql(conn: &mut PgConnection, input: &BugReportInput) -> Uuid {
    let content = input.content();
    sqlx::query_scalar(
        "SELECT claim_id FROM public.epigraph_submit_bug_report( \
             $1, $2, NULL, NULL, NULL, NULL, $3, $4, $5, NULL)",
    )
    .bind(&input.title)
    .bind(&input.description)
    .bind(&content)
    .bind(ContentHasher::hash(content.as_bytes()).as_slice())
    .bind(ContentHasher::hash(input.evidence_text().as_bytes()).as_slice())
    .fetch_one(conn)
    .await
    .expect("filed")
}

async fn pid_of(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("pid")
}

/// An advisory lock, as `pg_locks` names it: `(classid, objid, objsubid, mode)`.
type Key = (i64, i64, i16, String);

/// The advisory locks backend `pid` holds (`granted`) or waits for.
async fn advisory_locks(pool: &PgPool, pid: i32, granted: bool) -> BTreeSet<Key> {
    let rows: Vec<Key> = sqlx::query_as(
        "SELECT classid::bigint, objid::bigint, objsubid, mode FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = $1 AND granted = $2",
    )
    .bind(pid)
    .bind(granted)
    .fetch_all(pool)
    .await
    .expect("pg_locks");
    rows.into_iter().collect()
}

/// The locks `ClaimRepository::lock_content_hash_agent` takes for the pair.
async fn rust_keys(pool: &PgPool, hash: &[u8], agent: Uuid) -> BTreeSet<Key> {
    let mut tx = pool.begin().await.expect("begin");
    let pid = pid_of(&mut tx).await;
    ClaimRepository::lock_content_hash_agent(&mut tx, hash, agent)
        .await
        .expect("lock");
    let keys = advisory_locks(pool, pid, true).await;
    tx.rollback().await.expect("rollback");
    assert!(!keys.is_empty(), "CALIBRATION: the Rust helper locks");
    keys
}

/// 207's per-reporter lock (`epigraph_bug_report_gate`).
async fn reporter_keys(pool: &PgPool, agent: Uuid) -> BTreeSet<Key> {
    let mut tx = pool.begin().await.expect("begin");
    let pid = pid_of(&mut tx).await;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('epigraph.bug_report:' || $1::text, 0))",
    )
    .bind(agent)
    .execute(&mut *tx)
    .await
    .expect("lock");
    let keys = advisory_locks(pool, pid, true).await;
    tx.rollback().await.expect("rollback");
    keys
}

/// Wait until backend `pid` waits for an advisory lock, and return it.
/// `None` when `done` says its call ended without waiting for one.
async fn awaited_lock(pool: &PgPool, pid: i32, done: impl Fn() -> bool) -> Option<BTreeSet<Key>> {
    for _ in 0..400 {
        let waiting = advisory_locks(pool, pid, false).await;
        if !waiting.is_empty() {
            return Some(waiting);
        }
        if done() {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    None
}

async fn current_rows(pool: &PgPool, hash: &[u8], agent: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM claims WHERE content_hash = $1 AND agent_id = $2 AND is_current \
          ORDER BY created_at, id",
    )
    .bind(hash)
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("rows of the pair")
}

#[sqlx::test(migrations = "../../migrations")]
async fn both_sides_lock_the_same_key(pool: PgPool) {
    let (first, _) = intake_reporter(&pool, "bdl-first").await;
    let (second, _) = fixture::seed_human_operator(&pool, "bdl-second").await;
    let scoped = app(&pool).await;
    for (agent, title) in [(first, "one"), (first, "two \u{e9}"), (second, "one")] {
        let input = report(title);
        let hash = ContentHasher::hash(input.content().as_bytes());
        let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
        let mut expected = rust_keys(&pool, hash.as_slice(), agent).await;
        expected.extend(reporter_keys(&pool, agent).await);
        for by_sql in [true, false] {
            let mut tx = scoped.begin_as(&viewer).await.expect("stamped");
            let pid = pid_of(&mut tx).await;
            assert_eq!(
                advisory_locks(&pool, pid, true).await,
                BTreeSet::new(),
                "CALIBRATION: the stamped transaction holds no lock yet"
            );
            if by_sql {
                submit_by_sql(&mut tx, &input).await;
            } else {
                BugReportRepository::submit_conn(&mut tx, &input)
                    .await
                    .expect("filed");
            }
            let held = advisory_locks(&pool, pid, true).await;
            tx.commit().await.expect("commit");
            assert_eq!(
                held, expected,
                "{title} (by sql: {by_sql}): the pair's lock and the reporter's"
            );
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_create_or_get_waits_for_an_open_report_and_returns_it(pool: PgPool) {
    let (agent, home) = intake_reporter(&pool, "bdl-converge").await;
    let input = report("the same text from two writers");
    let content = input.content();
    let hash = ContentHasher::hash(content.as_bytes());
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let scoped = app(&pool).await;

    let mut filing = scoped.begin_as(&viewer).await.expect("stamped");
    let receipt = BugReportRepository::submit_conn(&mut filing, &input)
        .await
        .expect("filed");

    let other = app(&pool).await;
    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tx = other.begin_as(&viewer).await.expect("stamped");
        pid_tx.send(pid_of(&mut tx).await).expect("send the pid");
        let claim = Claim::new(
            content,
            AgentId::from_uuid(agent),
            [0u8; 32],
            TruthValue::new(0.5).expect("truth"),
        );
        let out =
            ClaimRepository::create_or_get(&mut tx, &viewer, &claim, TenancyDecl::group(home))
                .await
                .expect("create_or_get");
        tx.commit().await.expect("commit");
        out
    });
    let pid = pid_rx.await.expect("the second session's pid");
    let waited = awaited_lock(&pool, pid, || task.is_finished()).await;
    filing.commit().await.expect("commit the report");
    let (found, created) = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the create ends")
        .expect("join");

    assert_eq!(
        current_rows(&pool, hash.as_slice(), agent).await,
        vec![receipt.claim_id],
        "one current row of the pair: the report"
    );
    assert_eq!(
        (found.id, created),
        (ClaimId::from_uuid(receipt.claim_id), false),
        "the create returns the report"
    );
    let pair = rust_keys(&pool, hash.as_slice(), agent).await;
    assert!(
        waited.as_ref().is_some_and(|w| w.is_subset(&pair)),
        "it waited on the pair: {waited:?} of {pair:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_report_waits_for_the_pair_before_its_reporter_lock(pool: PgPool) {
    let (agent, _) = intake_reporter(&pool, "bdl-order").await;
    let input = report("ordered");
    let hash = ContentHasher::hash(input.content().as_bytes());
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let scoped = app(&pool).await;

    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, hash.as_slice(), agent)
        .await
        .expect("hold the pair");

    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tx = scoped.begin_as(&viewer).await.expect("stamped");
        pid_tx.send(pid_of(&mut tx).await).expect("send the pid");
        // The function alone: `submit_conn` has the pair before it calls it.
        let claim_id = submit_by_sql(&mut tx, &input).await;
        tx.commit().await.expect("commit");
        claim_id
    });
    let pid = pid_rx.await.expect("the report's pid");
    let waited = awaited_lock(&pool, pid, || task.is_finished()).await;
    let held = advisory_locks(&pool, pid, true).await;
    let before = current_rows(&pool, hash.as_slice(), agent).await;
    holder.commit().await.expect("release");
    let claim_id = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the report ends")
        .expect("join");

    let pair = rust_keys(&pool, hash.as_slice(), agent).await;
    assert!(
        waited.as_ref().is_some_and(|w| w.is_subset(&pair)),
        "the report waits on the pair: {waited:?} of {pair:?}"
    );
    assert!(
        held.is_subset(&pair),
        "and holds no advisory lock of its own yet: {held:?}"
    );
    assert_eq!(before, Vec::<Uuid>::new(), "nothing stored while it waits");
    assert_eq!(
        current_rows(&pool, hash.as_slice(), agent).await,
        vec![claim_id],
        "stored once the pair is free"
    );
}

/// A transaction that holds `agent`'s lock as a whole, as a bulk writer past the
/// pair limit does.
async fn bulk_writer_of(pool: &PgPool, agent: Uuid) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let pairs: Vec<(Vec<u8>, Uuid)> = (0..=ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT)
        .map(|i| {
            let hash = ContentHasher::hash(format!("bulk {i}").as_bytes());
            (hash.to_vec(), agent)
        })
        .collect();
    let mut bulk = pool.begin().await.expect("bulk");
    ClaimRepository::lock_content_hash_agents(&mut bulk, &pairs)
        .await
        .expect("lock the bulk");
    bulk
}

/// A bulk writer holds one lock on its agent in place of its pairs. The function
/// waits for it whatever the content; another agent's report does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_report_waits_for_a_bulk_writer_of_its_agent(pool: PgPool) {
    let (agent, _) = intake_reporter(&pool, "bdl-bulk").await;
    let (other, _) = fixture::seed_human_operator(&pool, "bdl-bulk-other").await;
    let bulk = bulk_writer_of(&pool, agent).await;

    submit_as(&pool, other, &report("another agent's")).await;

    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let scoped = app(&pool).await;
    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tx = scoped.begin_as(&viewer).await.expect("stamped");
        pid_tx.send(pid_of(&mut tx).await).expect("send the pid");
        submit_by_sql(&mut tx, &report("in no bulk pair")).await;
        tx.commit().await.expect("commit");
    });
    let pid = pid_rx.await.expect("the report's pid");
    let waited = awaited_lock(&pool, pid, || task.is_finished()).await;
    bulk.commit().await.expect("release");
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the report ends")
        .expect("join");
    assert!(waited.is_some(), "the report waits for the bulk writer");
}

/// Through `submit_conn` a report gives up after `AGENT_LOCK_WAIT` with the
/// refusal a caller can retry, and stores nothing: behind a bulk writer of its
/// agent, and behind a writer of its own pair. Sent again after that one's end,
/// it is filed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_report_is_refused_after_three_seconds(pool: PgPool) {
    let (agent, _) = intake_reporter(&pool, "bdl-refused").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
    let scoped = app(&pool).await;
    for behind in ["a large ingest", "its own pair"] {
        let input = report(behind);
        let hash = ContentHasher::hash(input.content().as_bytes());
        let holder = if behind == "its own pair" {
            let mut one = pool.begin().await.expect("begin");
            ClaimRepository::lock_content_hash_agent(&mut one, hash.as_slice(), agent)
                .await
                .expect("hold the pair");
            one
        } else {
            bulk_writer_of(&pool, agent).await
        };

        let mut tx = scoped.begin_as(&viewer).await.expect("stamped");
        let asked = std::time::Instant::now();
        let refused = tokio::time::timeout(
            Duration::from_secs(20),
            BugReportRepository::submit_conn(&mut tx, &input),
        )
        .await
        .expect("it gives up by itself")
        .expect_err("refused");
        let waited = asked.elapsed();
        tx.rollback().await.expect("roll back");
        assert!(refused.is_lock_conflict_refusal(), "{behind}: {refused:?}");
        let limit = ClaimRepository::AGENT_LOCK_WAIT;
        assert_eq!(limit, Duration::from_secs(3));
        assert!(
            waited >= limit && waited < limit + Duration::from_secs(5),
            "{behind}: {waited:?}"
        );
        assert_eq!(
            current_rows(&pool, hash.as_slice(), agent).await,
            Vec::<Uuid>::new(),
            "nothing was stored"
        );

        holder.commit().await.expect("release");
        let filed = submit_as(&pool, agent, &input).await;
        assert_eq!(
            current_rows(&pool, hash.as_slice(), agent).await,
            vec![filed.claim_id]
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_repeated_report_is_filed_again(pool: PgPool) {
    let (agent, _) = intake_reporter(&pool, "bdl-repeat").await;
    let input = report("twice");
    let hash = ContentHasher::hash(input.content().as_bytes());
    let first = submit_as(&pool, agent, &input).await;
    let second = submit_as(&pool, agent, &input).await;
    assert_eq!(
        current_rows(&pool, hash.as_slice(), agent).await,
        vec![first.claim_id, second.claim_id],
        "each submission is its own report"
    );
}

/// Every `public` function with its definition, owner, grants and comment.
async fn functions(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT p.oid::regprocedure::text || ' ' || md5(pg_get_functiondef(p.oid)) || ' ' || \
                p.proowner::regrole::text || ' ' || COALESCE(p.proacl::text, '-') || ' ' || \
                md5(COALESCE(obj_description(p.oid, 'pg_proc'), '')) \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

#[sqlx::test(migrations = false)]
async fn the_513_undo_and_redo(pool: PgPool) {
    const SIG: &str = "epigraph_submit_bug_report(";
    let migration = repo_file("migrations/513_bug_report_dedup_lock.sql");
    let undo = repo_file("docs/runbooks/513-undo.sql");

    migrate_to(&pool, 512).await;
    let below = functions(&pool).await;
    migrate_to(&pool, 513).await;
    let at = functions(&pool).await;
    let changed: Vec<&String> = at.symmetric_difference(&below).collect();
    assert_eq!(changed.len(), 2, "513 changes one function: {changed:?}");
    assert!(changed.iter().all(|f| f.starts_with(SIG)), "{changed:?}");

    let (agent, _) = intake_reporter(&pool, "bdl-undo").await;
    submit_as(&pool, agent, &report("on 513")).await;
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            functions(&pool).await,
            below,
            "after the {run} run: definition, owner, grants and comment are 272's"
        );
    }
    submit_as(&pool, agent, &report("on 272")).await;
    sqlx::raw_sql(&migration)
        .execute(&pool)
        .await
        .expect("513 applies again");
    assert_eq!(functions(&pool).await, at, "the redo is 513");
    submit_as(&pool, agent, &report("on 513 again")).await;

    // A body neither file was written against.
    sqlx::raw_sql(
        "DO $x$ DECLARE d text; BEGIN \
           SELECT replace(pg_get_functiondef(p.oid), 'BUG01', 'BUG99') INTO d FROM pg_proc p \
            WHERE p.pronamespace = 'public'::regnamespace \
              AND p.proname = 'epigraph_submit_bug_report'; \
           EXECUTE d; END $x$",
    )
    .execute(&pool)
    .await
    .expect("re-state the body");
    let restated = functions(&pool).await;
    assert_ne!(restated, at, "CALIBRATION: the body moved");
    for (file, sql) in [("513", &migration), ("513-undo", &undo)] {
        // One connection: a refused multi-statement run leaves its explicit
        // transaction open.
        let mut conn = pool.acquire().await.expect("acquire");
        let e = sqlx::raw_sql(sql)
            .execute(&mut *conn)
            .await
            .expect_err("a body it does not know is refused");
        let code = e.as_database_error().and_then(|d| d.code());
        assert_eq!(code.as_deref(), Some("55000"), "{file}: {e}");
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
    }
    assert_eq!(functions(&pool).await, restated, "and left as it was");
}
