//! The `(content_hash, agent_id)` dedup lock taken by a writer that holds
//! more than one pair in a transaction (backlog 5b587ae8).
//!
//! `ClaimRepository::lock_content_hash_agent` is transaction-scoped. A writer
//! that took it one create at a time, in its own input order (the document
//! ingest's atom walk), could deadlock (40P01) against another multi-pair
//! writer meeting the same new pairs in the opposite order. Every multi-pair
//! writer now takes all its pairs first, in lock-key order
//! (`lock_content_hash_agents` / `lock_new_claims`).
//!
//! * the order is the KEY order, whatever the input order (measured on
//!   `pg_locks` while the call waits, not inferred from a lucky schedule);
//! * an ingest-shaped transaction against a transaction of plain
//!   `create_or_get`s (no pre-lock of its own), and two ingests against each
//!   other, interleaved the way that deadlocked, complete;
//! * the lock-table use of a pre-lock, measured on both sides of
//!   `MAX_PAIR_LOCKS_PER_AGENT`: past it one lock on the agent stands in for
//!   its pairs, and writers on the two sides still wait for each other;
//! * the two limits: `MAX_PAIR_LOCKS_PER_AGENT` pairs over all agents of one
//!   transaction, and half of the lock table, in bulk slots, for the pairs and
//!   texts of all bulk writers together;
//! * how long a bulk writer waits for its slots, and that it holds no dedup lock
//!   meanwhile;
//! * how long a writer waits for its agent's lock, and for its pairs and texts:
//!   a single one gives up after `AGENT_LOCK_WAIT` and can retry, an ingest
//!   waits until they are free or the session's `statement_timeout` is over;
//! * public creates of one text by two agents wait for each other, and which
//!   of several rows holding the text a create resolves to;
//! * a public pre-lock takes the texts' locks, which have no lock above them.
//!
//! Runs on the superuser harness: the lock is a pure advisory lock, and the
//! creates' tenancy is not what is under test.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::time::Duration;

use epigraph_core::{AgentId, Claim, TruthValue};
use epigraph_crypto::ContentHasher;
use epigraph_db::ClaimRepository;
use sqlx::{postgres::PgPoolOptions, PgConnection, PgPool};
use uuid::Uuid;

async fn insert_test_agent(pool: &PgPool, agent_id: Uuid) {
    sqlx::query(
        r#"INSERT INTO agents (id, public_key, created_at, updated_at)
           VALUES ($1, sha256($1::text::bytea), NOW(), NOW())
           ON CONFLICT (id) DO NOTHING"#,
    )
    .bind(agent_id)
    .execute(pool)
    .await
    .expect("upsert agent");
}

fn make_claim(content: &str, agent_id: Uuid) -> Claim {
    Claim::new(
        content.to_string(),
        AgentId::from_uuid(agent_id),
        [0u8; 32],
        TruthValue::new(0.5).unwrap(),
    )
}

fn pair(content: &str, agent: Uuid) -> (Vec<u8>, Uuid) {
    (ContentHasher::hash(content.as_bytes()).to_vec(), agent)
}

/// The pairs as the entries of claims a legacy content-hash create will write.
fn new_claims(pairs: &[(Vec<u8>, Uuid)]) -> Vec<(Option<Uuid>, Vec<u8>, Uuid)> {
    pairs.iter().map(|(h, a)| (None, h.clone(), *a)).collect()
}

/// The second key of the pair's advisory lock, as `lock_content_hash_agent`
/// computes it.
async fn key_of(pool: &PgPool, (hash, agent): &(Vec<u8>, Uuid)) -> i32 {
    sqlx::query_scalar("SELECT hashtext(encode($1, 'hex') || $2::text)")
        .bind(hash)
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("key")
}

async fn backend_pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("pid")
}

/// `(key, granted)` of every dedup-lock row `pid` has in `pg_locks`.
async fn dedup_locks_of(pool: &PgPool, pid: i32) -> Vec<(i64, bool)> {
    sqlx::query_as(
        "SELECT objid::bigint, granted FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = $1 AND objsubid = 2 \
            AND classid::bigint = (hashtext('epigraph.claim_dedup')::bigint & 4294967295) \
          ORDER BY objid",
    )
    .bind(pid)
    .fetch_all(pool)
    .await
    .expect("pg_locks")
}

/// `key` as `pg_locks.objid` shows it (an oid: the int4 read unsigned).
fn as_objid(key: i32) -> i64 {
    i64::from(key) & 0xffff_ffff
}

/// Poll until `pid` waits on a dedup lock; panic after 10 s.
async fn wait_until_waiting(pool: &PgPool, pid: i32) {
    for _ in 0..200 {
        if dedup_locks_of(pool, pid).await.iter().any(|(_, g)| !g) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("backend {pid} never waited on a dedup lock");
}

/// Two pairs ordered by their lock key: `(low, high)`.
async fn ordered_pairs(pool: &PgPool, agent: Uuid) -> ((Vec<u8>, Uuid), (Vec<u8>, Uuid)) {
    let a = pair(&format!("lock order a {}", Uuid::new_v4()), agent);
    let b = pair(&format!("lock order b {}", Uuid::new_v4()), agent);
    let (ka, kb) = (key_of(pool, &a).await, key_of(pool, &b).await);
    assert_ne!(ka, kb, "fixture: two distinct keys");
    if ka < kb {
        (a, b)
    } else {
        (b, a)
    }
}

/// Handed `[high, low]` while another transaction holds `high`, the call must
/// take `low` FIRST and then wait on `high`: `pg_locks` shows `low` granted
/// and `high` waiting. Locked in input order it would wait on `high` holding
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_prelock_takes_pairs_in_key_order_not_input_order(pool: PgPool) {
    let agent = Uuid::new_v4();
    let (low, high) = ordered_pairs(&pool, agent).await;
    let (k_low, k_high) = (key_of(&pool, &low).await, key_of(&pool, &high).await);

    let mut holder = pool.begin().await.expect("holder");
    ClaimRepository::lock_content_hash_agent(&mut holder, &high.0, high.1)
        .await
        .expect("hold the high pair");

    let mut conn = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut conn).await;
    let input = vec![high.clone(), low.clone()];
    let task = tokio::spawn(async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let n = ClaimRepository::lock_content_hash_agents(&mut tx, &input)
            .await
            .expect("pre-lock");
        tx.commit().await.expect("commit");
        n
    });
    wait_until_waiting(&pool, pid).await;
    let mut want = vec![(as_objid(k_low), true), (as_objid(k_high), false)];
    want.sort_unstable();
    assert_eq!(
        dedup_locks_of(&pool, pid).await,
        want,
        "the low key is held and the high key awaited: the keys were taken in key order"
    );
    holder.commit().await.expect("release the high pair");
    assert_eq!(task.await.expect("join"), 2, "two distinct locks");
}

/// The shape that deadlocked (40P01): an ingest-shaped transaction (legacy
/// creates of two NEW atoms, in document order `low, high`) against a
/// transaction running two plain `create_or_get`s over the same two pairs in
/// the opposite order, with NO pre-lock of its own. The ingest creates `low`,
/// the other transaction starts and blocks, and only then does the ingest
/// create `high`.
///
/// Only the ingest's pre-lock stands between the two: without it the other
/// transaction's first `create_or_get` takes `high` and waits on `low`, and
/// the ingest's second create then waits on `high`, a cycle. With it the
/// ingest already holds both pairs, so the other transaction's first
/// `create_or_get` waits on `high` holding nothing, the ingest finishes, and
/// the other transaction finds both rows.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_and_a_multi_pair_create_or_get_do_not_deadlock(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let viewer = fixture::public_viewer(&pool).await;
    let low_content = format!("ingest atom low {}", Uuid::new_v4());
    let high_content = format!("ingest atom high {}", Uuid::new_v4());
    let (mut low_content, mut high_content) = (low_content, high_content);
    if key_of(&pool, &pair(&low_content, agent)).await
        > key_of(&pool, &pair(&high_content, agent)).await
    {
        std::mem::swap(&mut low_content, &mut high_content);
    }
    let low = make_claim(&low_content, agent);
    let high = make_claim(&high_content, agent);

    // The ingest: pre-lock its new atoms, create `low`, then wait for the
    // other writer to block before creating `high`.
    let mut ingest = pool.acquire().await.expect("ingest conn");
    let mut other = pool.acquire().await.expect("other conn");
    let other_pid = backend_pid(&mut other).await;
    let mut ingest_tx = sqlx::Connection::begin(&mut *ingest)
        .await
        .expect("ingest begin");
    ClaimRepository::lock_new_claims(
        &mut ingest_tx,
        &new_claims(&[pair(&low_content, agent), pair(&high_content, agent)]),
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .expect("the ingest's pre-lock");
    ClaimRepository::create_conn(&mut ingest_tx, &low, epigraph_core::TenancyDecl::Inherited)
        .await
        .expect("ingest creates low");

    let (o_low, o_high) = (low.clone(), high.clone());
    let other_task = tokio::spawn(async move {
        let mut tx = sqlx::Connection::begin(&mut *other)
            .await
            .expect("other begin");
        let (h, h_new) = ClaimRepository::create_or_get(
            &mut tx,
            &viewer,
            &o_high,
            epigraph_core::TenancyDecl::Inherited,
        )
        .await?;
        let (l, l_new) = ClaimRepository::create_or_get(
            &mut tx,
            &viewer,
            &o_low,
            epigraph_core::TenancyDecl::Inherited,
        )
        .await?;
        tx.commit().await.expect("other commit");
        Ok::<_, epigraph_db::DbError>((h.id, h_new, l.id, l_new))
    });
    wait_until_waiting(&pool, other_pid).await;

    let created_high =
        ClaimRepository::create_conn(&mut ingest_tx, &high, epigraph_core::TenancyDecl::Inherited)
            .await
            .expect("the ingest's second create completes (no 40P01)");
    ingest_tx.commit().await.expect("ingest commit");

    let (h_id, h_new, l_id, l_new) = tokio::time::timeout(Duration::from_secs(20), other_task)
        .await
        .expect("the other writer finishes")
        .expect("join")
        .expect("the other writer's create_or_gets complete (no 40P01)");
    assert_eq!(
        (h_id, h_new, l_id, l_new),
        (created_high.id, false, low.id, false),
        "the other writer found the ingest's two rows"
    );
    for content in [&low_content, &high_content] {
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM claims WHERE content_hash = $1 AND agent_id = $2",
        )
        .bind(ContentHasher::hash(content.as_bytes()).to_vec())
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(rows, 1, "one row per pair");
    }
}

/// Two ingests sharing two NEW atoms in opposite document orders: the shape
/// every shipped multi-pair writer now has (no shipped transaction runs more
/// than one `create_or_get`). Ingest A pre-locks and creates `low`; ingest B
/// (document order `high, low`) starts, and only once it waits does A create
/// `high`.
///
/// Taking the pairs one create at a time, B would take `high` and wait on
/// `low` while A waits on `high`: a cycle. With the key-ordered pre-lock B
/// waits on `low` holding nothing, A finishes, and B's creates find A's rows.
#[sqlx::test(migrations = "../../migrations")]
async fn two_ingests_sharing_new_atoms_in_opposite_orders_do_not_deadlock(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let mut low_content = format!("shared atom low {}", Uuid::new_v4());
    let mut high_content = format!("shared atom high {}", Uuid::new_v4());
    if key_of(&pool, &pair(&low_content, agent)).await
        > key_of(&pool, &pair(&high_content, agent)).await
    {
        std::mem::swap(&mut low_content, &mut high_content);
    }
    let low = make_claim(&low_content, agent);
    let high = make_claim(&high_content, agent);

    let mut a = pool.acquire().await.expect("ingest A conn");
    let mut b = pool.acquire().await.expect("ingest B conn");
    let b_pid = backend_pid(&mut b).await;
    let mut a_tx = sqlx::Connection::begin(&mut *a).await.expect("A begin");
    ClaimRepository::lock_new_claims(
        &mut a_tx,
        &new_claims(&[pair(&low_content, agent), pair(&high_content, agent)]),
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .expect("A's pre-lock");
    let a_low =
        ClaimRepository::create_conn(&mut a_tx, &low, epigraph_core::TenancyDecl::Inherited)
            .await
            .expect("A creates low");

    // B's own claims carry fresh ids: what it gets back must be A's rows.
    let (b_high_claim, b_low_claim) = (
        make_claim(&high_content, agent),
        make_claim(&low_content, agent),
    );
    let (bh, bl) = (pair(&high_content, agent), pair(&low_content, agent));
    let b_task = tokio::spawn(async move {
        let mut tx = sqlx::Connection::begin(&mut *b).await.expect("B begin");
        ClaimRepository::lock_new_claims(&mut tx, &new_claims(&[bh, bl]), INHERITED).await?;
        let h = ClaimRepository::create_conn(
            &mut tx,
            &b_high_claim,
            epigraph_core::TenancyDecl::Inherited,
        )
        .await?;
        let l = ClaimRepository::create_conn(
            &mut tx,
            &b_low_claim,
            epigraph_core::TenancyDecl::Inherited,
        )
        .await?;
        tx.commit().await.expect("B commit");
        Ok::<_, epigraph_db::DbError>((h.id, l.id))
    });
    wait_until_waiting(&pool, b_pid).await;

    let a_high =
        ClaimRepository::create_conn(&mut a_tx, &high, epigraph_core::TenancyDecl::Inherited)
            .await
            .expect("A's second create completes (no 40P01)");
    a_tx.commit().await.expect("A commit");

    let (b_high, b_low) = tokio::time::timeout(Duration::from_secs(20), b_task)
        .await
        .expect("ingest B finishes")
        .expect("join")
        .expect("ingest B completes (no 40P01)");
    assert_eq!(
        (b_high, b_low),
        (a_high.id, a_low.id),
        "ingest B resolved both atoms to A's rows"
    );
    for content in [&low_content, &high_content] {
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM claims WHERE content_hash = $1 AND agent_id = $2",
        )
        .bind(ContentHasher::hash(content.as_bytes()).to_vec())
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(rows, 1, "one row per pair");
    }
}

const LIMIT: usize = ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT;

/// A declaration under which a legacy or by-id create locks its agent's pair.
const INHERITED: epigraph_core::TenancyDecl = epigraph_core::TenancyDecl::Inherited;

fn contents(what: &str, n: usize) -> Vec<String> {
    let run = Uuid::new_v4();
    (0..n).map(|i| format!("{what} {i} {run}")).collect()
}

fn pairs_of(contents: &[String], agent: Uuid) -> Vec<(Vec<u8>, Uuid)> {
    contents.iter().map(|c| pair(c, agent)).collect()
}

/// `(mode, granted)` of the AGENT locks `pid` has in `pg_locks`.
async fn agent_locks_of(pool: &PgPool, pid: i32) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT mode, granted FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = $1 AND objsubid = 2 \
            AND classid::bigint = \
                (hashtext('epigraph.claim_dedup_agent')::bigint & 4294967295)",
    )
    .bind(pid)
    .fetch_all(pool)
    .await
    .expect("pg_locks")
}

fn shared() -> Vec<(String, bool)> {
    vec![("ShareLock".to_string(), true)]
}

fn exclusive() -> Vec<(String, bool)> {
    vec![("ExclusiveLock".to_string(), true)]
}

/// Every advisory lock `pid` holds, of any kind.
async fn advisory_locks_of(pool: &PgPool, pid: i32) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = $1")
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("pg_locks")
}

/// Poll until `pid` waits on an agent's lock; panic after 10 s.
async fn wait_until_waiting_on_the_agent(pool: &PgPool, pid: i32) {
    for _ in 0..200 {
        if agent_locks_of(pool, pid).await.iter().any(|(_, g)| !g) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("backend {pid} never waited on an agent's lock");
}

/// Pre-lock and create every claim of `contents` in one transaction, as an
/// ingest does. Returns the ids in the order of `contents`.
async fn ingest(
    conn: &mut PgConnection,
    contents: &[String],
    agent: Uuid,
) -> Result<Vec<Uuid>, epigraph_db::DbError> {
    let mut tx = sqlx::Connection::begin(conn).await?;
    ClaimRepository::lock_new_claims(&mut tx, &new_claims(&pairs_of(contents, agent)), INHERITED)
        .await?;
    let mut ids = Vec::new();
    for content in contents {
        let row = ClaimRepository::create_conn(
            &mut tx,
            &make_claim(content, agent),
            epigraph_core::TenancyDecl::Inherited,
        )
        .await?;
        ids.push(row.id.into());
    }
    tx.commit().await?;
    Ok(ids)
}

async fn rows_of_agent(pool: &PgPool, agent: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE agent_id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// Up to the limit, one lock per distinct new pair beside the agent's shared
/// one; `lock_new_claims` skips a pair whose content already has a row, as
/// `create_conn`'s unlocked find does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_prelock_up_to_the_limit_holds_one_lock_per_new_pair(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let existing = make_claim(&format!("already ingested {}", Uuid::new_v4()), agent);
    ClaimRepository::create(&pool, &existing, epigraph_core::TenancyDecl::Inherited)
        .await
        .expect("an existing atom");
    let mut pairs = pairs_of(&contents("ingest atom", LIMIT), agent);
    let mut distinct = Vec::with_capacity(LIMIT);
    for p in &pairs {
        distinct.push(key_of(&pool, p).await);
    }
    distinct.sort_unstable();
    distinct.dedup();
    pairs.push(pair(&existing.content, agent));

    let mut conn = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut conn).await;
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let locked = ClaimRepository::lock_new_claims(&mut tx, &new_claims(&pairs), INHERITED)
        .await
        .expect("pre-lock");
    assert_eq!(
        locked,
        distinct.len(),
        "one lock per distinct NEW pair; the existing one is skipped"
    );
    let held = dedup_locks_of(&pool, pid).await;
    assert_eq!(held.len(), locked, "each is one pg_locks row until commit");
    assert!(held.iter().all(|(_, g)| *g), "all granted");
    assert_eq!(agent_locks_of(&pool, pid).await, shared());
    tx.commit().await.expect("commit");
    assert_eq!(advisory_locks_of(&pool, pid).await, 0, "released at commit");
}

/// Past the limit, ONE advisory lock whatever the number of new claims, and
/// the creates that follow add none. A rollback to a savepoint gives the pair
/// locks back their role.
#[sqlx::test(migrations = "../../migrations")]
async fn a_prelock_past_the_limit_holds_one_lock_on_the_agent(pool: PgPool) {
    const NEW: usize = 2_000;
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let contents = contents("large ingest atom", NEW);
    let pairs = new_claims(&pairs_of(&contents, agent));
    let mut conn = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut conn).await;
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");

    let mut savepoint = sqlx::Connection::begin(&mut *tx).await.expect("savepoint");
    ClaimRepository::lock_new_claims(&mut savepoint, &pairs, INHERITED)
        .await
        .expect("pre-lock");
    assert_eq!(agent_locks_of(&pool, pid).await, exclusive());
    savepoint.rollback().await.expect("roll back");
    assert_eq!(advisory_locks_of(&pool, pid).await, 0, "rolled back");
    let mut savepoint = sqlx::Connection::begin(&mut *tx).await.expect("savepoint");
    ClaimRepository::lock_content_hash_agent(&mut savepoint, &pairs[0].1, agent)
        .await
        .expect("one pair");
    assert_eq!(
        dedup_locks_of(&pool, pid).await.len(),
        1,
        "after the rollback a create locks its pair again"
    );
    savepoint.rollback().await.expect("roll back");

    let locked = ClaimRepository::lock_new_claims(&mut tx, &pairs, INHERITED)
        .await
        .expect("pre-lock");
    assert!(locked > LIMIT, "it covers every new pair: {locked}");
    for content in &contents[..5] {
        ClaimRepository::create_conn(
            &mut tx,
            &make_claim(content, agent),
            epigraph_core::TenancyDecl::Inherited,
        )
        .await
        .expect("create");
    }
    assert_eq!(agent_locks_of(&pool, pid).await, exclusive());
    assert_eq!(
        advisory_locks_of(&pool, pid).await,
        1,
        "one lock-table entry, before and after the creates"
    );

    // Another agent's writer of one of the same texts does not wait.
    let other = Uuid::new_v4();
    insert_test_agent(&pool, other).await;
    let mut single = pool.begin().await.expect("begin");
    tokio::time::timeout(
        Duration::from_secs(5),
        ClaimRepository::create_strict(
            &mut single,
            &make_claim(&contents[0], other),
            epigraph_core::TenancyDecl::Inherited,
        ),
    )
    .await
    .expect("another agent does not wait for the bulk writer")
    .expect("create");
    single.commit().await.expect("commit");
    tx.commit().await.expect("commit");
    assert_eq!(advisory_locks_of(&pool, pid).await, 0, "released at commit");
}

/// A bulk writer that already wrote a claim of its agent is told so at once,
/// not left to deadlock with another one like it. It holds the agent's lock in
/// share mode and the other holds it too, so without the check it would wait.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bulk_lock_after_a_claim_write_is_refused_at_once(pool: PgPool) {
    let agent = Uuid::new_v4();
    let single = pair(&format!("a single claim {}", Uuid::new_v4()), agent);
    let mut other = pool.begin().await.expect("begin");
    ClaimRepository::lock_content_hash_agent(
        &mut other,
        &pair(&format!("another {}", Uuid::new_v4()), agent).0,
        agent,
    )
    .await
    .expect("another writer");
    let mut tx = pool.begin().await.expect("begin");
    ClaimRepository::lock_content_hash_agent(&mut tx, &single.0, agent)
        .await
        .expect("one pair");
    let small = new_claims(&pairs_of(&contents("small", 2), agent));
    ClaimRepository::lock_new_claims(&mut tx, &small, INHERITED)
        .await
        .expect("a run that takes pairs may follow a claim write");
    let bulk = new_claims(&pairs_of(&contents("bulk after", LIMIT + 1), agent));
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        ClaimRepository::lock_new_claims(&mut tx, &bulk, INHERITED),
    )
    .await
    .expect("it does not wait")
    .expect_err("refused");
    assert!(
        refused.to_string().contains("lock_new_claims before"),
        "the error names the fix: {refused}"
    );
}

/// The limit counts the transaction, not each of its agents: three agents that
/// are each below it take at most the limit together, and the agent with the
/// most new pairs is the one locked as a whole.
#[sqlx::test(migrations = "../../migrations")]
async fn a_prelock_of_several_agents_stays_within_one_limit(pool: PgPool) {
    let sizes = [LIMIT / 2 - 10, LIMIT / 2 + 10, LIMIT / 2 - 20];
    let agents = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    let mut pairs = Vec::new();
    for (agent, n) in agents.iter().zip(sizes) {
        insert_test_agent(&pool, *agent).await;
        pairs.extend(pairs_of(&contents("several agents", n), *agent));
    }
    let mut tx = pool.begin().await.expect("begin");
    let pid = backend_pid(&mut tx).await;
    let locked = ClaimRepository::lock_new_claims(&mut tx, &new_claims(&pairs), INHERITED)
        .await
        .expect("pre-lock");
    assert!(locked > LIMIT, "fixture: more than the limit: {locked}");
    let held = dedup_locks_of(&pool, pid).await.len();
    assert!(held <= LIMIT, "one limit for the transaction: {held}");
    assert!(held > LIMIT / 2, "the other two still lock pairs: {held}");
    let mut modes = agent_locks_of(&pool, pid).await;
    modes.sort();
    assert_eq!(modes, [exclusive(), shared(), shared()].concat());
    assert_eq!(
        exclusive_agent_key(&pool, pid).await,
        agent_key(&pool, agents[1]).await,
        "the agent with the most new pairs"
    );
    tx.commit().await.expect("commit");
}

/// The key of the agent lock `pid` holds exclusively.
async fn exclusive_agent_key(pool: &PgPool, pid: i32) -> i64 {
    sqlx::query_scalar(
        "SELECT objid::bigint FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = $1 AND objsubid = 2 AND mode = 'ExclusiveLock' \
            AND classid::bigint = \
                (hashtext('epigraph.claim_dedup_agent')::bigint & 4294967295)",
    )
    .bind(pid)
    .fetch_one(pool)
    .await
    .expect("one exclusive agent lock")
}

async fn agent_key(pool: &PgPool, agent: Uuid) -> i64 {
    as_objid(
        sqlx::query_scalar("SELECT hashtext($1::text)")
            .bind(agent)
            .fetch_one(pool)
            .await
            .expect("key"),
    )
}

/// `(locks a small writer may hold, bulk slots)` on this server: a quarter of
/// `max_locks_per_transaction`, and half of the lock table in slots.
async fn bulk_bounds(pool: &PgPool) -> (usize, usize) {
    let (per_transaction, sessions): (i32, i32) = sqlx::query_as(
        "SELECT current_setting('max_locks_per_transaction')::int4, \
                current_setting('max_connections')::int4 \
                + current_setting('max_prepared_transactions')::int4",
    )
    .fetch_one(pool)
    .await
    .expect("settings");
    let (per_transaction, sessions) = (per_transaction as usize, sessions as usize);
    let slots = per_transaction * sessions / 2 / SLOT;
    assert!(slots > 12, "fixture: this server has room for bulk writers");
    (per_transaction / 4, slots)
}

/// The locks one bulk slot stands for.
const SLOT: usize = ClaimRepository::LOCKS_PER_BULK_SLOT as usize;

/// How many slots `locks` locks fill.
fn slots_for(locks: usize) -> usize {
    locks.div_ceil(SLOT)
}

/// The bulk slots `pid` holds.
async fn slots_of(pool: &PgPool, pid: i32) -> usize {
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = $1 AND objsubid = 2 AND granted \
            AND classid::bigint = \
                (hashtext('epigraph.claim_dedup_bulk')::bigint & 4294967295)",
    )
    .bind(pid)
    .fetch_one(pool)
    .await
    .expect("pg_locks");
    usize::try_from(held).expect("count")
}

/// A transaction that holds every bulk slot but the first `free`.
async fn hold_all_slots_but(
    pool: &PgPool,
    free: usize,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let (_, slots) = bulk_bounds(pool).await;
    let mut tx = pool.begin().await.expect("begin");
    let taken: i64 = sqlx::query_scalar(
        "SELECT count(*) FILTER (WHERE \
                    pg_try_advisory_xact_lock(hashtext('epigraph.claim_dedup_bulk'), i)) \
           FROM generate_series($1, $2) AS i",
    )
    .bind(i32::try_from(free + 1).expect("slot"))
    .bind(i32::try_from(slots).expect("slots"))
    .fetch_one(&mut *tx)
    .await
    .expect("take the slots");
    assert_eq!(taken as usize, slots - free, "fixture: the slots were free");
    tx
}

/// Poll until `pid` waits on a bulk slot; panic after 10 s.
async fn wait_until_waiting_on_a_slot(pool: &PgPool, pid: i32) {
    for _ in 0..200 {
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
              WHERE locktype = 'advisory' AND pid = $1 AND NOT granted \
                AND classid::bigint = \
                    (hashtext('epigraph.claim_dedup_bulk')::bigint & 4294967295))",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waits {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("backend {pid} never waited on a bulk slot");
}

/// A bulk writer takes a slot for every 128 locks, texts and pairs alike; one
/// whose agent's lock stands in for its pairs, and a small one, take none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bulk_writer_takes_the_slots_its_locks_fill(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (share, _) = bulk_bounds(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "slots").await;
    let public = TenancyDecl::public(group);
    for (n, decl, all_pairs) in [
        (share, INHERITED, true),
        (share, public, true),
        (share + 1, INHERITED, true),
        (share + 1, public, true),
        (3 * SLOT + 40, INHERITED, true),
        (LIMIT + 3 * SLOT, public, true),
        (LIMIT + 3 * SLOT, INHERITED, false),
    ] {
        let claims = new_claims(&pairs_of(&contents("slots", n), agent));
        let mut tx = pool.begin().await.expect("begin");
        let pid = backend_pid(&mut tx).await;
        // The second time it holds everything it names and takes no more.
        for _ in 0..2 {
            let locked = ClaimRepository::lock_new_claims(&mut tx, &claims, decl)
                .await
                .expect("pre-lock");
            let held = dedup_locks_of(&pool, pid).await.len();
            let slots = slots_of(&pool, pid).await;
            if all_pairs {
                assert_eq!(held, locked, "{n} {decl:?}");
            } else {
                assert_eq!(held, 0, "{n} {decl:?}");
            }
            let expected = if held <= share { 0 } else { slots_for(held) };
            assert_eq!(slots, expected, "{n} {decl:?}");
            if !all_pairs {
                break;
            }
        }
        tx.rollback().await.expect("roll back");
    }
}

/// With every slot taken, a bulk writer waits, public or not. It holds no dedup
/// lock meanwhile, so a single write of its agent, and a public one of its own
/// text, go through. A small run needs no slot. Once a slot is free the waiting
/// writers go on, one after the other, and the session's `statement_timeout` is
/// what it was.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bulk_writer_without_slots_waits_holding_no_dedup_lock(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (share, _) = bulk_bounds(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "waits").await;
    let holder = hold_all_slots_but(&pool, 0).await;
    let mut tasks = Vec::new();
    for decl in [TenancyDecl::group(group), TenancyDecl::public(group)] {
        let texts = contents("waits for a slot", share + 1);
        let claims = new_claims(&pairs_of(&texts, agent));
        let mut conn = pool.acquire().await.expect("conn");
        let pid = backend_pid(&mut conn).await;
        tasks.push(tokio::spawn(async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            sqlx::query("SET LOCAL statement_timeout = '45min'")
                .execute(&mut *tx)
                .await
                .expect("the writer's own setting");
            ClaimRepository::lock_new_claims(&mut tx, &claims, decl).await?;
            let after: String = sqlx::query_scalar("SHOW statement_timeout")
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok::<_, epigraph_db::DbError>(after)
        }));
        wait_until_waiting_on_a_slot(&pool, pid).await;
        assert_eq!(
            (
                dedup_locks_of(&pool, pid).await,
                agent_locks_of(&pool, pid).await
            ),
            (vec![], vec![]),
            "no dedup lock is held while it waits"
        );
        let mut single = pool.begin().await.expect("begin");
        tokio::time::timeout(
            Duration::from_secs(2),
            ClaimRepository::create_strict(&mut single, &make_claim(&texts[0], agent), decl),
        )
        .await
        .expect("a single write does not wait")
        .expect("create");
        single.rollback().await.expect("roll back");
    }
    let mut small = pool.begin().await.expect("begin");
    let few = new_claims(&pairs_of(&contents("small", share), agent));
    tokio::time::timeout(
        Duration::from_secs(2),
        ClaimRepository::lock_new_claims(&mut small, &few, INHERITED),
    )
    .await
    .expect("a small run needs no slot")
    .expect("pre-lock");
    small.rollback().await.expect("roll back");

    assert!(tasks.iter().all(|t| !t.is_finished()), "both still wait");
    holder.rollback().await.expect("free the slots");
    for task in tasks {
        let after = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("it goes on")
            .expect("join")
            .expect("pre-lock");
        assert_eq!(after, "45min");
    }
}

/// The wait ends after `BULK_SLOT_WAIT`, whatever the number of slots waited
/// for, or at the session's own shorter `statement_timeout`, with the refusal a
/// caller can retry. Nothing is kept.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bulk_writer_that_gets_no_slots_is_refused_in_time(pool: PgPool) {
    let agent = Uuid::new_v4();
    let claims = new_claims(&pairs_of(&contents("refused", 3 * SLOT), agent));
    // One slot is free: it is given back too.
    let holder = hold_all_slots_but(&pool, 1).await;
    let limit = ClaimRepository::BULK_SLOT_WAIT;
    for (own, least, most) in [
        ("0", limit, limit + Duration::from_secs(5)),
        ("700ms", Duration::from_millis(600), Duration::from_secs(5)),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        let pid = backend_pid(&mut tx).await;
        sqlx::query("SELECT set_config('statement_timeout', $1, true)")
            .bind(own)
            .execute(&mut *tx)
            .await
            .expect("the writer's own setting");
        let asked = std::time::Instant::now();
        let refused = ClaimRepository::lock_new_claims(&mut tx, &claims, INHERITED)
            .await
            .expect_err("no slots");
        let waited = asked.elapsed();
        assert!(refused.is_lock_conflict_refusal(), "{refused:?}");
        assert_eq!(refused.to_string(), epigraph_db::BULK_CLAIMS_RETRY);
        assert!(waited >= least && waited < most, "{own}: {waited:?}");
        tx.rollback().await.expect("roll back");
        assert_eq!(advisory_locks_of(&pool, pid).await, 0, "nothing is kept");
    }
    holder.rollback().await.expect("roll back");
}

/// A run with more locks than all slots stand for takes every slot but the
/// reserved ones: no other large run goes beside it, and small ones go through
/// the reserve. It runs so even in a transaction that already holds a dedup
/// lock, which never waits for slots.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_larger_than_all_slots_runs_with_only_small_ones(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (share, slots) = bulk_bounds(&pool).await;
    let reserved = slots / 8;
    assert!(reserved >= 1, "fixture: this server reserves slots");
    let (agent, group) = fixture::seed_agent_with_group(&pool, "huge").await;
    let public = TenancyDecl::public(group);
    let huge = new_claims(&pairs_of(&contents("huge", slots * SLOT + 1), agent));
    let small = new_claims(&pairs_of(&contents("small", share + 1), agent));
    // Public, so that its texts count: an agent's pairs past the limit do not.
    let large = new_claims(&pairs_of(&contents("large", reserved * SLOT + 1), agent));
    for holds_a_lock in [false, true] {
        let mut tx = pool.begin().await.expect("begin");
        let pid = backend_pid(&mut tx).await;
        if holds_a_lock {
            let text = pair("held", epigraph_db::TEXT_LOCK_HOLDER);
            ClaimRepository::lock_content_hash_agent(&mut tx, &text.0, text.1)
                .await
                .expect("a text's lock");
        }
        let locked = ClaimRepository::lock_new_claims(&mut tx, &huge, public)
            .await
            .expect("it runs");
        assert!(locked > (slots - 1) * SLOT, "fixture: {locked}");
        assert_eq!(slots_of(&pool, pid).await, slots - reserved);

        let mut beside = pool.begin().await.expect("begin");
        tokio::time::timeout(
            Duration::from_secs(10),
            ClaimRepository::lock_new_claims(&mut beside, &small, INHERITED),
        )
        .await
        .expect("a small run does not wait for the huge one")
        .expect("pre-lock");
        beside.rollback().await.expect("roll back");

        let mut beside = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL statement_timeout = '500ms'")
            .execute(&mut *beside)
            .await
            .expect("a short wait");
        assert!(gave_up(
            ClaimRepository::lock_new_claims(&mut beside, &large, public).await
        ));
        beside.rollback().await.expect("roll back");
        tx.rollback().await.expect("roll back");
    }
    let mut after = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(&mut after, &large, public)
        .await
        .expect("the slots are free again");
}

/// Runs that need one to all of a few free slots (as many as are reserved for
/// small runs), many at a time: each gets them in the end and none ends in a
/// deadlock.
#[sqlx::test(migrations = "../../migrations")]
async fn runs_that_share_few_slots_all_finish(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let free = (bulk_bounds(&pool).await.1 / 8).clamp(1, 8);
    let (agent, group) = fixture::seed_agent_with_group(&pool, "few slots").await;
    let holder = hold_all_slots_but(&pool, free).await;
    let writers = PgPoolOptions::new()
        .max_connections(8)
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("a pool for the writers");
    let mut tasks = Vec::new();
    for w in 0..8 {
        let writers = writers.clone();
        tasks.push(tokio::spawn(async move {
            for round in 0..12 {
                let needs = 1 + (w * 5 + round * 3) % free;
                let texts = contents("few slots", needs * SLOT);
                let claims = new_claims(&pairs_of(&texts, agent));
                let mut tx = writers.begin().await?;
                ClaimRepository::lock_new_claims(&mut tx, &claims, TenancyDecl::public(group))
                    .await?;
                tokio::time::sleep(Duration::from_millis(20)).await;
                tx.commit().await?;
            }
            Ok::<_, epigraph_db::DbError>(())
        }));
    }
    for task in tasks {
        task.await.expect("join").expect("no deadlock, no refusal");
    }
    holder.rollback().await.expect("roll back");
}

/// A transaction that holds a dedup lock does not wait for slots: a run that has
/// some could be waiting for that lock. It is refused at once, to be retried.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_that_holds_a_dedup_lock_never_waits_for_slots(pool: PgPool) {
    let (share, _) = bulk_bounds(&pool).await;
    let agent = Uuid::new_v4();
    let holder = hold_all_slots_but(&pool, 0).await;
    let claims = new_claims(&pairs_of(&contents("later", share + 1), agent));
    for agent_only in [false, true] {
        let mut tx = pool.begin().await.expect("begin");
        if agent_only {
            ClaimRepository::lock_claim_author(&mut tx, agent)
                .await
                .expect("the agent's lock");
        } else {
            let text = pair("held", epigraph_db::TEXT_LOCK_HOLDER);
            ClaimRepository::lock_content_hash_agent(&mut tx, &text.0, text.1)
                .await
                .expect("a text's lock");
        }
        let asked = std::time::Instant::now();
        assert!(gave_up(
            ClaimRepository::lock_new_claims(&mut tx, &claims, INHERITED).await
        ));
        assert!(asked.elapsed() < Duration::from_secs(5), "at once");
        tx.rollback().await.expect("roll back");
    }
    holder.rollback().await.expect("roll back");
}

/// Two open writers of one agent with different texts do not wait for each
/// other: both hold the agent's lock in share mode.
#[sqlx::test(migrations = "../../migrations")]
async fn single_writers_of_one_agent_do_not_wait_for_each_other(pool: PgPool) {
    let agent = Uuid::new_v4();
    let (low, high) = ordered_pairs(&pool, agent).await;
    let mut one = pool.begin().await.expect("begin");
    ClaimRepository::lock_content_hash_agent(&mut one, &low.0, agent)
        .await
        .expect("the first");
    let mut two = pool.begin().await.expect("begin");
    tokio::time::timeout(
        Duration::from_secs(5),
        ClaimRepository::lock_content_hash_agent(&mut two, &high.0, agent),
    )
    .await
    .expect("the second does not wait")
    .expect("lock");
}

/// The same text on both sides of the limit, the bulk writer first: a
/// `create_or_get` waits for it and returns its row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_single_writer_waits_for_a_bulk_writer_past_the_limit(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let viewer = fixture::public_viewer(&pool).await;
    let contents = contents("bulk first", LIMIT + 1);
    let mut bulk = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(
        &mut bulk,
        &new_claims(&pairs_of(&contents, agent)),
        INHERITED,
    )
    .await
    .expect("pre-lock");
    let row = ClaimRepository::create_conn(
        &mut bulk,
        &make_claim(&contents[7], agent),
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .expect("the bulk writer's row");

    let mut single = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut single).await;
    let same = make_claim(&contents[7], agent);
    let task = tokio::spawn(async move {
        let mut tx = sqlx::Connection::begin(&mut *single).await.expect("begin");
        let out = ClaimRepository::create_or_get(
            &mut tx,
            &viewer,
            &same,
            epigraph_core::TenancyDecl::Inherited,
        )
        .await
        .expect("create_or_get");
        tx.commit().await.expect("commit");
        out
    });
    wait_until_waiting_on_the_agent(&pool, pid).await;
    bulk.commit().await.expect("commit");
    let (found, created) = task.await.expect("join");
    assert_eq!(
        (found.id, created),
        (row.id, false),
        "the bulk writer's row"
    );
    assert_eq!(rows_of_agent(&pool, agent).await, 1);
}

/// The other way round: the bulk writer waits for an open single writer, and
/// its create then finds that row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bulk_writer_past_the_limit_waits_for_a_single_writer(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let contents = contents("single first", LIMIT + 1);
    let mut single = pool.begin().await.expect("begin");
    let row = ClaimRepository::create_strict(
        &mut single,
        &make_claim(&contents[7], agent),
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .expect("the single writer's row");

    let mut bulk = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut bulk).await;
    let bulk_contents = contents.clone();
    let task = tokio::spawn(async move { ingest(&mut bulk, &bulk_contents, agent).await });
    wait_until_waiting_on_the_agent(&pool, pid).await;
    single.commit().await.expect("commit");
    let ids = task.await.expect("join").expect("the ingest completes");
    assert_eq!(
        ids[7],
        Uuid::from(row.id),
        "it resolved to the single writer's row"
    );
    assert_eq!(
        rows_of_agent(&pool, agent).await,
        i64::try_from(contents.len()).expect("count"),
        "one row per text"
    );
}

/// Two bulk writers past the limit with the same new texts in opposite orders,
/// and one below it with some of them: no deadlock, one row per text.
#[sqlx::test(migrations = "../../migrations")]
async fn bulk_writers_on_both_sides_of_the_limit_do_not_deadlock(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let contents = contents("shared by bulk writers", LIMIT + 44);
    let mut reversed = contents.clone();
    reversed.reverse();
    let some: Vec<String> = reversed.iter().step_by(7).cloned().collect();
    let half = contents.len() / 2;

    // The first writer is halfway through when the others start.
    let mut first = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(
        &mut first,
        &new_claims(&pairs_of(&contents, agent)),
        INHERITED,
    )
    .await
    .expect("pre-lock");
    let create = |content: &String| make_claim(content, agent);
    for content in &contents[..half] {
        ClaimRepository::create_conn(
            &mut first,
            &create(content),
            epigraph_core::TenancyDecl::Inherited,
        )
        .await
        .expect("create");
    }
    let mut tasks = Vec::new();
    for texts in [reversed, some] {
        let mut conn = pool.acquire().await.expect("conn");
        let pid = backend_pid(&mut conn).await;
        tasks.push(tokio::spawn(async move {
            ingest(&mut conn, &texts, agent).await
        }));
        wait_until_waiting_on_the_agent(&pool, pid).await;
    }
    for content in &contents[half..] {
        ClaimRepository::create_conn(
            &mut first,
            &create(content),
            epigraph_core::TenancyDecl::Inherited,
        )
        .await
        .expect("the first writer completes (no 40P01)");
    }
    first.commit().await.expect("commit");
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("it finishes")
            .expect("join")
            .expect("the other bulk writer completes (no 40P01)");
    }
    assert_eq!(
        rows_of_agent(&pool, agent).await,
        i64::try_from(contents.len()).expect("count"),
        "one row per text"
    );
}

/// Whether `result` is the refusal a caller can retry.
fn gave_up<T>(result: Result<T, epigraph_db::DbError>) -> bool {
    result.is_err_and(|e| e.is_lock_conflict_refusal())
}

/// The output of `wait`, a wait that has to end by itself after 3 s or 6 s. One
/// that does not (its limit is gone) fails here, and does not hang the run.
async fn in_time<F: std::future::Future>(wait: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .expect("the wait has a limit of its own")
}

/// Writers that wait behind a large ingest of their agent give up in time: nine
/// of them on a pool of ten, whose last connection the ingest has, do not make
/// an unrelated query fail to get a connection (a server's pool waits 5 s). They
/// are refused with the answer a caller can retry, and wrote nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn nine_waiting_writers_do_not_starve_an_unrelated_query(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let server = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("a server's pool");
    let contents = contents("a large ingest", LIMIT + 1);
    let mut bulk = server.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(
        &mut bulk,
        &new_claims(&pairs_of(&contents, agent)),
        INHERITED,
    )
    .await
    .expect("pre-lock");

    let mut writers = Vec::new();
    for i in 0..9 {
        let mut conn = server.acquire().await.expect("conn");
        let pid = backend_pid(&mut conn).await;
        writers.push(tokio::spawn(async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let content = format!("writer {i} of nine");
            // The three ways a writer takes the lock.
            match i % 3 {
                0 => gave_up(
                    ClaimRepository::create_strict(
                        &mut tx,
                        &make_claim(&content, agent),
                        epigraph_core::TenancyDecl::Inherited,
                    )
                    .await,
                ),
                1 => gave_up(
                    ClaimRepository::create_with_id_if_absent_conn(
                        &mut tx,
                        Uuid::new_v4(),
                        &content,
                        &ContentHasher::hash(content.as_bytes()),
                        agent,
                        TruthValue::new(0.5).unwrap(),
                        &[],
                        epigraph_core::TenancyDecl::Inherited,
                    )
                    .await,
                ),
                _ => gave_up(
                    ClaimRepository::lock_content_hash_agents(
                        &mut tx,
                        &[pair(&content, agent), pair("a second pair", agent)],
                    )
                    .await,
                ),
            }
        }));
        wait_until_waiting_on_the_agent(&pool, pid).await;
    }

    let asked = std::time::Instant::now();
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&server)
        .await
        .expect("an unrelated query gets a connection");
    let waited = asked.elapsed();
    assert_eq!(one, 1);
    assert!(
        waited < ClaimRepository::AGENT_LOCK_WAIT + Duration::from_secs(1),
        "it waited no longer than the writers do: {waited:?}"
    );
    for writer in writers {
        assert!(
            in_time(writer).await.expect("join"),
            "refused, to be retried"
        );
    }
    bulk.commit().await.expect("commit");
    assert_eq!(rows_of_agent(&pool, agent).await, 0, "nothing was written");
}

/// The short wait leaves the transaction's `lock_timeout` as it was, and a
/// shorter one of the session's own stands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_that_waited_keeps_its_own_lock_timeout(pool: PgPool) {
    let agent = Uuid::new_v4();
    let contents = contents("a large ingest", LIMIT + 1);
    for own in ["0", "1min"] {
        let mut bulk = pool.begin().await.expect("begin");
        ClaimRepository::lock_new_claims(
            &mut bulk,
            &new_claims(&pairs_of(&contents, agent)),
            INHERITED,
        )
        .await
        .expect("pre-lock");
        let mut conn = pool.acquire().await.expect("conn");
        let pid = backend_pid(&mut conn).await;
        let task = tokio::spawn(async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            sqlx::query("SELECT set_config('lock_timeout', $1, true)")
                .bind(own)
                .execute(&mut *tx)
                .await
                .expect("the writer's own setting");
            ClaimRepository::lock_content_hash_agent(&mut tx, &pair("one", agent).0, agent)
                .await
                .expect("granted in time");
            sqlx::query_scalar::<_, String>("SHOW lock_timeout")
                .fetch_one(&mut *tx)
                .await
                .expect("show")
        });
        wait_until_waiting_on_the_agent(&pool, pid).await;
        bulk.commit().await.expect("commit");
        assert_eq!(task.await.expect("join"), own);
    }

    let mut bulk = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(
        &mut bulk,
        &new_claims(&pairs_of(&contents, agent)),
        INHERITED,
    )
    .await
    .expect("pre-lock");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(&mut *tx)
        .await
        .expect("the writer's own setting");
    let asked = std::time::Instant::now();
    assert!(gave_up(
        in_time(ClaimRepository::lock_content_hash_agent(
            &mut tx,
            &pair("one", agent).0,
            agent
        ))
        .await
    ));
    assert!(
        asked.elapsed() < Duration::from_secs(2),
        "the session's shorter limit stands: {:?}",
        asked.elapsed()
    );
}

/// An ingest, on either side of the limit, waits for its agent's lock however
/// long it takes.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_waits_longer_than_a_single_writer(pool: PgPool) {
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let mut holder = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(
        &mut holder,
        &new_claims(&pairs_of(&contents("holder", LIMIT + 1), agent)),
        INHERITED,
    )
    .await
    .expect("pre-lock");
    let mut tasks = Vec::new();
    for n in [2, LIMIT + 1] {
        let mut conn = pool.acquire().await.expect("conn");
        let pid = backend_pid(&mut conn).await;
        let pairs = new_claims(&pairs_of(&contents("waits", n), agent));
        tasks.push(tokio::spawn(async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            ClaimRepository::lock_new_claims(&mut tx, &pairs, INHERITED).await
        }));
        wait_until_waiting_on_the_agent(&pool, pid).await;
    }
    tokio::time::sleep(ClaimRepository::AGENT_LOCK_WAIT + Duration::from_secs(1)).await;
    assert!(
        tasks.iter().all(|t| !t.is_finished()),
        "both ingests still wait"
    );
    holder.commit().await.expect("commit");
    for task in tasks {
        task.await.expect("join").expect("granted");
    }
}

/// Two texts whose locks have the same key though they differ: `(a, b)`.
async fn clashing_texts(pool: &PgPool) -> (String, String) {
    let texts = contents("a text whose key may clash", 200_000);
    let hashes: Vec<Vec<u8>> = pairs_of(&texts, epigraph_db::TEXT_LOCK_HOLDER)
        .into_iter()
        .map(|(hash, _)| hash)
        .collect();
    let (a, b): (i64, i64) = sqlx::query_as(
        "SELECT min(i), max(i) \
           FROM unnest($1::bytea[]) WITH ORDINALITY AS t(h, i) \
          GROUP BY hashtext(encode(h, 'hex') || $2::text) HAVING count(*) > 1 \
          ORDER BY 1 LIMIT 1",
    )
    .bind(&hashes)
    .bind(epigraph_db::TEXT_LOCK_HOLDER)
    .fetch_one(pool)
    .await
    .expect("fixture: 200,000 texts have a clash, always the same");
    let text = |i: i64| texts[usize::try_from(i - 1).expect("index")].clone();
    assert_ne!(text(a), text(b));
    (text(a), text(b))
}

/// A single write waits for a text's or a pair's lock no longer than for its
/// agent's: beside an ingest that holds the text, beside an open write of the
/// same pair, and beside an ingest whose lock only has the same key. It is then
/// refused with the answer a caller can retry, has written nothing, and its
/// connection has the settings it came with.
#[sqlx::test(migrations = "../../migrations")]
async fn a_single_write_gives_up_on_a_taken_pair_or_text(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (ingester, ingesters) = fixture::seed_agent_with_group(&pool, "wait-a").await;
    let (writer, writers) = fixture::seed_agent_with_group(&pool, "wait-b").await;
    let viewer = fixture::public_viewer(&pool).await;
    let (clash_a, clash_b) = clashing_texts(&pool).await;
    let public = TenancyDecl::public(writers);
    for (case, held, holder, held_as, wanted, decl) in [
        (
            "text",
            "one text",
            ingester,
            TenancyDecl::public(ingesters),
            "one text",
            public,
        ),
        (
            "pair",
            "one pair",
            writer,
            TenancyDecl::group(writers),
            "one pair",
            TenancyDecl::group(writers),
        ),
        (
            "clash",
            &*clash_a,
            ingester,
            TenancyDecl::public(ingesters),
            &*clash_b,
            public,
        ),
    ] {
        let mut ingest = pool.begin().await.expect("begin");
        ClaimRepository::lock_new_claims(&mut ingest, &new_claims(&[pair(held, holder)]), held_as)
            .await
            .expect("pre-lock");
        for by_get in [false, true] {
            let mut conn = pool.acquire().await.expect("conn");
            sqlx::query("SET statement_timeout = '45min'")
                .execute(&mut *conn)
                .await
                .expect("the session's own setting");
            let claim = make_claim(wanted, writer);
            let asked = std::time::Instant::now();
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let refused = if by_get {
                gave_up(
                    in_time(ClaimRepository::create_or_get(
                        &mut tx, &viewer, &claim, decl,
                    ))
                    .await,
                )
            } else {
                gave_up(in_time(ClaimRepository::create_strict(&mut tx, &claim, decl)).await)
            };
            let waited = asked.elapsed();
            assert!(refused, "{case}, get={by_get}: refused, to be retried");
            let limit = ClaimRepository::AGENT_LOCK_WAIT;
            assert!(
                waited >= limit && waited < limit + Duration::from_secs(2),
                "{case}, get={by_get}: {waited:?}"
            );
            tx.rollback().await.expect("roll back");
            let after: String = sqlx::query_scalar("SHOW statement_timeout")
                .fetch_one(&mut *conn)
                .await
                .expect("show");
            assert_eq!(after, "45min", "{case}, get={by_get}");
            let pid = backend_pid(&mut conn).await;
            assert_eq!(advisory_locks_of(&pool, pid).await, 0, "nothing is kept");
            conn.close().await.expect("close");
        }
        assert_eq!(rows_of_agent(&pool, writer).await, 0, "{case}");
        ingest.rollback().await.expect("roll back");
        // The retry succeeds.
        let mut tx = pool.begin().await.expect("begin");
        ClaimRepository::create_strict(&mut tx, &make_claim(wanted, writer), decl)
            .await
            .expect("the retry");
        tx.rollback().await.expect("roll back");
    }
}

/// A writer of several pairs that is no ingest takes them in key order and
/// waits at most `AGENT_LOCK_WAIT` for all of them together, not for each. One
/// that gets them in time has its own `statement_timeout` back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_several_pairs_waits_once_for_all(pool: PgPool) {
    let texts = contents("several", 6);
    let mut pairs = Vec::new();
    for pair in pairs_of(&texts, epigraph_db::TEXT_LOCK_HOLDER) {
        pairs.push((key_of(&pool, &pair).await, pair));
    }
    pairs.sort_unstable();
    let limit = ClaimRepository::AGENT_LOCK_WAIT;
    for frees_both in [true, false] {
        // The third and the fifth key are taken.
        let mut holders = Vec::new();
        for i in [2, 4] {
            let mut tx = pool.begin().await.expect("begin");
            let (hash, holder) = &pairs[i].1;
            ClaimRepository::lock_content_hash_agent(&mut tx, hash, *holder)
                .await
                .expect("free");
            holders.push(tx);
        }
        let mut conn = pool.acquire().await.expect("conn");
        let pid = backend_pid(&mut conn).await;
        let input: Vec<_> = pairs.iter().rev().map(|(_, pair)| pair.clone()).collect();
        let asked = std::time::Instant::now();
        let task = tokio::spawn(async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            sqlx::query("SET LOCAL statement_timeout = '45min'")
                .execute(&mut *tx)
                .await?;
            ClaimRepository::lock_content_hash_agents(&mut tx, &input).await?;
            let after: String = sqlx::query_scalar("SHOW statement_timeout")
                .fetch_one(&mut *tx)
                .await?;
            Ok::<_, epigraph_db::DbError>(after)
        });
        wait_until_waiting(&pool, pid).await;
        let mut expected: Vec<(i64, bool)> = pairs[..3]
            .iter()
            .enumerate()
            .map(|(i, (key, _))| (as_objid(*key), i < 2))
            .collect();
        expected.sort_unstable();
        assert_eq!(dedup_locks_of(&pool, pid).await, expected, "in key order");
        let second = holders.pop().expect("two holders");
        let first = holders.pop().expect("two holders");
        if !frees_both {
            tokio::time::sleep((limit / 2).saturating_sub(asked.elapsed())).await;
        }
        first.rollback().await.expect("roll back");
        if frees_both {
            second.rollback().await.expect("roll back");
            assert_eq!(
                in_time(task).await.expect("join").expect("granted"),
                "45min"
            );
        } else {
            assert!(gave_up(in_time(task).await.expect("join")), "refused");
            let waited = asked.elapsed();
            assert!(
                waited < limit + limit / 3,
                "one limit for all of them: {waited:?}"
            );
            second.rollback().await.expect("roll back");
        }
    }
}

/// An ingest that waits until the session's `statement_timeout` for another
/// one's text, author or paper row, or for a merge of its author, gets the refusal
/// that says to retry. The same wait cancelled from outside does not.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_past_its_statement_timeout_is_refused_to_be_retried(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    use epigraph_db::{IngestAuthorRepository, PaperRepository};
    #[derive(Clone, Copy, Debug)]
    enum On {
        Text,
        Agent,
        Author,
        Merge,
        Paper,
    }
    async fn take(
        conn: &mut PgConnection,
        on: On,
        agent: Uuid,
        group: Uuid,
        n: usize,
    ) -> Result<(), epigraph_db::DbError> {
        let public = TenancyDecl::public(group);
        match on {
            On::Text => {
                let claims = new_claims(&[pair("the same text", agent)]);
                ClaimRepository::lock_new_claims(conn, &claims, public).await?;
            }
            On::Agent => {
                let claims = new_claims(&pairs_of(&contents("agent", n), agent));
                ClaimRepository::lock_new_claims(conn, &claims, INHERITED).await?;
            }
            On::Author => {
                let names = [IngestAuthorRepository::name_lock(None, "The Same Author")];
                IngestAuthorRepository::lock_identities_conn(conn, &names).await?;
            }
            // The first to take it is the merge (migration 517), the next an ingest.
            On::Merge if n > LIMIT => {
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(hashtextextended( \
                         'epigraph:author-merge:public:name:the same author', 0))",
                )
                .execute(conn)
                .await?;
            }
            On::Merge => {
                let names = [IngestAuthorRepository::name_lock(None, "the same author")];
                IngestAuthorRepository::hold_identities_conn(conn, &names).await?;
            }
            On::Paper => {
                PaperRepository::get_or_create_stored(
                    conn,
                    "10.1000/the-same-paper",
                    Some("A title"),
                    None,
                    public,
                    None,
                )
                .await?;
            }
        }
        Ok(())
    }
    let (agent, group) = fixture::seed_agent_with_group(&pool, "times out").await;
    for on in [On::Text, On::Agent, On::Author, On::Merge, On::Paper] {
        let mut holder = pool.begin().await.expect("begin");
        take(&mut holder, on, agent, group, LIMIT + 1)
            .await
            .expect("free");
        for cancelled in [false, true] {
            let mut conn = pool.acquire().await.expect("conn");
            let pid = backend_pid(&mut conn).await;
            let own = if cancelled { "1min" } else { "700ms" };
            let task = tokio::spawn(async move {
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                    .bind(own)
                    .execute(&mut *tx)
                    .await
                    .expect("the session's setting");
                take(&mut tx, on, agent, group, 2).await
            });
            if cancelled {
                wait_until_blocked(&pool, pid).await;
                let sent: bool = sqlx::query_scalar("SELECT pg_cancel_backend($1)")
                    .bind(pid)
                    .fetch_one(&pool)
                    .await
                    .expect("cancel");
                assert!(sent);
            }
            let error = tokio::time::timeout(Duration::from_secs(20), task)
                .await
                .expect("it ends")
                .expect("join")
                .expect_err("the other one still holds it");
            assert_eq!(
                error.is_lock_conflict_refusal(),
                !cancelled,
                "{on:?}, cancelled={cancelled}: {error}"
            );
        }
        holder.rollback().await.expect("roll back");
    }
}

/// Poll until `pid` waits for any lock; panic after 10 s.
async fn wait_until_blocked(pool: &PgPool, pid: i32) {
    for _ in 0..200 {
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND NOT granted)",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waits {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("backend {pid} never waited");
}

/// The one case with no lock in common, as documented on
/// `lock_content_hash_agent`: a private `create_or_get` beside an open public
/// ingest of the same text by the same agent does not wait, and adds its own
/// row; after the ingest's commit it finds the public one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_create_beside_an_open_public_ingest_adds_its_own_row(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "two rows").await;
    let viewer = epigraph_db::Viewer::resolve(&pool, agent)
        .await
        .expect("viewer");
    for committed in [false, true] {
        let text = format!("one text, committed={committed}");
        let mut ingest = pool.begin().await.expect("begin");
        let public = ClaimRepository::create_conn(
            &mut ingest,
            &make_claim(&text, agent),
            TenancyDecl::public(group),
        )
        .await
        .expect("the ingest's row");
        let mut open = Some(ingest);
        if committed {
            open.take().expect("open").commit().await.expect("commit");
        }
        let mut tx = pool.begin().await.expect("begin");
        let (row, new) = tokio::time::timeout(
            Duration::from_secs(2),
            ClaimRepository::create_or_get(
                &mut tx,
                &viewer,
                &make_claim(&text, agent),
                TenancyDecl::group(group),
            ),
        )
        .await
        .expect("no wait")
        .expect("create");
        tx.commit().await.expect("commit");
        assert_eq!((new, row.id == public.id), (!committed, committed));
        if let Some(ingest) = open {
            ingest.commit().await.expect("commit");
        }
    }
}

/// A public ingest locks its texts, however many: no agent's lock, so neither
/// its own agent's other writes nor another agent's public create of a
/// different text wait for it. One of the same text does, by any agent, on both
/// kinds of create.
#[sqlx::test(migrations = "../../migrations")]
async fn a_large_public_prelock_makes_only_its_own_texts_wait(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (ingester, group) = fixture::seed_agent_with_group(&pool, "public-bulk-a").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "public-bulk-b").await;
    let contents = contents("a large public ingest", LIMIT + 50);
    let claims = new_claims(&pairs_of(&contents, ingester));
    let mut keys = Vec::new();
    for content in &contents {
        keys.push(key_of(&pool, &pair(content, epigraph_db::TEXT_LOCK_HOLDER)).await);
    }
    keys.sort_unstable();
    keys.dedup();

    let mut bulk = pool.begin().await.expect("begin");
    let pid = backend_pid(&mut bulk).await;
    let locked = ClaimRepository::lock_new_claims(&mut bulk, &claims, TenancyDecl::public(group))
        .await
        .expect("pre-lock");
    assert_eq!(locked, keys.len(), "one lock per text");
    assert_eq!(dedup_locks_of(&pool, pid).await.len(), locked);
    assert_eq!(agent_locks_of(&pool, pid).await, vec![], "no agent's lock");
    // The creates that follow take the same locks, by content and by id.
    let by_id = ClaimRepository::create_with_id_if_absent_conn(
        &mut bulk,
        Uuid::new_v4(),
        &contents[0],
        &ContentHasher::hash(contents[0].as_bytes()),
        ingester,
        TruthValue::new(0.5).unwrap(),
        &[],
        TenancyDecl::public(group),
    )
    .await
    .expect("by id");
    assert!(by_id);
    ClaimRepository::create_conn(
        &mut bulk,
        &make_claim(&contents[1], ingester),
        TenancyDecl::public(group),
    )
    .await
    .expect("by content");
    assert_eq!(
        advisory_locks_of(&pool, pid).await,
        (locked + slots_for(locked)) as i64,
        "the creates added none to the texts' locks and their slots"
    );

    for (agent, decl) in [
        (ingester, TenancyDecl::public(group)),
        (other, TenancyDecl::public(other_group)),
    ] {
        let mut single = pool.begin().await.expect("begin");
        tokio::time::timeout(
            Duration::from_secs(2),
            ClaimRepository::create_strict(
                &mut single,
                &make_claim(&format!("another text {}", Uuid::new_v4()), agent),
                decl,
            ),
        )
        .await
        .expect("a different text does not wait")
        .expect("create");
        single.rollback().await.expect("roll back");
    }

    let mut same = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut same).await;
    let text = make_claim(&contents[1], other);
    let task = tokio::spawn(async move {
        let mut tx = sqlx::Connection::begin(&mut *same).await.expect("begin");
        let row = ClaimRepository::create_conn(&mut tx, &text, TenancyDecl::public(other_group))
            .await
            .expect("create");
        tx.commit().await.expect("commit");
        row
    });
    wait_until_waiting(&pool, pid).await;
    bulk.commit().await.expect("commit");
    let row = task.await.expect("join");
    assert_eq!(
        Uuid::from(row.agent_id),
        ingester,
        "it resolved to the ingest's row"
    );
}

/// The pre-lock and the create agree on which existing row answers for a
/// pair: a public create is not answered by a private claim, so its pair is
/// locked and its row inserted; a create into the claim's own group is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_claim_answers_only_a_create_into_its_own_group(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "lock-scope").await;
    let private = make_claim(&format!("private twin {}", Uuid::new_v4()), agent);
    ClaimRepository::create(&pool, &private, TenancyDecl::group(group))
        .await
        .expect("the private claim");
    let pairs = new_claims(&[pair(&private.content, agent)]);

    let mut conn = pool.acquire().await.expect("conn");
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let into_the_group = TenancyDecl::group(group);
    assert_eq!(
        ClaimRepository::lock_new_claims(&mut tx, &pairs, into_the_group)
            .await
            .expect("pre-lock"),
        0,
        "the group's own claim answers"
    );
    let again = make_claim(&private.content, agent);
    let (row, inserted) =
        ClaimRepository::create_signed_reporting_conn(&mut tx, &again, into_the_group, None, None)
            .await
            .expect("create into the group");
    assert_eq!((row.id, inserted), (private.id, false));

    let public = TenancyDecl::public(group);
    assert_eq!(
        ClaimRepository::lock_new_claims(&mut tx, &pairs, public)
            .await
            .expect("pre-lock"),
        1,
        "the public create will insert, so its pair is locked"
    );
    let (public_row, inserted) =
        ClaimRepository::create_signed_reporting_conn(&mut tx, &again, public, None, None)
            .await
            .expect("public create");
    assert_eq!((public_row.id, inserted), (again.id, true));

    // With both rows there, each declaration keeps its own.
    for (decl, expected) in [(into_the_group, private.id), (public, public_row.id)] {
        let third = make_claim(&private.content, agent);
        let (row, inserted) =
            ClaimRepository::create_signed_reporting_conn(&mut tx, &third, decl, None, None)
                .await
                .expect("create");
        assert_eq!((row.id, inserted), (expected, false), "{decl:?}");
    }

    // The same id for other content is an error, never a silent new id.
    let mut other = make_claim(&format!("other content {}", Uuid::new_v4()), agent);
    other.id = private.id;
    ClaimRepository::create_signed_reporting_conn(&mut tx, &other, public, None, None)
        .await
        .expect_err("the id belongs to another text");
    tx.rollback().await.expect("rollback");
}

async fn wait_until_waiting_or_done<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>) -> bool {
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
              WHERE locktype = 'advisory' AND NOT granted AND objsubid = 2 \
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                AND classid::bigint = (hashtext('epigraph.claim_dedup')::bigint & 4294967295))",
        )
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waiting || task.is_finished() {
            return waiting;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

/// Two agents create one text as public at the same time, under one id, as two
/// document ingests do. The second waits for the first and takes its row,
/// whether or not a private claim already holds the id.
#[sqlx::test(migrations = "../../migrations")]
async fn public_creates_of_one_text_by_two_agents_give_one_row(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (first_agent, first_group) = fixture::seed_agent_with_group(&pool, "text-lock-a").await;
    let (second_agent, second_group) = fixture::seed_agent_with_group(&pool, "text-lock-b").await;
    let (holder, holders_group) = fixture::seed_agent_with_group(&pool, "text-lock-c").await;
    for id_is_held in [false, true] {
        let content = format!("one public text {}", Uuid::new_v4());
        let first = make_claim(&content, first_agent);
        let mut second = make_claim(&content, second_agent);
        second.id = first.id;
        if id_is_held {
            let mut private = make_claim(&content, holder);
            private.id = first.id;
            ClaimRepository::create(&pool, &private, TenancyDecl::group(holders_group))
                .await
                .expect("the private holder of the id");
        }

        let mut tx = pool.begin().await.expect("first tx");
        let (row, inserted) = ClaimRepository::create_signed_reporting_conn(
            &mut tx,
            &first,
            TenancyDecl::public(first_group),
            None,
            None,
        )
        .await
        .expect("first create");
        assert!(inserted);
        assert_eq!(row.id == first.id, !id_is_held);

        let pool2 = pool.clone();
        let task = tokio::spawn(async move {
            let mut tx = pool2.begin().await.expect("second tx");
            let out = ClaimRepository::create_signed_reporting_conn(
                &mut tx,
                &second,
                TenancyDecl::public(second_group),
                None,
                None,
            )
            .await;
            tx.commit().await.expect("commit second");
            out
        });
        assert!(
            wait_until_waiting_or_done(&pool, &task).await,
            "held={id_is_held}: the second create waits for the first"
        );
        tx.commit().await.expect("commit first");
        let (found, inserted) = task.await.expect("join").expect("second create");
        assert_eq!((found.id, inserted), (row.id, false), "held={id_is_held}");
    }
}

/// The order among rows that all may answer: for a private create a public row
/// before another group's private one; of equal rows the oldest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_resolves_to_a_public_row_then_to_the_oldest(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "find-order-a").await;
    let (_, other_group) = fixture::seed_agent_with_group(&pool, "find-order-b").await;
    let content = format!("find order {}", Uuid::new_v4());
    // Filed newest first, so that neither the order of the heap nor that of a
    // scan gives the answer.
    let mut conn = pool.acquire().await.expect("conn");
    let mut filed = Vec::new();
    for (age_hours, decl) in [
        (1, TenancyDecl::public(other_group)),
        (2, TenancyDecl::public(other_group)),
        (3, TenancyDecl::group(other_group)),
    ] {
        let mut claim = make_claim(&content, agent);
        claim.created_at -= chrono::Duration::hours(age_hours);
        ClaimRepository::create_strict(&mut conn, &claim, decl)
            .await
            .expect("file a row");
        filed.push(claim.id);
    }
    for decl in [TenancyDecl::group(group), TenancyDecl::public(group)] {
        let again = make_claim(&content, agent);
        let (row, inserted) =
            ClaimRepository::create_signed_reporting_conn(&mut conn, &again, decl, None, None)
                .await
                .expect("create");
        assert_eq!((row.id, inserted), (filed[1], false), "{decl:?}: {filed:?}");
    }
}

/// Of two public rows a document takes the one its paper asserts, though it is
/// the younger, for as long as the assertion is in force; after that, the
/// oldest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawn_assertion_no_longer_picks_the_documents_row(pool: PgPool) {
    use epigraph_core::TenancyDecl;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "asserted-row").await;
    let content = format!("asserted row {}", Uuid::new_v4());
    let mut conn = pool.acquire().await.expect("conn");
    let mut filed = Vec::new();
    for age_hours in [1, 2] {
        let mut claim = make_claim(&content, agent);
        claim.created_at -= chrono::Duration::hours(age_hours);
        ClaimRepository::create_strict(&mut conn, &claim, TenancyDecl::public(group))
            .await
            .expect("file a row");
        filed.push(claim.id);
    }
    let [younger, older] = filed[..] else {
        panic!("two rows: {filed:?}");
    };
    let paper = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, '10.9999/asserted-row', 'P')")
        .bind(paper)
        .execute(&pool)
        .await
        .expect("paper");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'paper', $2, 'claim', 'asserts') RETURNING id",
    )
    .bind(paper)
    .bind(younger.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("asserts edge");

    // `valid_to`, as hours from now, and the row a create of the text resolves to.
    for (ends_in_hours, expected) in [(None, younger), (Some(1), younger), (Some(-1), older)] {
        sqlx::query("UPDATE edges SET valid_to = now() + make_interval(hours => $2) WHERE id = $1")
            .bind(edge)
            .bind(ends_in_hours)
            .execute(&pool)
            .await
            .expect("set the end of the assertion");
        let (row, inserted) = ClaimRepository::create_signed_reporting_conn(
            &mut conn,
            &make_claim(&content, agent),
            TenancyDecl::public(group),
            None,
            Some(paper),
        )
        .await
        .expect("create");
        assert_eq!(
            (row.id, inserted),
            (expected, false),
            "ends in {ends_in_hours:?} h: {filed:?}"
        );
    }
}
