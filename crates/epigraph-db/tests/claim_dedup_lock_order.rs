//! The `(content_hash, agent_id)` dedup lock taken by a writer that holds
//! more than one pair in a transaction (backlog 5b587ae8).
//!
//! `ClaimRepository::lock_content_hash_agent` is transaction-scoped. A writer
//! that took it one create at a time, in its own input order (the document
//! ingest's atom walk), could deadlock (40P01) against another multi-pair
//! writer meeting the same new pairs in the opposite order. Every multi-pair
//! writer now takes all its pairs first, in lock-key order
//! (`lock_content_hash_agents` / `lock_new_content_hash_agents`).
//!
//! * the order is the KEY order, whatever the input order (measured on
//!   `pg_locks` while the call waits, not inferred from a lucky schedule);
//! * an ingest-shaped transaction against a transaction of plain
//!   `create_or_get`s (no pre-lock of its own), and two ingests against each
//!   other, interleaved the way that deadlocked, complete;
//! * the lock-table use of a large pre-lock, measured;
//! * public creates of one text by two agents wait for each other, and which
//!   of several rows holding the text a create resolves to.
//!
//! Runs on the superuser harness: the lock is a pure advisory lock, and the
//! creates' tenancy is not what is under test.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::time::Duration;

use epigraph_core::{AgentId, Claim, TruthValue};
use epigraph_crypto::ContentHasher;
use epigraph_db::ClaimRepository;
use sqlx::{PgConnection, PgPool};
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
    ClaimRepository::lock_new_content_hash_agents(
        &mut ingest_tx,
        &[pair(&low_content, agent), pair(&high_content, agent)],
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
    ClaimRepository::lock_new_content_hash_agents(
        &mut a_tx,
        &[pair(&low_content, agent), pair(&high_content, agent)],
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
        ClaimRepository::lock_new_content_hash_agents(
            &mut tx,
            &[bh, bl],
            epigraph_core::TenancyDecl::Inherited,
        )
        .await?;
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

/// Lock-table use, measured: a pre-lock of N new pairs holds one advisory
/// lock (one shared lock-table entry) per distinct pair until commit, and
/// `lock_new_content_hash_agents` skips a pair whose content already has a
/// row, as `create_conn`'s unlocked find does. The figure is recorded on
/// `ClaimRepository::lock_content_hash_agent` ("Deadlocks and lock-table
/// use").
#[sqlx::test(migrations = "../../migrations")]
async fn a_large_prelock_holds_one_lock_table_entry_per_new_pair(pool: PgPool) {
    const NEW: usize = 2_000;
    let agent = Uuid::new_v4();
    insert_test_agent(&pool, agent).await;
    let existing = make_claim(&format!("already ingested {}", Uuid::new_v4()), agent);
    ClaimRepository::create(&pool, &existing, epigraph_core::TenancyDecl::Inherited)
        .await
        .expect("an existing atom");

    let mut pairs: Vec<(Vec<u8>, Uuid)> = (0..NEW)
        .map(|i| pair(&format!("large ingest atom {i} {}", Uuid::new_v4()), agent))
        .collect();
    pairs.push(pair(&existing.content, agent));
    let mut distinct: Vec<i32> = Vec::with_capacity(NEW);
    for p in &pairs[..NEW] {
        distinct.push(key_of(&pool, p).await);
    }
    distinct.sort_unstable();
    distinct.dedup();

    let mut conn = pool.acquire().await.expect("conn");
    let pid = backend_pid(&mut conn).await;
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let locked = ClaimRepository::lock_new_content_hash_agents(
        &mut tx,
        &pairs,
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .expect("pre-lock");
    let held = dedup_locks_of(&pool, pid).await;
    eprintln!(
        "lock-table measurement: {NEW} new pairs (+1 existing) -> {locked} locks taken, \
         {} dedup rows in pg_locks for the backend",
        held.len()
    );
    assert_eq!(
        locked,
        distinct.len(),
        "one lock per distinct NEW pair; the existing one is skipped"
    );
    assert_eq!(
        held.len(),
        locked,
        "each lock is one pg_locks row until commit"
    );
    assert!(held.iter().all(|(_, g)| *g), "all granted");
    tx.commit().await.expect("commit");
    assert!(
        dedup_locks_of(&pool, pid).await.is_empty(),
        "released at commit"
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
    let pairs = [pair(&private.content, agent)];

    let mut conn = pool.acquire().await.expect("conn");
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let into_the_group = TenancyDecl::group(group);
    assert_eq!(
        ClaimRepository::lock_new_content_hash_agents(&mut tx, &pairs, into_the_group)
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
        ClaimRepository::lock_new_content_hash_agents(&mut tx, &pairs, public)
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
