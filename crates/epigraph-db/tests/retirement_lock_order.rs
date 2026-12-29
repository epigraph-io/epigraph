//! Retirements of claims that are linked with each other, at once: a supersession, a
//! merge into a canonical and a consolidation each move the links of what they retire,
//! so two of them meet on the same rows. Each takes the claims first and then the links
//! between claims, both in id order, and so waits for the other instead of being ended
//! as a deadlock's victim.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{
    ClaimRepository, ConsolidateMode, DbError, EdgeRepository, SupersedeActor, SupersedeTool,
};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

/// An id that sorts by `n`.
fn id(n: u128) -> Uuid {
    Uuid::from_u128((n << 96) | (Uuid::new_v4().as_u128() >> 32))
}

struct Writer {
    pool: PgPool,
    agent: Uuid,
    group: Uuid,
}

impl Writer {
    async fn new(pool: &PgPool) -> Self {
        let (agent, group) = fixture::seed_agent_with_group(pool, "retirement order").await;
        Self {
            pool: pool.clone(),
            agent,
            group,
        }
    }

    async fn claim(&self, id: Uuid) -> Uuid {
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id) \
             VALUES ($1, $1::text, sha256(convert_to($1::text, 'UTF8')), 0.6, $2, true, \
                     'public', $3)",
        )
        .bind(id)
        .bind(self.agent)
        .bind(self.group)
        .execute(&self.pool)
        .await
        .expect("claim");
        id
    }

    async fn link(&self, id: Uuid, source: Uuid, target: Uuid) -> Uuid {
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
        )
        .bind(id)
        .bind(source)
        .bind(target)
        .execute(&self.pool)
        .await
        .expect("link");
        id
    }

    fn actor(&self) -> SupersedeActor {
        SupersedeActor::new(self.agent, SupersedeTool::SupersedeClaim)
    }

    /// The retirement of `claim` that `what` names, without its links.
    async fn act(&self, what: &str, claim: Uuid) -> Retired {
        let mut conn = self.pool.acquire().await.expect("conn");
        let next = format!("in place of {claim}");
        match what {
            "supersession" => {
                let (new, _) = ClaimRepository::supersede_act_conn(
                    &mut conn,
                    None,
                    ClaimId::from_uuid(claim),
                    &next,
                    TruthValue::clamped(0.8),
                    "wording",
                    self.actor(),
                )
                .await
                .expect("supersession");
                Retired::Superseded(claim, new)
            }
            "mark" => {
                let canonical = self.claim(Uuid::new_v4()).await;
                ClaimRepository::mark_duplicate_act_conn(
                    &mut conn,
                    ClaimId::from_uuid(claim),
                    ClaimId::from_uuid(canonical),
                )
                .await
                .expect("mark");
                Retired::Marked(claim, canonical)
            }
            _ => {
                let sources = vec![claim, self.claim(Uuid::new_v4()).await];
                let merged = ClaimRepository::consolidate_act_conn(
                    &mut conn,
                    None,
                    &sources,
                    &next,
                    0.6,
                    ConsolidateMode::Merge,
                    "one claim",
                    self.agent,
                )
                .await
                .expect("consolidation");
                Retired::Consolidated(sources, merged.merged_id)
            }
        }
    }
}

/// A committed retirement whose links are still where they were.
enum Retired {
    Superseded(Uuid, Uuid),
    Marked(Uuid, Uuid),
    Consolidated(Vec<Uuid>, Uuid),
}

impl Retired {
    /// The move of the links, as the request paths run it after their commit.
    async fn move_links(self, pool: PgPool) -> Result<(), DbError> {
        let mut conn = pool.acquire().await?;
        match self {
            Self::Superseded(old, new) => {
                ClaimRepository::migrate_superseded_edges_conn(&mut conn, old, new)
                    .await
                    .map(|_| ())
            }
            Self::Marked(dup, canonical) => ClaimRepository::repair_marked_duplicate_conn(
                &mut conn,
                ClaimId::from_uuid(dup),
                ClaimId::from_uuid(canonical),
            )
            .await
            .map(|_| ()),
            Self::Consolidated(sources, merged) => {
                ClaimRepository::migrate_consolidated_edges_conn(&mut conn, merged, &sources)
                    .await
                    .map(|_| ())
            }
        }
    }
}

/// Until `n` sessions of this database wait for a lock.
async fn until_waiting(pool: &PgPool, n: i64) {
    for _ in 0..1500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
        )
        .fetch_one(pool)
        .await
        .expect("who waits");
        if waiting >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("PREMISE: fewer than {n} sessions wait");
}

async fn hold(conn: &mut PgConnection, table: &str, ids: &[Uuid], how: &str) -> Result<(), String> {
    sqlx::query(&format!("SELECT 1 FROM {table} WHERE id = ANY($1) {how}"))
        .bind(ids)
        .execute(conn)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn links_on(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE valid_to IS NULL AND relationship = 'supports' \
            AND (source_id = $1 OR target_id = $1)",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("links")
}

/// Two claims with links in both directions, superseded at once: a link to the one is a
/// link from the other. Both moves are stopped at a link of a neighbour and then
/// released together. Mutation: `migrate_superseded_edges` without
/// `lock_links_between_claims_conn`.
#[sqlx::test(migrations = "../../migrations")]
async fn supersessions_of_two_claims_linked_both_ways_do_not_deadlock(pool: PgPool) {
    let w = Writer::new(&pool).await;
    for round in 0..3 {
        let (x, y, n) = (
            w.claim(Uuid::new_v4()).await,
            w.claim(Uuid::new_v4()).await,
            w.claim(Uuid::new_v4()).await,
        );
        w.link(Uuid::new_v4(), x, y).await;
        w.link(Uuid::new_v4(), y, x).await;
        let held = [
            w.link(Uuid::new_v4(), n, x).await,
            w.link(Uuid::new_v4(), n, y).await,
        ];
        let (a, b) = (
            w.act("supersession", x).await,
            w.act("supersession", y).await,
        );
        let mut other = pool.begin().await.expect("begin");
        hold(&mut other, "edges", &held, "FOR UPDATE")
            .await
            .expect("hold");
        let a = tokio::spawn(a.move_links(pool.clone()));
        let b = tokio::spawn(b.move_links(pool.clone()));
        until_waiting(&pool, 2).await;
        other.rollback().await.expect("release");
        for (who, moved) in [("x", a), ("y", b)] {
            moved
                .await
                .expect("join")
                .unwrap_or_else(|e| panic!("round {round}, {who}: {e}"));
        }
        assert_eq!((links_on(&pool, x).await, links_on(&pool, y).await), (0, 0));
    }
}

/// Every move takes the links in id order, whichever way they point: while it waits for
/// the link with the lower id it holds none with a higher one. Mutation: any of the
/// three without `lock_links_between_claims_conn`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_waits_for_a_link_before_it_holds_a_later_one(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let mut wrong = Vec::new();
    for what in ["supersession", "mark", "consolidation"] {
        for low_points_at_it in [true, false] {
            let at = format!("{what}, the lower link points at it: {low_points_at_it}");
            let claim = w.claim(Uuid::new_v4()).await;
            let (a, b) = (w.claim(Uuid::new_v4()).await, w.claim(Uuid::new_v4()).await);
            let (low, high) = if low_points_at_it {
                (w.link(id(1), a, claim).await, w.link(id(9), claim, b).await)
            } else {
                (w.link(id(1), claim, a).await, w.link(id(9), b, claim).await)
            };
            let retired = w.act(what, claim).await;
            let mut other = pool.begin().await.expect("begin");
            hold(&mut other, "edges", &[low], "FOR UPDATE")
                .await
                .expect("hold");
            let moved = tokio::spawn(retired.move_links(pool.clone()));
            until_waiting(&pool, 1).await;
            if let Err(e) = hold(&mut other, "edges", &[high], "FOR UPDATE NOWAIT").await {
                wrong.push(format!("{at}: {e}"));
            }
            other.rollback().await.expect("release");
            moved.await.expect("join").expect("the move goes through");
            assert_eq!(links_on(&pool, claim).await, 0, "{at}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The move of a consolidation's links takes its sources in the same id order as the
/// claims at the far ends: while it waits for a linked claim with a lower id it holds
/// no source. A merge of that claim holds it and asks for the source next. Mutation:
/// `migrate_consolidated_edges_conn` without `lock_claims_of_retirement_conn`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_consolidation_waits_for_a_linked_claim_before_it_holds_a_source(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let (low, source) = (w.claim(id(1)).await, w.claim(id(5)).await);
    w.link(Uuid::new_v4(), low, source).await;
    let retired = w.act("consolidation", source).await;
    let mut merge = pool.begin().await.expect("begin");
    hold(&mut merge, "claims", &[low], "FOR UPDATE")
        .await
        .expect("hold");
    let moved = tokio::spawn(retired.move_links(pool.clone()));
    until_waiting(&pool, 1).await;
    let source_is_free = hold(&mut merge, "claims", &[source], "FOR UPDATE NOWAIT").await;
    merge.rollback().await.expect("release");
    moved.await.expect("join").expect("the move goes through");
    assert_eq!(source_is_free, Ok(()));
    assert_eq!(links_on(&pool, source).await, 0);
}

/// The same of an act that retires and moves the links in one transaction, for a
/// supersession and for a consolidation: it holds nothing it retires while it waits for
/// a linked claim with a lower id. Mutation: `supersede_conn` or `consolidate_conn`
/// without `lock_claims_of_retirement_conn`.
#[sqlx::test(migrations = "../../migrations")]
async fn one_transaction_waits_for_a_linked_claim_before_it_retires(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let mut wrong = Vec::new();
    for what in ["supersession", "consolidation"] {
        let (low, retired) = (w.claim(id(1)).await, w.claim(id(5)).await);
        w.link(Uuid::new_v4(), low, retired).await;
        let second = w.claim(Uuid::new_v4()).await;
        let mut merge = pool.begin().await.expect("begin");
        hold(&mut merge, "claims", &[low], "FOR UPDATE")
            .await
            .expect("hold");
        let act = tokio::spawn(one_transaction(
            pool.clone(),
            what,
            [retired, second],
            format!("in place of {retired}"),
            w.actor(),
            w.agent,
        ));
        until_waiting(&pool, 1).await;
        if let Err(e) = hold(&mut merge, "claims", &[retired], "FOR UPDATE NOWAIT").await {
            wrong.push(format!("{what}: {e}"));
        }
        merge.rollback().await.expect("release");
        act.await.expect("join").expect("the act goes through");
        assert_eq!(links_on(&pool, retired).await, 0, "{what}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The two moves of a supersession's links: onto the recorded successor, and onto the
/// head of its chain.
const MOVES: [&str; 2] = ["the successor", "the head"];

/// A move of the links of `old`, superseded by `new`. It gives up a wait for a lock
/// after `patience`.
async fn move_onto(
    pool: PgPool,
    which: &'static str,
    (old, new): (Uuid, Uuid),
    patience: &'static str,
) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, false)")
        .bind(patience)
        .execute(&mut *conn)
        .await?;
    let moved = if which == "the head" {
        let (_scoped, viewer) = fixture::bypass(&pool).await;
        ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, &viewer, old, new)
            .await
            .map(|_| ())
    } else {
        ClaimRepository::migrate_superseded_edges_conn(&mut conn, old, new)
            .await
            .map(|_| ())
    };
    sqlx::query("RESET lock_timeout")
        .execute(&mut *conn)
        .await?;
    moved
}

impl Writer {
    /// `claim` superseded, its links not moved: `(claim, successor)`.
    async fn superseded(&self, claim: Uuid) -> (Uuid, Uuid) {
        match self.act("supersession", claim).await {
            Retired::Superseded(old, new) => (old, new),
            _ => unreachable!(),
        }
    }
}

/// A move of a supersession's links holds neither the old claim nor the one it moves
/// onto while it waits for a linked claim with a lower id: a seal of the two takes the
/// lower first. Mutation: either move without `lock_move_onto`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersession_waits_for_a_linked_claim_before_it_holds_its_successor(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let mut wrong = Vec::new();
    for which in MOVES {
        let (low, old) = (w.claim(id(1)).await, w.claim(id(5)).await);
        w.link(Uuid::new_v4(), low, old).await;
        let act = w.superseded(old).await;
        let mut seal = pool.begin().await.expect("begin");
        hold(&mut seal, "claims", &[low], "FOR UPDATE")
            .await
            .expect("hold");
        let moved = tokio::spawn(move_onto(pool.clone(), which, act, "0"));
        until_waiting(&pool, 1).await;
        if let Err(e) = hold(&mut seal, "claims", &[old, act.1], "FOR UPDATE NOWAIT").await {
            wrong.push(format!("{which}: {e}"));
        }
        seal.rollback().await.expect("release");
        moved.await.expect("join").expect("the move goes through");
        assert_eq!(links_on(&pool, old).await, 0, "{which}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A link that lands on the old claim while its move waits: the move takes the claim at
/// its other end before the link. A retirement of that claim takes them so. Mutation:
/// either move without `lock_move_onto`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersession_takes_the_far_end_of_a_late_link_before_the_link(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let mut wrong = Vec::new();
    for which in MOVES {
        let (low, old, late) = (
            w.claim(id(1)).await,
            w.claim(id(5)).await,
            w.claim(id(8)).await,
        );
        w.link(Uuid::new_v4(), low, old).await;
        let act = w.superseded(old).await;
        let mut first = pool.begin().await.expect("begin");
        hold(&mut first, "claims", &[low], "FOR UPDATE")
            .await
            .expect("hold");
        let moved = tokio::spawn(move_onto(pool.clone(), which, act, "0"));
        until_waiting(&pool, 1).await;
        let link = w.link(Uuid::new_v4(), late, old).await;
        let mut other = pool.begin().await.expect("begin");
        hold(&mut other, "claims", &[late], "FOR UPDATE")
            .await
            .expect("hold");
        first.rollback().await.expect("release");
        // The move waits again, now for `late`.
        until_waiting(&pool, 1).await;
        if let Err(e) = hold(&mut other, "edges", &[link], "FOR UPDATE NOWAIT").await {
            wrong.push(format!("{which}: {e}"));
        }
        other.rollback().await.expect("release");
        moved.await.expect("join").expect("the move goes through");
        assert_eq!(links_on(&pool, old).await, 0, "{which}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A link writer holds the link locks of its claims before it asks for their rows. A
/// move that finds the lock taken waits for it without a row. Mutation: `lock_move_onto`
/// waits for the link locks in its first round.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersession_waits_for_a_link_writer_without_a_row(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let mut wrong = Vec::new();
    for which in MOVES {
        let (far, old) = (w.claim(id(1)).await, w.claim(id(5)).await);
        w.link(Uuid::new_v4(), far, old).await;
        let act = w.superseded(old).await;
        let mut writer = pool.begin().await.expect("begin");
        EdgeRepository::lock_link_endpoints_shared(&mut writer, &[old, act.1])
            .await
            .expect("the writer's link locks");
        let moved = tokio::spawn(move_onto(pool.clone(), which, act, "0"));
        until_waiting(&pool, 1).await;
        let rows = [far, old, act.1];
        if let Err(e) = hold(&mut writer, "claims", &rows, "FOR UPDATE NOWAIT").await {
            wrong.push(format!("{which}: {e}"));
        }
        writer.rollback().await.expect("release");
        moved.await.expect("join").expect("the move goes through");
        assert_eq!(links_on(&pool, old).await, 0, "{which}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A claim superseded four times over, its first move still to come: the claims in the
/// middle of the chain take their place in the one id order too. The move waits for the
/// lowest of the chain and holds none of the others. Mutation: `lock_move_onto` with
/// the head for the chain.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_onto_the_head_takes_the_chain_in_id_order(pool: PgPool) {
    let w = Writer::new(&pool).await;
    // The act draws the ids: ask for a chain whose lowest is neither its first nor its
    // last two, which the links of the old claim and of the head name.
    let (old, chain) = loop {
        let old = w.claim(id(0xffff_ffff)).await;
        let mut chain: Vec<Uuid> = Vec::new();
        for _ in 0..4 {
            let at = chain.last().copied().unwrap_or(old);
            chain.push(w.superseded(at).await.1);
        }
        if chain.iter().min() == Some(&chain[1]) {
            break (old, chain);
        }
    };
    let far = w.claim(id(1)).await;
    w.link(Uuid::new_v4(), far, old).await;
    let mut seal = pool.begin().await.expect("begin");
    hold(&mut seal, "claims", &[chain[1]], "FOR UPDATE")
        .await
        .expect("hold");
    let moved = tokio::spawn(move_onto(pool.clone(), "the head", (old, chain[0]), "0"));
    until_waiting(&pool, 1).await;
    let others = [old, chain[0], chain[2], chain[3]];
    let free = hold(&mut seal, "claims", &others, "FOR UPDATE NOWAIT").await;
    seal.rollback().await.expect("release");
    moved.await.expect("join").expect("the move goes through");
    assert_eq!(free, Ok(()));
    assert_eq!(
        (links_on(&pool, old).await, links_on(&pool, chain[3]).await),
        (0, 1)
    );
}

/// The head is superseded, with a link of its own, while the move waits for it: the move
/// starts again with the new head and takes the claims of its links first. Mutation:
/// `lock_move_onto` without the second look at the chain.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_starts_again_when_its_head_was_replaced(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let (low, far, old) = (
        w.claim(id(1)).await,
        w.claim(id(2)).await,
        w.claim(id(5)).await,
    );
    w.link(Uuid::new_v4(), far, old).await;
    let act = w.superseded(old).await;
    let mut revision = pool.begin().await.expect("begin");
    let (head, _) = ClaimRepository::supersede_act_conn(
        &mut revision,
        None,
        ClaimId::from_uuid(act.1),
        "the third wording",
        TruthValue::clamped(0.8),
        "wording",
        w.actor(),
    )
    .await
    .expect("supersession of the head");
    let moved = tokio::spawn(move_onto(pool.clone(), "the head", act, "0"));
    until_waiting(&pool, 1).await;
    // Without the trigger, whose lock on `low` would last until the commit: a seal holds
    // `low` from before it.
    for sql in [
        "SET LOCAL session_replication_role = replica",
        &format!(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                visibility, owner_group_id) \
             VALUES ('{low}', 'claim', '{head}', 'claim', 'supports', 'public', '{}')",
            w.group
        ),
        "SET LOCAL session_replication_role = origin",
    ] {
        sqlx::query(sql)
            .execute(&mut *revision)
            .await
            .expect("link of the new head");
    }
    let mut seal = pool.begin().await.expect("begin");
    hold(&mut seal, "claims", &[low], "FOR UPDATE")
        .await
        .expect("hold");
    revision.commit().await.expect("commit");
    // The move goes on and waits again, now for `low`.
    tokio::time::sleep(Duration::from_millis(500)).await;
    until_waiting(&pool, 1).await;
    let free = hold(
        &mut seal,
        "claims",
        &[old, act.1, head],
        "FOR UPDATE NOWAIT",
    )
    .await;
    seal.rollback().await.expect("release");
    moved.await.expect("join").expect("the move goes through");
    assert_eq!(free, Ok(()));
    assert_eq!(
        (links_on(&pool, old).await, links_on(&pool, head).await),
        (0, 2)
    );
}

/// Two duplicates marked in one transaction (`consolidate_claims` in mode `identity`):
/// the batch waits for a claim linked to the second before it holds the first. Mutation:
/// `lock_dedup_sources_conn` without `lock_claims_of_retirement_conn`.
#[sqlx::test(migrations = "../../migrations")]
async fn marks_in_one_transaction_wait_for_a_linked_claim_before_they_hold_one(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let (low, a, b, canonical) = (
        w.claim(id(1)).await,
        w.claim(id(5)).await,
        w.claim(id(6)).await,
        w.claim(id(9)).await,
    );
    w.link(Uuid::new_v4(), low, b).await;
    let batch = |pool: PgPool, patience: &'static str| async move {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(patience)
            .execute(&mut *tx)
            .await?;
        ClaimRepository::lock_dedup_sources_conn(&mut tx, &[a, b], canonical).await?;
        for dup in [a, b] {
            ClaimRepository::mark_duplicate_act_conn(
                &mut tx,
                ClaimId::from_uuid(dup),
                ClaimId::from_uuid(canonical),
            )
            .await?;
        }
        tx.commit().await?;
        Ok::<_, DbError>(())
    };
    let mut other = pool.begin().await.expect("begin");
    hold(&mut other, "claims", &[low], "FOR UPDATE")
        .await
        .expect("hold");
    let lost = batch(pool.clone(), "200ms").await.expect_err("low is held");
    assert!(lost.is_lock_conflict(), "{lost}");
    let marks = tokio::spawn(batch(pool.clone(), "0"));
    until_waiting(&pool, 1).await;
    let first_is_free = hold(&mut other, "claims", &[a], "FOR UPDATE NOWAIT").await;
    other.rollback().await.expect("release");
    assert_eq!(first_is_free, Ok(()));
    marks.await.expect("join").expect("the marks go through");
}

/// A move whose wait runs out fails as a lock conflict, which its callers answer as one
/// to retry, and has moved nothing; the next one moves the links.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersession_whose_wait_runs_out_moves_nothing(pool: PgPool) {
    let w = Writer::new(&pool).await;
    for which in MOVES {
        let (low, high, old) = (
            w.claim(id(1)).await,
            w.claim(id(8)).await,
            w.claim(id(5)).await,
        );
        w.link(Uuid::new_v4(), low, old).await;
        w.link(Uuid::new_v4(), old, high).await;
        let act = w.superseded(old).await;
        for held in [low, high] {
            let mut other = pool.begin().await.expect("begin");
            hold(&mut other, "claims", &[held], "FOR UPDATE")
                .await
                .expect("hold");
            let lost = move_onto(pool.clone(), which, act, "200ms").await;
            other.rollback().await.expect("release");
            let lost = lost.expect_err("an end is held");
            assert!(lost.is_lock_conflict(), "{which}: {lost}");
            assert_eq!(links_on(&pool, old).await, 2, "{which}");
        }
        let mut writer = pool.begin().await.expect("begin");
        EdgeRepository::lock_link_endpoints_shared(&mut writer, &[act.1])
            .await
            .expect("a writer's link lock");
        let lost = move_onto(pool.clone(), which, act, "200ms").await;
        writer.rollback().await.expect("release");
        let lost = lost.expect_err("the link lock is held");
        assert!(lost.is_lock_conflict(), "{which}: {lost}");
        assert_eq!(links_on(&pool, old).await, 2, "{which}");
        move_onto(pool.clone(), which, act, "0")
            .await
            .expect("the move goes through");
        assert_eq!(links_on(&pool, old).await, 0, "{which}");
    }
}

/// An act that retires and moves the links in one transaction waits for the lock on its
/// content before it holds a claim, as every writer of a claim takes the two. Mutation:
/// `supersede_conn` or `consolidate_conn` without `lock_claim_any_visibility`.
#[sqlx::test(migrations = "../../migrations")]
async fn one_transaction_waits_for_its_content_before_it_holds_a_claim(pool: PgPool) {
    let w = Writer::new(&pool).await;
    let mut wrong = Vec::new();
    for what in ["supersession", "consolidation"] {
        let (far, retired, second) = (
            w.claim(id(1)).await,
            w.claim(id(5)).await,
            w.claim(id(6)).await,
        );
        w.link(Uuid::new_v4(), far, retired).await;
        let next = format!("in place of {retired}");
        let mut writer = pool.begin().await.expect("begin");
        let hash = epigraph_crypto::ContentHasher::hash(next.as_bytes());
        ClaimRepository::lock_claim_any_visibility(&mut writer, hash.as_slice(), w.agent)
            .await
            .expect("a writer of the same content");
        let act = tokio::spawn(one_transaction(
            pool.clone(),
            what,
            [retired, second],
            next,
            w.actor(),
            w.agent,
        ));
        until_waiting(&pool, 1).await;
        let rows = [far, retired, second];
        if let Err(e) = hold(&mut writer, "claims", &rows, "FOR UPDATE NOWAIT").await {
            wrong.push(format!("{what}: {e}"));
        }
        writer.rollback().await.expect("release");
        act.await.expect("join").expect("the act goes through");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The one-transaction form that `what` names: the act and the move of the links.
async fn one_transaction(
    pool: PgPool,
    what: &'static str,
    sources: [Uuid; 2],
    next: String,
    actor: SupersedeActor,
    agent: Uuid,
) -> Result<(), DbError> {
    if what == "supersession" {
        let (old, truth) = (ClaimId::from_uuid(sources[0]), TruthValue::clamped(0.8));
        ClaimRepository::supersede(&pool, old, &next, truth, "wording", actor)
            .await
            .map(|_| ())
    } else {
        let mode = ConsolidateMode::Merge;
        ClaimRepository::consolidate(&pool, &sources, &next, 0.6, mode, "one", agent)
            .await
            .map(|_| ())
    }
}
