//! Retirements of claims that are linked with each other, at once: a supersession, a
//! merge into a canonical and a consolidation each move the links of what they retire,
//! so two of them meet on the same rows. Each takes the claims first and then the links
//! between claims, both in id order, and so waits for the other instead of being ended
//! as a deadlock's victim.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, ConsolidateMode, DbError, SupersedeActor, SupersedeTool};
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
    let source_is_free = hold(&mut merge, "claims", &[source], "FOR KEY SHARE NOWAIT").await;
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
        let (task_pool, agent, actor) = (pool.clone(), w.agent, w.actor());
        let act = tokio::spawn(async move {
            let next = format!("in place of {retired}");
            if what == "supersession" {
                let (old, truth) = (ClaimId::from_uuid(retired), TruthValue::clamped(0.8));
                ClaimRepository::supersede(&task_pool, old, &next, truth, "wording", actor)
                    .await
                    .map(|_| ())
            } else {
                let (sources, mode) = ([retired, second], ConsolidateMode::Merge);
                ClaimRepository::consolidate(&task_pool, &sources, &next, 0.6, mode, "one", agent)
                    .await
                    .map(|_| ())
            }
        });
        until_waiting(&pool, 1).await;
        if let Err(e) = hold(&mut merge, "claims", &[retired], "FOR KEY SHARE NOWAIT").await {
            wrong.push(format!("{what}: {e}"));
        }
        merge.rollback().await.expect("release");
        act.await.expect("join").expect("the act goes through");
        assert_eq!(links_on(&pool, retired).await, 0, "{what}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
