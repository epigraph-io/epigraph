//! `epigraph-operator retirement-drift` (backlog de65d02f), through the real
//! binary on a REAL `NOSUPERUSER` maintenance login against a `#[sqlx::test]`
//! database migrated 001 -> head.
//!
//! Every act that retires a claim is run for real first: the check must find
//! no drift in what they write. Then one record is broken in each way the
//! check knows, and it must name exactly those.

mod viewer_fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{
    ClaimRepository, ConsolidateMode, DuplicateProvenance, SupersedeActor, SupersedeTool,
};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

/// `(exit code, stdout lines, stderr)`.
fn drift(args: &[&str], dsn: &str) -> (i32, Vec<String>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_epigraph-operator"))
        .arg("retirement-drift")
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(ToString::to_string)
            .collect(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn maintenance_login(pool: &PgPool) -> String {
    let url = fixture::database_url_for(pool).await;
    let role = format!("retdrift_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    format!("{scheme}://{role}:probe-only@{host}")
}

/// Rows the verb reads, as text.
async fn image(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT to_jsonb(c)::text FROM claims c \
         UNION ALL SELECT to_jsonb(e)::text FROM edges e \
         UNION ALL SELECT to_jsonb(s)::text FROM security_events s ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("image")
}

struct World {
    agent: Uuid,
    group: Uuid,
    n: u32,
}

impl World {
    async fn claim(&mut self, pool: &PgPool) -> Uuid {
        self.n += 1;
        let text = format!("retdrift: claim {}", self.n);
        fixture::seed_group_claim(pool, self.agent, self.group, &text).await
    }

    /// The real supersede act on a new claim: `(predecessor, successor)`.
    async fn superseded(&mut self, pool: &PgPool) -> (Uuid, Uuid) {
        let old = self.claim(pool).await;
        let mut tx = pool.begin().await.expect("begin");
        let (new, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            &format!("retdrift: {old} again"),
            TruthValue::new(0.6).expect("truth"),
            "retdrift",
            SupersedeActor::new(self.agent, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("supersede");
        tx.commit().await.expect("commit");
        (old, new)
    }

    /// The real duplicate mark of a new claim: `(duplicate, canonical)`.
    async fn marked(&mut self, pool: &PgPool) -> (Uuid, Uuid) {
        let (dup, canonical) = (self.claim(pool).await, self.claim(pool).await);
        let provenance =
            DuplicateProvenance::new("mark_duplicate", DuplicateProvenance::RULE_CALLER_ASSERTED)
                .marked_by(Some(self.agent));
        let mut conn = pool.acquire().await.expect("acquire");
        ClaimRepository::mark_duplicate_act_attributed_conn(
            &mut conn,
            None,
            ClaimId::from_uuid(dup),
            ClaimId::from_uuid(canonical),
            &provenance,
        )
        .await
        .expect("mark");
        (dup, canonical)
    }

    /// The real merge of two new claims: `(source, merged)`.
    async fn merged(&mut self, pool: &PgPool) -> (Uuid, Uuid) {
        let (a, b) = (self.claim(pool).await, self.claim(pool).await);
        let mut conn = pool.acquire().await.expect("acquire");
        let r = ClaimRepository::consolidate_act_conn(
            &mut conn,
            None,
            &[a, b],
            &format!("retdrift: {a} and {b}"),
            0.7,
            ConsolidateMode::Merge,
            "retdrift",
            self.agent,
        )
        .await
        .expect("merge");
        (a, r.merged_id)
    }

    /// The real retraction act of a new claim, stamped as its author.
    async fn retracted(&mut self, pool: &PgPool) -> (Uuid, Uuid) {
        let (x, y) = (self.claim(pool).await, self.claim(pool).await);
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
            .bind(self.agent.to_string())
            .execute(&mut *tx)
            .await
            .expect("stamp");
        ClaimRepository::retract_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(x),
            ClaimId::from_uuid(y),
            "retract_claim",
            "retdrift",
        )
        .await
        .expect("retract");
        tx.commit().await.expect("commit");
        (x, y)
    }

    /// The real withdrawal of a new claim.
    async fn withdrawn(&mut self, pool: &PgPool) -> Uuid {
        let c = self.claim(pool).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let n = ClaimRepository::deprecate_claim_if_current_by(
            &mut *conn,
            ClaimId::from_uuid(c),
            Some(self.agent),
        )
        .await
        .expect("withdraw");
        assert_eq!(n, 1);
        c
    }

    /// The real `evolve_step` supersession of a new claim.
    async fn evolved(&mut self, pool: &PgPool) -> (Uuid, Uuid) {
        let parent = self.claim(pool).await;
        let mut tx = pool.begin().await.expect("begin");
        let s = ClaimRepository::evolve_step_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(parent),
            &format!("retdrift: {parent} evolved"),
            "supersedes",
            Some("retdrift"),
            2,
            self.agent,
        )
        .await
        .expect("evolve");
        tx.commit().await.expect("commit");
        (parent, s.new_claim_id)
    }

    /// A claim an edge says another replaced, typed as the backfill types it.
    async fn replaced(&mut self, pool: &PgPool) -> (Uuid, Uuid) {
        let (old, new) = (self.claim(pool).await, self.claim(pool).await);
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'SUPERSEDES')",
        )
        .bind(new)
        .bind(old)
        .execute(pool)
        .await
        .expect("edge");
        change(
            pool,
            old,
            &format!(
                "is_current = false, retired_kind = 'replaced', retired_into = '{new}', \
                 retired_provenance = 'backfilled'"
            ),
        )
        .await;
        (old, new)
    }
}

/// `UPDATE claims SET <set> WHERE id = claim`, on the superuser connection.
async fn change(pool: &PgPool, claim: Uuid, set: &str) {
    let n = sqlx::query(&format!("UPDATE claims SET {set} WHERE id = $1"))
        .bind(claim)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{set}: {e}"))
        .rows_affected();
    assert_eq!(n, 1, "{set}");
}

/// Close the in-force edges `relationship` (any case) from `source` to `target`.
async fn close(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) {
    let n = sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 minute' \
          WHERE source_id = $1 AND target_id = $2 AND lower(relationship) = $3",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("close")
    .rows_affected();
    assert_eq!(n, 1, "{relationship}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn what_the_acts_write_agrees_and_each_break_is_named(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "retdrift").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "retdrift-other").await;
    let mut w = World { agent, group, n: 0 };
    let dsn = maintenance_login(&pool).await;

    // What each act writes, and the shapes the check must not report.
    let mut live = Vec::new();
    for _ in 0..2 {
        live.push(w.superseded(&pool).await.0);
        live.push(w.evolved(&pool).await.0);
        live.push(w.marked(&pool).await.0);
        live.push(w.merged(&pool).await.0);
        live.push(w.retracted(&pool).await.0);
        live.push(w.withdrawn(&pool).await);
    }
    for c in &live {
        let (cause, provenance): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT retired_cause, retired_provenance FROM claims WHERE id = $1")
                .bind(c)
                .fetch_one(&pool)
                .await
                .expect("record");
        assert_eq!(cause, None, "an act that asks for no cause records none");
        assert_eq!(provenance.as_deref(), Some("live"));
    }
    w.replaced(&pool).await;
    // A backfilled mark older than its edge; a successor merged since; an
    // untyped retirement.
    let (dup, canonical) = w.marked(&pool).await;
    close(&pool, dup, canonical, "same_as").await;
    change(&pool, dup, "retired_provenance = 'backfilled'").await;
    let (_, successor) = w.superseded(&pool).await;
    let into = w.claim(&pool).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supersedes')",
    )
    .bind(into)
    .bind(successor)
    .execute(&pool)
    .await
    .expect("the merge's edge");
    change(
        &pool,
        successor,
        &format!(
            "is_current = false, supersedes = '{into}', retired_kind = 'merge', \
             retired_into = '{into}'"
        ),
    )
    .await;
    let untyped = w.claim(&pool).await;
    change(&pool, untyped, "is_current = false").await;

    let before = image(&pool).await;
    let (code, out, err) = drift(&[], &dsn);
    assert_eq!(code, 0, "{out:?}\n{err}");
    let typed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claims WHERE retired_kind IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("typed");
    assert!(typed >= 17, "CALIBRATION: {typed}");
    assert_eq!(
        out,
        [format!(
            "RETIREMENT-DRIFT 0 pointer=0 edge=0 actor=0 typed={typed} untyped=1 \
             (read-only; nothing was changed)"
        )]
    );
    assert_eq!(image(&pool).await, before, "the check wrote something");

    // One break of each kind of record, in each way.
    let elsewhere = w.claim(&pool).await;
    let moved = format!("retired_into = '{elsewhere}'");
    let by_other = format!("retired_by = '{other}'");
    let mut want: BTreeSet<(Uuid, &str)> = BTreeSet::new();
    // The pointer names another claim: the edge is missed with it.
    let (rev, _) = w.superseded(&pool).await;
    let (dup, _) = w.marked(&pool).await;
    let (src, _) = w.merged(&pool).await;
    for c in [rev, dup, src] {
        change(&pool, c, &moved).await;
        want.insert((c, "pointer, edge"));
    }
    // Backfilled, so only its pointer is asked for.
    let (rev, _) = w.superseded(&pool).await;
    change(
        &pool,
        rev,
        &format!("{moved}, retired_provenance = 'backfilled'"),
    )
    .await;
    want.insert((rev, "pointer"));
    let gone = w.withdrawn(&pool).await;
    change(&pool, gone, &moved).await;
    want.insert((gone, "pointer"));
    // The edge has ended.
    let (rev, new) = w.superseded(&pool).await;
    close(&pool, new, rev, "supersedes").await;
    let (src, merged) = w.merged(&pool).await;
    close(&pool, merged, src, "supersedes").await;
    let (dup, canonical) = w.marked(&pool).await;
    close(&pool, dup, canonical, "same_as").await;
    let (old, new) = w.replaced(&pool).await;
    close(&pool, new, old, "supersedes").await;
    let (ret, y) = w.retracted(&pool).await;
    close(&pool, ret, y, "retracted_by").await;
    for c in [rev, src, dup, old, ret] {
        want.insert((c, "edge"));
    }
    // The record names another retirer than the act's edge.
    let (rev, _) = w.superseded(&pool).await;
    let (ret, _) = w.retracted(&pool).await;
    for c in [rev, ret] {
        change(&pool, c, &by_other).await;
        want.insert((c, "actor"));
    }

    let before = image(&pool).await;
    let (code, out, err) = drift(&[], &dsn);
    assert_eq!(code, 3, "{out:?}\n{err}");
    let (total, lines) = out.split_last().expect("output");
    let got: BTreeSet<(Uuid, &str)> = lines
        .iter()
        .map(|l| {
            let id = l.split(' ').nth(1).expect("id").parse().expect("uuid");
            let how = l.split("differs=[").nth(1).expect("how");
            (id, how.trim_end_matches(']'))
        })
        .collect();
    assert_eq!(got, want);
    assert_eq!(lines.len(), want.len());
    assert!(
        total.starts_with("RETIREMENT-DRIFT 12 pointer=5 edge=8 actor=2 "),
        "{total}"
    );
    assert_eq!(image(&pool).await, before, "the check wrote something");

    // The list is capped, the counts are not.
    let (code, out, _) = drift(&["--limit", "1"], &dsn);
    assert_eq!((code, out.len()), (3, 2), "{out:?}");
    assert_eq!(&out[1], total);
}

/// A session row security filters is refused: a 0 over the claims it reads
/// would say nothing of the rest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_filtered_session_is_refused(pool: PgPool) {
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query("SET SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *conn)
        .await
        .expect("a filtered role");
    let r = epigraph_cli::operator::retirement_drift::check(&mut conn).await;
    sqlx::query("RESET SESSION AUTHORIZATION")
        .execute(&mut *conn)
        .await
        .expect("reset");
    let e = r.expect_err("a filtered session").to_string();
    assert!(e.contains("does not read every claim"), "{e}");
}
