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

/// An unmarked, in-force edge written by hand.
async fn link(pool: &PgPool, source_type: &str, source: Uuid, target: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, 'claim', $4)",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("{relationship}: {e}"));
}

/// The checked claims, by the library call: `(drift, no_edge)`.
async fn checked(pool: &PgPool) -> (Vec<String>, BTreeSet<Uuid>) {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = epigraph_cli::operator::retirement_drift::check(&mut conn)
        .await
        .expect("check");
    (
        r.rows.iter().map(ToString::to_string).collect(),
        r.no_edge.iter().map(|x| x.claim_id).collect(),
    )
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
            "RETIREMENT-DRIFT 0 pointer=0 edge=0 actor=0 typed={typed} untyped=1 no_edge=0 \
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
    // A plain `same_as` edge between the pair is not the mark's.
    let (dup, canonical) = w.marked(&pool).await;
    close(&pool, dup, canonical, "same_as").await;
    link(&pool, "claim", dup, canonical, "same_as").await;
    want.insert((dup, "edge"));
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
        total.starts_with("RETIREMENT-DRIFT 13 pointer=5 edge=9 actor=2 "),
        "{total}"
    );
    assert_eq!(image(&pool).await, before, "the check wrote something");

    // The list is capped, the counts are not.
    let (code, out, _) = drift(&["--limit", "1"], &dsn);
    assert_eq!((code, out.len()), (3, 2), "{out:?}");
    assert_eq!(&out[1], total);
}

/// Give `agent`'s `AUTHORED` edge to `claim` the supersede act's marker, under
/// the setting that act declares (migration 399 refuses it otherwise).
async fn mark(pool: &PgPool, agent: Uuid, claim: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.supersede_act_edge', 'on', true)")
        .execute(&mut *tx)
        .await
        .expect("declare the act edge");
    let n = sqlx::query(
        "UPDATE edges SET properties = properties || $3 \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'AUTHORED'",
    )
    .bind(agent)
    .bind(claim)
    .bind(serde_json::json!({ "supersede_act": "supersede_claim" }))
    .execute(&mut *tx)
    .await
    .expect("mark the act edge")
    .rows_affected();
    assert_eq!(n, 1, "one edge marked");
    tx.commit().await.expect("commit");
}

/// The retirer is compared with the act's own `AUTHORED` edges, and one that
/// names it is enough.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_acts_own_edges_name_the_retirer(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "retdrift-actor").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "retdrift-actor-2").await;
    let mut w = World { agent, group, n: 0 };
    let unmark = "UPDATE edges SET properties = properties - 'supersede_act' \
                   WHERE source_id = $1 AND target_id = $2 AND relationship = 'AUTHORED' \
                     AND properties ? 'supersede_act'";

    // Two act edges, of which one names the retirer.
    let (_, new) = w.superseded(&pool).await;
    link(&pool, "agent", other, new, "AUTHORED").await;
    mark(&pool, other, new).await;
    // An author who is not the retirer, and no act edge: nothing to compare.
    let (old, new) = w.superseded(&pool).await;
    let n = sqlx::query(unmark)
        .bind(agent)
        .bind(new)
        .execute(&pool)
        .await
        .expect("an edge that is no act's")
        .rows_affected();
    assert_eq!(n, 1);
    change(&pool, old, &format!("retired_by = '{other}'")).await;
    assert_eq!(checked(&pool).await, (vec![], BTreeSet::new()));

    // CALIBRATION: with the marker back, the same record is drift.
    mark(&pool, agent, new).await;
    let (rows, _) = checked(&pool).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].contains(&old.to_string()) && rows[0].ends_with("differs=[actor]"));
}

/// A record that says no provenance and has no edge may be one that
/// `type-retirements` typed from a pointer before migration 489: it is listed
/// apart, exit 0. The kinds that always had their edge are still drift, and
/// so is a pointer that disagrees.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_of_unsaid_provenance_with_no_edge_is_listed_apart(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "retdrift-old").await;
    let mut w = World { agent, group, n: 0 };
    let dsn = maintenance_login(&pool).await;
    let mut want = BTreeSet::new();
    // Pointer only, as an older build typed them.
    for (kind, old, new) in [
        ("revision", w.claim(&pool).await, w.claim(&pool).await),
        ("merge", w.claim(&pool).await, w.claim(&pool).await),
        ("identity", w.claim(&pool).await, w.claim(&pool).await),
    ] {
        change(&pool, old, "is_current = false").await;
        let (from, to) = if kind == "revision" {
            (new, old)
        } else {
            (old, new)
        };
        change(&pool, from, &format!("supersedes = '{to}'")).await;
        change(
            &pool,
            old,
            &format!("retired_kind = '{kind}', retired_into = '{new}'"),
        )
        .await;
        want.insert(old);
    }
    // One of that time with its edge.
    let (old, _) = w.superseded(&pool).await;
    change(&pool, old, "retired_provenance = NULL").await;
    let (code, out, err) = drift(&[], &dsn);
    assert_eq!(code, 0, "{out:?}\n{err}");
    let (total, lines) = out.split_last().expect("output");
    assert_eq!(
        total,
        "RETIREMENT-DRIFT 0 pointer=0 edge=0 actor=0 typed=4 untyped=0 no_edge=3 \
         (read-only; nothing was changed)"
    );
    let listed: BTreeSet<Uuid> = lines
        .iter()
        .map(|l| {
            assert!(
                l.starts_with("NO-EDGE ") && l.ends_with(" provenance=none"),
                "{l}"
            );
            l.split(' ').nth(1).expect("id").parse().expect("uuid")
        })
        .collect();
    assert_eq!(listed, want);
    let (code, out, _) = drift(&["--limit", "1"], &dsn);
    assert_eq!((code, out.len()), (0, 2), "{out:?}");

    // `type-retirements` types `replaced` from its edge and no retraction.
    let (old, new) = w.replaced(&pool).await;
    close(&pool, new, old, "supersedes").await;
    let (ret, y) = w.retracted(&pool).await;
    close(&pool, ret, y, "retracted_by").await;
    for c in [old, ret] {
        change(&pool, c, "retired_provenance = NULL").await;
    }
    let first = *want.first().expect("one");
    let elsewhere = w.claim(&pool).await;
    change(&pool, first, &format!("retired_into = '{elsewhere}'")).await;
    let (code, out, _) = drift(&[], &dsn);
    assert_eq!(code, 3, "{out:?}");
    for (c, how) in [(old, "edge"), (ret, "edge"), (first, "pointer")] {
        assert!(
            out.iter().any(|l| l.starts_with(&format!("DRIFT {c} "))
                && l.ends_with(&format!("differs=[{how}]"))),
            "{c} {how}: {out:?}"
        );
    }
    assert!(
        out.last()
            .is_some_and(|t| t.starts_with("RETIREMENT-DRIFT 3 ") && t.contains(" no_edge=3 ")),
        "{out:?}"
    );
}

/// The claim a retraction names can itself be superseded, merged or marked a
/// duplicate. Its cascade moves the `retracted_by` edge on and the record keeps
/// naming the claim the retraction was made against: no edge is left between
/// the two, and that is not drift.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retraction_whose_edge_moved_on_is_not_drift(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "retdrift-moved").await;
    let mut w = World { agent, group, n: 0 };
    let mut pairs = Vec::new();
    let mut conn = pool.acquire().await.expect("acquire");

    let (x, y) = w.retracted(&pool).await;
    let mut tx = pool.begin().await.expect("begin");
    let (z, _) = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(y),
        "retdrift: the retracting claim again",
        TruthValue::new(0.6).expect("truth"),
        "retdrift",
        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    tx.commit().await.expect("commit");
    ClaimRepository::migrate_superseded_edges_conn(&mut conn, y, z)
        .await
        .expect("the cascade");
    pairs.push((x, y, z));

    let (x, y) = w.retracted(&pool).await;
    let z = w.claim(&pool).await;
    let provenance =
        DuplicateProvenance::new("mark_duplicate", DuplicateProvenance::RULE_CALLER_ASSERTED)
            .marked_by(Some(agent));
    ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(y),
        ClaimId::from_uuid(z),
        &provenance,
    )
    .await
    .expect("mark");
    pairs.push((x, y, z));

    for (x, y, z) in pairs {
        let into: Option<Uuid> =
            sqlx::query_scalar("SELECT retired_into FROM claims WHERE id = $1")
                .bind(x)
                .fetch_one(&pool)
                .await
                .expect("record");
        assert_eq!(into, Some(y));
        let targets: Vec<Uuid> = sqlx::query_scalar(
            "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'retracted_by'",
        )
        .bind(x)
        .fetch_all(&pool)
        .await
        .expect("edges");
        assert_eq!(targets, [z], "CALIBRATION: the edge moved on");
    }
    assert_eq!(checked(&pool).await, (vec![], BTreeSet::new()));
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
