//! `epigraph-operator reconcile-hash-agent-duplicates` (backlog 5ff7a0c9),
//! driven through the real binary on the maintenance DSN against a
//! `#[sqlx::test]` database migrated 001 -> head, and the pair guard it
//! collapses under (`dedup_sweep::collapse_pair_act_guarded`).
//!
//! # The fixture (one agent; every group shares one text)
//!
//! * `plain`: three public claims; the oldest survives, two collapse;
//! * `cross`: a public and a group claim (held: cross_group);
//! * `two_successors`: two members each supersede a retired claim (held);
//! * `one_successor`: the member that supersedes a claim survives, though it
//!   is the younger.

mod viewer_fixture;

use epigraph_core::ClaimId;
use epigraph_db::ClaimRepository;
use epigraph_service::dedup_sweep::{
    collapse_pair, collapse_pair_act_guarded, ActOutcome, CollapseSpec, PairGuard,
};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }

    fn line(&self, prefix: &str) -> String {
        self.stdout
            .lines()
            .find(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("no line {prefix:?}:\n{}", self.show()))
            .to_string()
    }
}

async fn run_op(pool: &PgPool, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-rhad-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// A public claim by `agent` created `hours_ago`.
async fn claim(pool: &PgPool, agent: Uuid, text: &str, hours_ago: i32) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, text).await;
    sqlx::query("UPDATE claims SET created_at = now() - make_interval(hours => $2) WHERE id = $1")
        .bind(id)
        .bind(hours_ago)
        .execute(pool)
        .await
        .expect("created_at");
    id
}

/// Make `claim` supersede a fresh retired claim.
async fn make_successor(pool: &PgPool, agent: Uuid, claim_id: Uuid) {
    let old = fixture::seed_public_claim(pool, agent, &format!("old of {claim_id}")).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(old)
        .execute(pool)
        .await
        .expect("retire old");
    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
        .bind(claim_id)
        .bind(old)
        .execute(pool)
        .await
        .expect("successor");
}

struct Fx {
    agent: Uuid,
    plain: [Uuid; 3],
    cross: [Uuid; 2],
    two_successors: [Uuid; 3],
    one_successor: [Uuid; 2],
}

async fn seed(pool: &PgPool) -> Fx {
    let (agent, group) = fixture::seed_agent_with_group(pool, "hash-agent-dups").await;
    let plain = [
        claim(pool, agent, "plain", 30).await,
        claim(pool, agent, "plain", 20).await,
        claim(pool, agent, "plain", 10).await,
    ];
    let cross_group = fixture::seed_group_claim(pool, agent, group, "cross").await;
    let cross = [claim(pool, agent, "cross", 29).await, cross_group];
    let two_successors = [
        claim(pool, agent, "two", 28).await,
        claim(pool, agent, "two", 18).await,
        claim(pool, agent, "two", 8).await,
    ];
    make_successor(pool, agent, two_successors[1]).await;
    make_successor(pool, agent, two_successors[2]).await;
    let one_successor = [
        claim(pool, agent, "one", 27).await,
        claim(pool, agent, "one", 17).await,
    ];
    make_successor(pool, agent, one_successor[1]).await;
    // The same text by ANOTHER agent is no group of `agent`'s.
    let (other, _) = fixture::seed_agent_with_group(pool, "hash-agent-other").await;
    claim(pool, other, "plain", 5).await;
    Fx {
        agent,
        plain,
        cross,
        two_successors,
        one_successor,
    }
}

async fn state(pool: &PgPool, id: Uuid) -> (bool, Option<Uuid>) {
    let (c, s): (Option<bool>, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("state");
    (c.unwrap_or(true), s)
}

/// Dry run, a refused count, the apply, and the re-run after an un-mark.
#[sqlx::test(migrations = "../../migrations")]
async fn the_groups_collapse_into_their_survivor_and_an_unmark_sticks(pool: PgPool) {
    let fx = seed(&pool).await;
    let r = run_op(
        &pool,
        &["reconcile-hash-agent-duplicates", "--hold-cross-group"],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.line("GROUPS:").starts_with("GROUPS: 4 "), "{}", r.show());
    assert!(r.line("GROUPS:").ends_with("excess rows 6"), "{}", r.show());
    assert_eq!(
        r.line("HELD cross_group"),
        "HELD cross_group: 1 group(s), 1 excess row(s)"
    );
    assert_eq!(
        r.line("HELD successors"),
        "HELD successors: 1 group(s), 2 excess row(s)"
    );
    assert_eq!(r.line("to_collapse"), "to_collapse 3");
    let [a, b, c] = fx.plain;
    assert_eq!(
        r.line(&format!("SAMPLE survivor {a}")),
        format!("SAMPLE survivor {a} <- {b}, {c}")
    );
    assert!(state(&pool, b).await.0, "a dry run wrote");

    let agent = fx.agent.to_string();
    let wrong = scratch("wrong.jsonl");
    let r = run_op(
        &pool,
        &[
            "reconcile-hash-agent-duplicates",
            "--apply",
            "--acting-agent",
            &agent,
            "--confirm-count",
            "2",
            "--manifest-out",
            p(&wrong),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(state(&pool, b).await.0, "a refused apply wrote");

    let manifest = scratch("apply.jsonl");
    let r = run_op(
        &pool,
        &[
            "reconcile-hash-agent-duplicates",
            "--apply",
            "--acting-agent",
            &agent,
            "--confirm-count",
            "3",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("APPLIED: collapsed 3 pair(s)"),
        "{}",
        r.show()
    );
    assert_eq!(state(&pool, a).await, (true, None));
    assert_eq!(state(&pool, b).await, (false, Some(a)));
    assert_eq!(state(&pool, c).await, (false, Some(a)));
    let [o_old, o_succ] = fx.one_successor;
    assert_eq!(state(&pool, o_old).await, (false, Some(o_succ)));
    assert!(state(&pool, o_succ).await.0);
    for id in fx.cross.iter().chain(&fx.two_successors) {
        assert!(state(&pool, *id).await.0, "{id} is held, yet was collapsed");
    }
    let tool: Option<String> = sqlx::query_scalar(
        "SELECT properties->'dedup'->>'tool' FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'same_as' \
            AND valid_to IS NULL",
    )
    .bind(b)
    .bind(a)
    .fetch_optional(&pool)
    .await
    .expect("identity edge");
    assert_eq!(tool.as_deref(), Some("reconcile-hash-agent-duplicates"));
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'claim.hash_agent_duplicates_reconciled' AND agent_id = $1",
    )
    .bind(fx.agent)
    .fetch_one(&pool)
    .await
    .expect("audit rows");
    assert_eq!(audited, 1);

    // Un-mark one collapse: the pair is held from now on.
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    ClaimRepository::unmark_duplicate_act_conn(&mut conn, &viewer, ClaimId::from_uuid(c))
        .await
        .expect("un-mark");
    drop(conn);
    let r = run_op(&pool, &["reconcile-hash-agent-duplicates"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(
        r.line("HELD unmarked"),
        "HELD unmarked: 1 pair(s)",
        "{}",
        r.show()
    );
    assert_eq!(r.line("to_collapse"), "to_collapse 0", "{}", r.show());
}

/// The guard, re-checked inside the act's transaction, skips a pair that is
/// not (or no longer) collapsible, and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_pair_guard_skips_a_changed_pair_and_writes_nothing(pool: PgPool) {
    let fx = seed(&pool).await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "guard-other").await;
    let foreign = claim(&pool, other, "plain", 1).await;
    // Alike in everything but the owner group.
    let (_, other_group) = fixture::seed_agent_with_group(&pool, "guard-owner").await;
    let owner_only = [
        claim(&pool, fx.agent, "owner only", 7).await,
        claim(&pool, fx.agent, "owner only", 6).await,
    ];
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(owner_only[1])
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("move one to the other group");
    let mut conn = pool.acquire().await.expect("conn");
    let guard = Some(PairGuard {
        same_agent: true,
        ..PairGuard::default()
    });
    let cases = [
        (fx.cross[0], fx.cross[1], "different owner groups"),
        (owner_only[1], owner_only[0], "different owner groups"),
        (foreign, fx.plain[0], "same agent"),
        (fx.two_successors[1], fx.two_successors[0], "supersedes"),
    ];
    for (dup, survivor, why) in cases {
        let got = collapse_pair_act_guarded(
            &mut conn,
            fx.agent,
            dup,
            survivor,
            &CollapseSpec::SWEEP,
            guard,
        )
        .await
        .expect("guarded act");
        match got {
            ActOutcome::Skipped(reason) => assert!(reason.contains(why), "{why}: {reason}"),
            ActOutcome::Acted(..) => panic!("{why}: the guard let the pair through"),
        }
        assert!(
            state(&pool, dup).await.0,
            "{why}: the duplicate was retired"
        );
    }
    // A pair retired since the census is skipped too.
    let [a, b, _] = fx.plain;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .expect("retire survivor");
    let got = collapse_pair_act_guarded(&mut conn, fx.agent, b, a, &CollapseSpec::SWEEP, guard)
        .await
        .expect("guarded act");
    assert!(
        matches!(got, ActOutcome::Skipped(ref r) if r.contains("no longer current")),
        "{got:?}"
    );
    let deferred: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.deferred'",
    )
    .fetch_one(&pool)
    .await
    .expect("deferrals");
    assert_eq!(deferred, 0, "a skipped pair recorded a deferral");
}

/// The two guard branches a census cannot settle for a pair it listed: the
/// pair's text no longer hashes the same, and an un-mark that ruled the pair
/// distinct after the census read it. Each is skipped inside the act's
/// transaction, and nothing is retired.
#[sqlx::test(migrations = "../../migrations")]
async fn the_pair_guard_holds_a_changed_hash_and_an_unmarked_pair(pool: PgPool) {
    let fx = seed(&pool).await;
    let guard = Some(PairGuard {
        same_agent: true,
        ..PairGuard::default()
    });
    let [a, b, _] = fx.plain;
    let mut conn = pool.acquire().await.expect("conn");

    // Same agent, same owner group and visibility, both current: only the
    // content hash differs.
    let other_text = claim(&pool, fx.agent, "not plain", 2).await;
    let got = collapse_pair_act_guarded(
        &mut conn,
        fx.agent,
        other_text,
        a,
        &CollapseSpec::SWEEP,
        guard,
    )
    .await
    .expect("guarded act");
    assert!(
        matches!(got, ActOutcome::Skipped(ref r) if r.contains("same content hash")),
        "{got:?}"
    );
    assert!(
        state(&pool, other_text).await.0,
        "a changed-hash pair was retired"
    );

    // Collapse b into a (act and cascade), then un-mark it: the pair is
    // ruled distinct, and a later guarded act on it must not undo that.
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let done = collapse_pair(
        &mut conn,
        &viewer,
        fx.agent,
        b,
        a,
        &CollapseSpec::SWEEP,
        guard,
    )
    .await;
    assert!(done.acted, "the first collapse: {done:?}");
    assert_eq!(state(&pool, b).await, (false, Some(a)));
    ClaimRepository::unmark_duplicate_act_conn(&mut conn, &viewer, ClaimId::from_uuid(b))
        .await
        .expect("un-mark");
    assert!(
        state(&pool, b).await.0,
        "the un-mark restored the duplicate"
    );
    let got = collapse_pair_act_guarded(&mut conn, fx.agent, b, a, &CollapseSpec::SWEEP, guard)
        .await
        .expect("guarded act");
    assert!(
        matches!(got, ActOutcome::Skipped(ref r) if r.contains("un-mark ruled")),
        "{got:?}"
    );
    assert!(
        state(&pool, b).await.0,
        "an un-marked pair was collapsed again"
    );
}
