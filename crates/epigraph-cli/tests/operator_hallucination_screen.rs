//! `epigraph-operator hallucination-screen orphans` (backlog a784836c, check
//! 5), driven through the real binary against a `#[sqlx::test]` database
//! migrated 001 -> head, on a REAL `NOSUPERUSER` maintenance login.
//!
//! Pinned: exactly the current claims with BetP above 0.8 and no in-force
//! `corroborates` edge (either spelling, either direction) the VIEWER may
//! read are listed, in BetP-then-id order; a claim the viewer cannot read is
//! never listed, and an edge it cannot read does not corroborate for it; two
//! runs on an unchanged corpus on one run date are byte-identical, even after
//! a qualifying row's tuple moved; the run writes nothing.

mod viewer_fixture;

use sqlx::PgPool;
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
}

fn run_with(args: &[&str], dsn: &str) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("screen_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    (role.clone(), format!("{scheme}://{role}:probe-only@{host}"))
}

async fn drop_login(pool: &PgPool, role: &str) {
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(pool)
        .await
        .expect("drop role");
}

async fn betp(pool: &PgPool, claim: Uuid, value: f64) {
    sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
        .bind(claim)
        .bind(value)
        .execute(pool)
        .await
        .expect("set pignistic_prob");
}

async fn corroborates(pool: &PgPool, source: Uuid, target: Uuid, spelling: &str) -> Uuid {
    let id = fixture::seed_edge(pool, source, target).await;
    sqlx::query("UPDATE edges SET relationship = $2 WHERE id = $1")
        .bind(id)
        .bind(spelling)
        .execute(pool)
        .await
        .expect("relationship");
    id
}

/// The listed claim ids, in output order.
fn listed(stdout: &str) -> Vec<Uuid> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON document");
    v["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .map(|c| c["claim_id"].as_str().unwrap().parse().unwrap())
        .collect()
}

async fn write_counts(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                (SELECT count(*) FROM security_events)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn orphans_lists_exactly_the_uncorroborated_confident_claims_the_viewer_reads(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (viewer, mine) = fixture::seed_agent_with_group(&pool, "screen-viewer").await;
    let (stranger, theirs) = fixture::seed_agent_with_group(&pool, "screen-stranger").await;
    let filler = fixture::seed_public_claim(&pool, stranger, "screen filler").await;

    // Listed: confident, uncorroborated, readable.
    let lone_a = fixture::seed_public_claim(&pool, stranger, "screen lone a").await;
    let lone_b = fixture::seed_public_claim(&pool, stranger, "screen lone b").await;
    let top = fixture::seed_public_claim(&pool, stranger, "screen top").await;
    let own_group = fixture::seed_group_claim(&pool, viewer, mine, "screen own group").await;
    let retracted = fixture::seed_public_claim(&pool, stranger, "screen retracted").await;
    let hidden_edge = fixture::seed_public_claim(&pool, stranger, "screen hidden edge").await;
    // Not listed.
    let corroborated = fixture::seed_public_claim(&pool, stranger, "screen corroborated").await;
    let upper = fixture::seed_public_claim(&pool, stranger, "screen upper").await;
    let as_target = fixture::seed_public_claim(&pool, stranger, "screen as target").await;
    let low = fixture::seed_public_claim(&pool, stranger, "screen low").await;
    let at_threshold = fixture::seed_public_claim(&pool, stranger, "screen threshold").await;
    let private = fixture::seed_group_claim(&pool, stranger, theirs, "screen private").await;
    let nan = fixture::seed_public_claim(&pool, stranger, "screen nan").await;
    let retired = fixture::seed_public_claim(&pool, stranger, "screen retired").await;

    for (c, v) in [
        (lone_a, 0.9),
        (lone_b, 0.9),
        (top, 0.99),
        (own_group, 0.85),
        (retracted, 0.95),
        (hidden_edge, 0.93),
        (corroborated, 0.97),
        (upper, 0.96),
        (as_target, 0.94),
        (low, 0.5),
        (at_threshold, 0.8),
        (private, 0.99),
        (retired, 0.99),
    ] {
        betp(&pool, c, v).await;
    }
    betp(&pool, nan, f64::NAN).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .unwrap();
    corroborates(&pool, corroborated, filler, "corroborates").await;
    corroborates(&pool, upper, filler, "CORROBORATES").await;
    corroborates(&pool, filler, as_target, "corroborates").await;
    let gone = corroborates(&pool, retracted, filler, "corroborates").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1")
        .bind(gone)
        .execute(&pool)
        .await
        .unwrap();
    // An edge private to the stranger's group: it does not corroborate for
    // the viewer.
    let private_edge = corroborates(&pool, hidden_edge, filler, "corroborates").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(private_edge)
    .bind(theirs)
    .execute(&pool)
    .await
    .unwrap();

    let v = viewer.to_string();
    let args = [
        "hallucination-screen",
        "orphans",
        "--viewer",
        v.as_str(),
        "--run-date",
        "2026-01-05",
    ];
    let before = write_counts(&pool).await;
    let first = run_with(&args, &dsn);
    assert_eq!(first.code, 0, "{}", first.show());
    let (lo, hi) = if lone_a < lone_b {
        (lone_a, lone_b)
    } else {
        (lone_b, lone_a)
    };
    assert_eq!(
        listed(&first.stdout),
        vec![top, retracted, hidden_edge, lo, hi, own_group],
        "BetP descending, then id:\n{}",
        first.show()
    );
    let doc: serde_json::Value = serde_json::from_str(first.stdout.trim()).unwrap();
    assert_eq!(doc["run_date"], "2026-01-05");
    assert_eq!(doc["check"], "orphans");
    assert_eq!(doc["count"], 6);
    assert_eq!(doc["viewer"], v.as_str());

    // Move a qualifying row's tuple (an unrelated column), then run again:
    // byte-identical output.
    sqlx::query("UPDATE claims SET updated_at = now() + interval '1 hour' WHERE id = ANY($1)")
        .bind(vec![top, lo])
        .execute(&pool)
        .await
        .unwrap();
    let second = run_with(&args, &dsn);
    assert_eq!(second.code, 0, "{}", second.show());
    assert_eq!(first.stdout, second.stdout, "two runs are byte-identical");
    assert_eq!(
        write_counts(&pool).await,
        before,
        "the screen writes nothing"
    );

    // The stranger's viewer reads its own private claim, and its private
    // edge corroborates for it.
    let s = stranger.to_string();
    let theirs_run = run_with(
        &[
            "hallucination-screen",
            "orphans",
            "--viewer",
            &s,
            "--run-date",
            "2026-01-05",
        ],
        &dsn,
    );
    assert_eq!(theirs_run.code, 0, "{}", theirs_run.show());
    let got = listed(&theirs_run.stdout);
    assert!(got.contains(&private), "{}", theirs_run.show());
    assert!(!got.contains(&hidden_edge), "{}", theirs_run.show());
    assert!(!got.contains(&own_group), "{}", theirs_run.show());

    drop_login(&pool, &login).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_viewer_is_refused(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let nobody = Uuid::new_v4().to_string();
    let run = run_with(
        &["hallucination-screen", "orphans", "--viewer", &nobody],
        &dsn,
    );
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(run.stdout.is_empty(), "{}", run.show());
    drop_login(&pool, &login).await;
}
