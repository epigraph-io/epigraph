//! `backfill_factors --phase evidence|edges` pages by claim, wires a claim
//! whole or not at all, and reports a failure in its exit code.
//!
//! Both phases select only claims with no BBA, so one stored BBA takes the
//! whole claim out of the selection. A page that ended inside a claim, or one
//! failed row, therefore left the claim's other rows unselected for good, and
//! `--offset` counted rows of a selection that had shrunk since the last page.
//!
//! Every case runs the real binary. Claim ids are fixed (`1`, `2`, ...), so
//! the page order is known.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

/// Serve a default-modes `/health` forever; returns the base URL.
fn health() -> String {
    let body = serde_json::json!({
        "status": "healthy",
        "version": "0.0.0-fixture",
        "timestamp": "2026-01-01T00:00:00Z",
        "belief_modes": {
            "atom_fold": "legacy",
            "compound_belief": "legacy",
            "compound_write_guard": "warn",
            "contradict_compound_guard": "warn",
            "compound_source_edges": "frozen",
            "atom_cache_mode": "display",
            "inference": "off",
            "bp_apply": "off",
        },
    })
    .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the fixture");
    let addr = listener.local_addr().expect("fixture address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    format!("http://{addr}")
}

struct Run {
    code: Option<i32>,
    stdout: String,
    all: String,
}

async fn backfill(pool: &PgPool, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_backfill_factors"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", fixture::database_url_for(pool).await)
        .env("EPIGRAPH_API_URL", health())
        .current_dir(std::env::temp_dir())
        .args(args)
        .output()
        .expect("run backfill_factors");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let all = format!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    Run {
        code: out.status.code(),
        stdout,
        all,
    }
}

/// A current claim with id `n` and, when given, a cached interval.
async fn claim(pool: &PgPool, agent: Uuid, n: u128, interval: Option<(f64, f64)>) -> Uuid {
    let (bel, pl) = interval.unzip();
    let id = Uuid::from_u128(n);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, belief, \
                             plausibility) \
         VALUES ($1, 'paging ' || $1::text, sha256($1::text::bytea), 0.5, $2, $3, $4)",
    )
    .bind(id)
    .bind(agent)
    .bind(bel)
    .bind(pl)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// A signed, typed evidence row the evidence phase selects, unless
/// `extraction_target` is a chapter path.
async fn evidence(pool: &PgPool, agent: Uuid, claim: Uuid, target: Option<&str>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content, signature, \
                               signer_id, properties) \
         VALUES ($1, 'observation', sha256(gen_random_uuid()::text::bytea), 'measured', \
                 sha512(gen_random_uuid()::text::bytea), $2, \
                 jsonb_strip_nulls(jsonb_build_object('type', 'measurement', \
                                                      'extraction_target', $3::text))) \
         RETURNING id",
    )
    .bind(claim)
    .bind(agent)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("seed evidence")
}

async fn supports(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

async fn bbas(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count BBAs")
}

/// Refuse writes on `table` (`event`) for rows matching `when`, until
/// [`allow`].
async fn refuse(pool: &PgPool, table: &str, event: &str, when: &str) {
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_refuse() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
         CREATE TRIGGER test_refuse BEFORE {event} ON {table} FOR EACH ROW \
           WHEN ({when}) EXECUTE FUNCTION public.test_refuse();"
    ))
    .execute(pool)
    .await
    .expect("install the refusal");
}

async fn allow(pool: &PgPool) {
    sqlx::raw_sql("DROP FUNCTION public.test_refuse() CASCADE")
        .execute(pool)
        .await
        .expect("drop the refusal");
}

async fn agent(pool: &PgPool) -> Uuid {
    fixture::seed_agent_with_group(pool, "backfill-paging")
        .await
        .0
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_page_holds_whole_claims(pool: PgPool) {
    let agent = agent(&pool).await;
    // First in the order: a claim whose only evidence row is excluded. It
    // must not use up a page.
    let excluded = claim(&pool, agent, 1, None).await;
    evidence(&pool, agent, excluded, Some("A Book > Ch 1")).await;
    let three = claim(&pool, agent, 2, None).await;
    for _ in 0..3 {
        evidence(&pool, agent, three, None).await;
    }
    let one = claim(&pool, agent, 3, None).await;
    evidence(&pool, agent, one, None).await;

    let page = ["--phase", "evidence", "--limit", "1", "--offset", "0"];
    let r = backfill(&pool, &page).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert_eq!(bbas(&pool, three).await, 3, "every row of it: {}", r.all);
    assert_eq!(
        bbas(&pool, one).await,
        0,
        "the next page's claim: {}",
        r.all
    );
    assert!(
        r.stdout.contains("evidence paging: next --offset 0"),
        "the wired claim left the selection: {}",
        r.all
    );

    let r = backfill(&pool, &page).await;
    assert_eq!(bbas(&pool, one).await, 1, "{}", r.all);
    let r = backfill(&pool, &page).await;
    assert!(r.stdout.contains("evidence paging: last page"), "{}", r.all);
    assert_eq!(bbas(&pool, excluded).await, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_page_holds_whole_claims_and_steps_past_what_stays(pool: PgPool) {
    let agent = agent(&pool).await;
    // Its only source has no belief, so nothing is wired and it stays selected.
    let stays = claim(&pool, agent, 1, None).await;
    let two = claim(&pool, agent, 2, None).await;
    let one = claim(&pool, agent, 3, None).await;
    let silent = claim(&pool, agent, 10, None).await;
    let a = claim(&pool, agent, 11, Some((0.7, 0.9))).await;
    let b = claim(&pool, agent, 12, Some((0.6, 0.9))).await;
    supports(&pool, silent, stays).await;
    supports(&pool, a, two).await;
    supports(&pool, b, two).await;
    supports(&pool, a, one).await;

    let r = backfill(&pool, &["--phase", "edges", "--limit", "1"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert!(
        r.stdout.contains("edge paging: next --offset 1"),
        "the unwired claim is stepped past: {}",
        r.all
    );
    let next = ["--phase", "edges", "--limit", "1", "--offset", "1"];
    let r = backfill(&pool, &next).await;
    assert_eq!(bbas(&pool, two).await, 2, "both edges: {}", r.all);
    assert_eq!(bbas(&pool, one).await, 0, "{}", r.all);
    assert!(
        r.stdout.contains("edge paging: next --offset 1"),
        "{}",
        r.all
    );
    let r = backfill(&pool, &next).await;
    assert_eq!(bbas(&pool, one).await, 1, "{}", r.all);
}

#[sqlx::test(migrations = "../../migrations")]
async fn one_failed_row_keeps_its_claim_selectable(pool: PgPool) {
    let agent = agent(&pool).await;
    let broken = claim(&pool, agent, 1, None).await;
    evidence(&pool, agent, broken, None).await;
    let bad = evidence(&pool, agent, broken, None).await;
    let fine = claim(&pool, agent, 2, None).await;
    evidence(&pool, agent, fine, None).await;
    refuse(
        &pool,
        "mass_functions",
        "INSERT",
        &format!("NEW.slot_id = '{bad}'"),
    )
    .await;

    let r = backfill(&pool, &["--phase", "evidence"]).await;
    assert_eq!(bbas(&pool, broken).await, 0, "whole or not: {}", r.all);
    assert_eq!(bbas(&pool, fine).await, 1, "the run goes on: {}", r.all);
    assert_eq!(r.code, Some(1), "a failure is in the exit code: {}", r.all);

    allow(&pool).await;
    let r = backfill(&pool, &["--phase", "evidence"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert_eq!(bbas(&pool, broken).await, 2, "the re-run heals it");
}

/// The BBA and the cache it is folded into are one write: a failed refold
/// leaves no BBA behind under a cache that does not count it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_refold_stores_nothing(pool: PgPool) {
    let agent = agent(&pool).await;
    let target = claim(&pool, agent, 1, None).await;
    let source = claim(&pool, agent, 10, Some((0.7, 0.9))).await;
    supports(&pool, source, target).await;
    refuse(
        &pool,
        "claims",
        "UPDATE",
        &format!("NEW.id = '{target}' AND NEW.belief IS NOT NULL"),
    )
    .await;

    let r = backfill(&pool, &["--phase", "edges"]).await;
    assert_eq!(bbas(&pool, target).await, 0, "{}", r.all);
    assert_eq!(r.code, Some(1), "{}", r.all);

    allow(&pool).await;
    let r = backfill(&pool, &["--phase", "edges"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert_eq!(bbas(&pool, target).await, 1);
    let belief: Option<f64> = sqlx::query_scalar("SELECT belief FROM claims WHERE id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await
        .expect("read the cache");
    assert!(belief.is_some(), "the healed wire refolded the cache");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_rewire_is_in_the_exit_code(pool: PgPool) {
    let agent = agent(&pool).await;
    let target = claim(&pool, agent, 1, None).await;
    let source = claim(&pool, agent, 10, Some((0.7, 0.9))).await;
    supports(&pool, source, target).await;
    let r = backfill(&pool, &["--phase", "edges"]).await;
    assert_eq!(bbas(&pool, target).await, 1, "PREMISE: {}", r.all);
    sqlx::query("UPDATE claims SET belief = 0.3, plausibility = 0.8 WHERE id = $1")
        .bind(source)
        .execute(&pool)
        .await
        .expect("move the source");

    let r = backfill(&pool, &["--phase", "rewire-edges", "--dry-run"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert!(
        r.stdout.contains("rewrite or remove"),
        "the dry run names both things an apply does: {}",
        r.all
    );

    refuse(&pool, "mass_functions", "UPDATE", "true").await;
    let r = backfill(&pool, &["--phase", "rewire-edges"]).await;
    assert!(r.stdout.contains("failed=1"), "PREMISE: {}", r.all);
    assert_eq!(r.code, Some(1), "{}", r.all);
}

/// One `--offset` cannot fit two selections: the evidence phase's next offset
/// skips claims of the edge phase.
#[test]
fn an_offset_needs_one_phase() {
    let out = Command::new(env!("CARGO_BIN_EXE_backfill_factors"))
        .env_clear()
        .current_dir(std::env::temp_dir())
        .args(["--offset", "1"])
        .output()
        .expect("run backfill_factors");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("--offset"), "{err}");
}
