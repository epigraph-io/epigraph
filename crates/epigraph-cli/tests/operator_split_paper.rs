//! `epigraph-operator split-paper` and `reverse-split-paper` (backlog
//! 4ef74e83), driven through the real binary on the maintenance DSN against a
//! `#[sqlx::test]` database migrated 001 -> head, and read back through the
//! repository readers `query_paper` and a claim's `ingesters` use, so an
//! ingest marker lost in the move fails the test.
//!
//! # The fixture
//!
//! A paper keyed on the placeholder `unknown` asserts three thesis subtrees:
//!
//! * `t1 -> a1 -> b1` and `t2 -> a2`, whose theses cite one source URL (one
//!   work, two theses);
//! * `t3 -> a3`, citing another (a second work);
//! * `s`, reached from both `a1` and `a3`: shared, so it stays.
//!
//! Every `asserts` edge and `ingested_claim` record carries the ingest
//! marker of one principal, as a real ingest writes them.

mod viewer_fixture;

use epigraph_cli::operator::split_paper::work_key;
use epigraph_db::{ClaimIngestRepository, PaperRepository, INGEST_WRITTEN_SETTING};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const BOOK: &str = "https://example.org/book";
const REPORT: &str = "https://example.org/report";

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
    let d = std::env::temp_dir().join(format!("operator-split-paper-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

async fn paper(pool: &PgPool, key: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'merged', 'public', '00000000-0000-0000-0000-000000000000') RETURNING id",
    )
    .bind(key)
    .fetch_one(pool)
    .await
    .expect("paper")
}

async fn decomposes(pool: &PgPool, parent: Uuid, child: Uuid) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(parent)
    .bind(child)
    .execute(pool)
    .await
    .expect("decomposes_to");
}

async fn cite(pool: &PgPool, claim: Uuid, url: &str) {
    let ev = fixture::seed_evidence(pool, claim, "document").await;
    sqlx::query("UPDATE evidence SET source_url = $2 WHERE id = $1")
        .bind(ev)
        .bind(url)
        .execute(pool)
        .await
        .expect("source_url");
}

/// The ingest's marked `asserts` edge and `ingested_claim` record.
async fn ingest_edges(pool: &PgPool, paper: Uuid, claim: Uuid, by: Uuid) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(INGEST_WRITTEN_SETTING)
        .execute(&mut *tx)
        .await
        .unwrap();
    // And as the record's writer (migration 399 admits its keys only so).
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(epigraph_db::INGEST_RECORD_SETTING)
        .execute(&mut *tx)
        .await
        .unwrap();
    let marker = serde_json::json!({"tool": "ingest_document", "by": by.to_string()});
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'paper', $2, 'claim', 'asserts', jsonb_build_object('ingest_written', $3::jsonb)), \
                ($1, 'paper', $2, 'claim', 'ingested_claim', \
                 jsonb_build_object('ingest_written', $3::jsonb, 'ingested_by', $4::text, \
                                    'created_claim', false))",
    )
    .bind(paper)
    .bind(claim)
    .bind(&marker)
    .bind(by.to_string())
    .execute(&mut *tx)
    .await
    .expect("marked paper edges");
    tx.commit().await.unwrap();
}

async fn asserted(pool: &PgPool, paper: Uuid) -> i64 {
    let viewer = fixture::public_viewer(pool).await;
    PaperRepository::count_asserted_claims(pool, &viewer, paper)
        .await
        .expect("count_asserted_claims")
}

async fn ingest_paper_of(pool: &PgPool, claim: Uuid) -> Vec<Uuid> {
    let viewer = fixture::public_viewer(pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let got = ClaimIngestRepository::for_claims(&mut conn, &viewer, &[claim])
        .await
        .expect("for_claims");
    got.get(&claim)
        .map(|r| r.records.iter().map(|x| x.paper_id).collect())
        .unwrap_or_default()
}

async fn paper_by_key(pool: &PgPool, key: &str) -> Option<Uuid> {
    sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap()
}

fn to_move(stdout: &str) -> u64 {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("to_move: "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no to_move line in\n{stdout}"))
}

struct Fx {
    merged: Uuid,
    t1: Uuid,
    t2: Uuid,
    t3: Uuid,
    a1: Uuid,
    a3: Uuid,
    s: Uuid,
}

async fn seed(pool: &PgPool, key: &str) -> Fx {
    let (agent, _group) = fixture::seed_agent_with_group(pool, "split-paper").await;
    let merged = paper(pool, key).await;
    let mut c = Vec::new();
    for name in ["t1", "a1", "b1", "t2", "a2", "t3", "a3", "s"] {
        c.push(fixture::seed_public_claim(pool, agent, &format!("split claim {name}")).await);
    }
    let [t1, a1, b1, t2, a2, t3, a3, s] = c[..] else {
        unreachable!()
    };
    for (pa, ch) in [(t1, a1), (a1, b1), (t2, a2), (t3, a3), (a1, s), (a3, s)] {
        decomposes(pool, pa, ch).await;
    }
    cite(pool, t1, BOOK).await;
    cite(pool, t2, BOOK).await;
    cite(pool, t3, REPORT).await;
    for &claim in &c {
        ingest_edges(pool, merged, claim, agent).await;
    }
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'paper', 'authored')",
    )
    .bind(agent)
    .bind(merged)
    .execute(pool)
    .await
    .expect("authored");
    Fx {
        merged,
        t1,
        t2,
        t3,
        a1,
        a3,
        s,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_placeholder_paper_splits_by_thesis_provenance_and_reverses(pool: PgPool) {
    let fx = seed(&pool, "unknown").await;
    assert_eq!(asserted(&pool, fx.merged).await, 8, "the fixture's premise");
    let merged = fx.merged.to_string();

    let works = scratch("works.tsv");
    let dry = run_op(
        &pool,
        &["split-paper", "--paper", &merged, "--works-out", p(&works)],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    // Book: t1, a1, b1, t2, a2; report: t3, a3; two edges each. `s` stays.
    assert_eq!(to_move(&dry.stdout), 14, "{}", dry.show());
    let proposal = std::fs::read_to_string(&works).unwrap();
    let label_of = |t: Uuid| {
        proposal
            .lines()
            .find(|l| l.starts_with(&t.to_string()))
            .and_then(|l| l.split('\t').nth(1))
            .map(str::to_string)
            .unwrap_or_else(|| panic!("{t} not in the proposal\n{proposal}"))
    };
    let book = format!("url:{BOOK}");
    let report = format!("url:{REPORT}");
    assert_eq!(label_of(fx.t1), book);
    assert_eq!(
        label_of(fx.t2),
        book,
        "two theses of one source are one work"
    );
    assert_eq!(label_of(fx.t3), report);
    assert!(dry.stdout.contains("1 shared claim(s)"), "{}", dry.show());
    assert!(dry.stdout.contains("1 authorship(s)"), "{}", dry.show());
    assert!(
        dry.stdout
            .contains("narrower than the merged row: 0 claim(s) in the works\n"),
        "{}",
        dry.show()
    );

    let manifest = scratch("split.jsonl");
    let apply = run_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &merged,
            "--works",
            p(&works),
            "--apply",
            "--confirm-count",
            "14",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(apply.code, 0, "{}", apply.show());
    let book_key = work_key(fx.merged, &book, None);
    assert!(
        !book_key.contains("example"),
        "a work's key never carries its source URL: {book_key}"
    );
    let book_paper = paper_by_key(&pool, &book_key)
        .await
        .expect("the book's paper row");
    let report_paper = paper_by_key(&pool, &work_key(fx.merged, &report, None))
        .await
        .expect("the report's paper row");
    // Read as `query_paper` reads: only MARKED assertions count.
    assert_eq!(asserted(&pool, book_paper).await, 5, "{}", apply.show());
    assert_eq!(asserted(&pool, report_paper).await, 2);
    assert_eq!(
        asserted(&pool, fx.merged).await,
        1,
        "only the shared atom stays"
    );
    assert_eq!(ingest_paper_of(&pool, fx.a1).await, vec![book_paper]);
    assert_eq!(ingest_paper_of(&pool, fx.a3).await, vec![report_paper]);
    assert_eq!(ingest_paper_of(&pool, fx.s).await, vec![fx.merged]);
    let authored_on_merged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'authored'",
    )
    .bind(fx.merged)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(authored_on_merged, 1, "authorships are never moved");

    let rev = run_op(
        &pool,
        &["reverse-split-paper", "--manifest", p(&manifest), "--apply"],
    )
    .await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(asserted(&pool, fx.merged).await, 8, "{}", rev.show());
    assert_eq!(ingest_paper_of(&pool, fx.a1).await, vec![fx.merged]);
    assert!(
        paper_by_key(&pool, &work_key(fx.merged, &book, None))
            .await
            .is_none(),
        "a work row the run created and nothing uses is deleted"
    );
    assert!(paper_by_key(&pool, &work_key(fx.merged, &report, None))
        .await
        .is_none());

    let rev2 = run_op(
        &pool,
        &["reverse-split-paper", "--manifest", p(&manifest), "--apply"],
    )
    .await;
    assert_eq!(rev2.code, 0, "{}", rev2.show());
    assert!(
        rev2.stdout
            .contains("14 recorded edge(s); 0 re-pointed back"),
        "a second reversal changes nothing: {}",
        rev2.show()
    );
    assert_eq!(asserted(&pool, fx.merged).await, 8);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_real_document_key_is_never_split(pool: PgPool) {
    let fx = seed(&pool, "https://example.org/a-real-document").await;
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{}\tone\n", fx.t3)).unwrap();
    let manifest = scratch("split.jsonl");
    let r = run_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &fx.merged.to_string(),
            "--works",
            p(&works),
            "--apply",
            "--confirm-count",
            "4",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("not a placeholder"), "{}", r.show());
    assert_eq!(asserted(&pool, fx.merged).await, 8, "nothing moved");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_work_key_someone_already_holds_is_refused(pool: PgPool) {
    let fx = seed(&pool, "unknown").await;
    let label = format!("url:{REPORT}");
    // A row pre-created under the computable key of the report's work.
    paper(&pool, &work_key(fx.merged, &label, None)).await;
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{}\t{label}\n", fx.t3)).unwrap();
    let manifest = scratch("split.jsonl");
    let r = run_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &fx.merged.to_string(),
            "--works",
            p(&works),
            "--apply",
            "--confirm-count",
            "4",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("already exists"), "{}", r.show());
    assert_eq!(asserted(&pool, fx.merged).await, 8, "nothing moved");
    assert!(
        !manifest.exists(),
        "a refused apply leaves no manifest, so a retry may name the same path"
    );
}

/// A work holding a claim private to a group, out of a PUBLIC merged row:
/// its new row (public, as the merged row) would carry the work's title to
/// readers the claim is hidden from, so `--apply` refuses.
#[sqlx::test(migrations = "../../migrations")]
async fn a_work_narrower_than_the_merged_row_is_refused(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-narrow").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, public").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "split atom, group-private").await;
    decomposes(&pool, t, x).await;
    cite(&pool, t, REPORT).await;
    for claim in [t, x] {
        ingest_edges(&pool, merged, claim, agent).await;
    }
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\tone\tA Title\n")).unwrap();
    let dry = run_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &merged.to_string(),
            "--works",
            p(&works),
        ],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("narrower than the merged row: 1 claim(s) in the works (--apply refuses"),
        "{}",
        dry.show()
    );
    assert_eq!(to_move(&dry.stdout), 4, "{}", dry.show());
    let manifest = scratch("split.jsonl");
    let r = run_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &merged.to_string(),
            "--works",
            p(&works),
            "--apply",
            "--confirm-count",
            "4",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("narrower than the merged row"),
        "{}",
        r.show()
    );
    assert!(
        paper_by_key(&pool, &work_key(merged, "one", Some("A Title")))
            .await
            .is_none(),
        "no work row is created"
    );
    assert!(!manifest.exists(), "a refused apply leaves no manifest");
    let on_merged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'asserts'",
    )
    .bind(merged)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(on_merged, 2, "nothing moved");
}
