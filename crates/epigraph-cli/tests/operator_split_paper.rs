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

/// Run an applied split as an operator does: a dry run of the same arguments
/// first, whose tenancy digest is repeated back.
async fn apply_op(pool: &PgPool, args: &[&str]) -> Run {
    let from = args.iter().position(|a| *a == "--apply").expect("--apply");
    let digest = confirmed(&run_op(pool, &args[..from]).await);
    let mut args = args.to_vec();
    args.extend(["--confirm-tenancy", &digest]);
    run_op(pool, &args).await
}

/// The tenancy digest a dry run printed.
fn confirmed(dry: &Run) -> String {
    dry.stdout
        .split("--confirm-tenancy ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no digest: {}", dry.show()))
        .to_string()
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
    let apply = apply_op(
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
    let r = apply_op(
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
    let r = apply_op(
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

/// Where `papers` requires a title, a work without one is refused by name and
/// nothing is written; with a title the same split applies.
#[sqlx::test(migrations = "../../migrations")]
async fn a_work_without_a_title_is_refused_where_titles_are_required(pool: PgPool) {
    let fx = seed(&pool, "unknown").await;
    let warns = "has no title, and this database's `papers` requires one: --apply refuses";
    let dry = run_op(&pool, &["split-paper", "--paper", &fx.merged.to_string()]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(!dry.stdout.contains(warns), "001's table: {}", dry.show());
    sqlx::query("ALTER TABLE papers ALTER COLUMN title SET NOT NULL")
        .execute(&pool)
        .await
        .expect("a papers table that requires a title");
    let label = format!("url:{REPORT}");
    let works = scratch("works.tsv");
    let manifest = scratch("split.jsonl");
    let merged = fx.merged.to_string();
    let args = [
        "split-paper",
        "--paper",
        &merged,
        "--works",
        p(&works),
        "--apply",
        "--confirm-count",
        "4",
        "--manifest-out",
        p(&manifest),
        "--reason",
        "test",
    ];

    std::fs::write(&works, format!("{}\t{label}\n", fx.t3)).unwrap();
    let dry = run_op(&pool, &args[..5]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    let warning = format!("work {label:?} {warns}");
    assert!(dry.stdout.contains(&warning), "{}", dry.show());
    let r = apply_op(&pool, &args).await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains(&label) && r.stderr.contains("has no title"),
        "{}",
        r.show()
    );
    assert_eq!(asserted(&pool, fx.merged).await, 8, "nothing moved");
    assert!(!manifest.exists(), "a refused apply leaves no manifest");

    std::fs::write(&works, format!("{}\t{label}\tA Report\n", fx.t3)).unwrap();
    let dry = run_op(&pool, &args[..5]).await;
    assert!(!dry.stdout.contains(warns), "{}", dry.show());
    let r = apply_op(&pool, &args).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let key = work_key(fx.merged, &label, Some("A Report"));
    assert!(paper_by_key(&pool, &key).await.is_some(), "{}", r.show());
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
    let r = apply_op(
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

/// Every paper edge of `claims`, with its whole tenancy: the tuple, the
/// writer's group and the declaration record.
async fn edge_tenancies(pool: &PgPool, claims: &[Uuid]) -> Vec<(Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT id, jsonb_build_array(source_id, visibility, owner_group_id, co_owner_group_id, \
                                      writer_group_id, declared_owner_group_id, \
                                      declared_co_owner_group_id, properties) \
           FROM edges WHERE source_type = 'paper' AND target_id = ANY($1) ORDER BY id",
    )
    .bind(claims)
    .fetch_all(pool)
    .await
    .expect("edge tenancies")
}

/// What a session of `agent`, in `group`, on the application role can see: whether the
/// paper row, and how many of its outgoing edges. Row security is what is
/// under test, so the reads carry no predicate of their own.
async fn seen_by(pool: &PgPool, (agent, group): (Uuid, Uuid), paper: Uuid) -> (i64, i64) {
    let scoped = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut tx = scoped.begin().await.unwrap();
    for (name, value) in [
        ("epigraph.group_ids", group.to_string()),
        ("epigraph.principal_id", agent.to_string()),
    ] {
        sqlx::query("SELECT set_config($1, $2, true)")
            .bind(name)
            .bind(value)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM papers WHERE id = $1), \
                (SELECT count(*) FROM edges WHERE source_id = $1)",
    )
    .bind(paper)
    .fetch_one(&mut *tx)
    .await
    .expect("read as the application role")
}

/// `--work-visibility narrowest` over mixed works out of a PUBLIC merged row:
/// a wholly public work keeps a public row; a work with a public thesis and a
/// group-private atom gets that group's row, which an outsider can neither
/// read nor reach through an edge, and a member can. The reversal restores
/// every edge's whole tenancy, the narrowed public claim's edge included.
#[sqlx::test(migrations = "../../migrations")]
async fn narrowest_gives_each_work_the_row_its_claims_need_and_reverses(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-member").await;
    let outsider = fixture::seed_agent_with_group(&pool, "split-paper-outsider").await;
    let merged = paper(&pool, "unknown").await;
    let open = fixture::seed_public_claim(&pool, agent, "split thesis, open work").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, mixed work").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "split atom, mixed work").await;
    decomposes(&pool, t, x).await;
    let all = [open, t, x];
    for claim in all {
        ingest_edges(&pool, merged, claim, agent).await;
    }
    let before = edge_tenancies(&pool, &all).await;
    assert_eq!(before.len(), 6);
    let works = scratch("works.tsv");
    std::fs::write(
        &works,
        format!("{open}\topen\tOpen\n{t}\tmixed\tHidden Title\n"),
    )
    .unwrap();
    let merged_arg = merged.to_string();
    let base = [
        "split-paper",
        "--paper",
        &merged_arg,
        "--works",
        p(&works),
        "--work-visibility",
        "narrowest",
    ];
    let dry = run_op(&pool, &base).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("narrower than the merged row: 0 claim(s) in the works"),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains(&format!(
            "new row: group {group}; 2 public edge(s) become that group's"
        )),
        "{}",
        dry.show()
    );
    assert_eq!(
        edge_tenancies(&pool, &all).await,
        before,
        "a dry run writes nothing"
    );

    let manifest = scratch("split.jsonl");
    let mut args = base.to_vec();
    args.extend([
        "--apply",
        "--confirm-count",
        "6",
        "--manifest-out",
        p(&manifest),
        "--reason",
        "test",
    ]);
    let apply = apply_op(&pool, &args).await;
    assert_eq!(apply.code, 0, "{}", apply.show());
    let open_row = paper_by_key(&pool, &work_key(merged, "open", Some("Open")))
        .await
        .expect("the open work's row");
    let mixed_row = paper_by_key(&pool, &work_key(merged, "mixed", Some("Hidden Title")))
        .await
        .expect("the mixed work's row");
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&manifest).unwrap().permissions()
        ) & 0o777,
        0o600
    );
    let rows: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
        "SELECT id, visibility::text, owner_group_id FROM papers WHERE id = ANY($1) \
          ORDER BY visibility::text",
    )
    .bind(vec![open_row, mixed_row])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (mixed_row, "group".to_string(), group),
            (open_row, "public".to_string(), Uuid::nil()),
        ]
    );
    assert_eq!(seen_by(&pool, outsider, open_row).await, (1, 2));
    assert_eq!(
        seen_by(&pool, outsider, mixed_row).await,
        (0, 0),
        "an outsider reads neither the narrowed row nor an edge naming it"
    );
    assert_eq!(
        seen_by(&pool, (agent, group), mixed_row).await,
        (1, 4),
        "a member does"
    );
    let audit: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM security_events WHERE event_type = 'paper.split'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!audit.to_string().contains("hidden-title"), "{audit}");

    let rev_args = ["reverse-split-paper", "--manifest", p(&manifest), "--apply"];
    let rev = run_op(&pool, &rev_args).await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout
            .contains("0 edge(s) moved back whose tenancy is not the recorded one"),
        "{}",
        rev.show()
    );
    assert_eq!(
        edge_tenancies(&pool, &all).await,
        before,
        "every edge is back on the merged row with the tenancy it had"
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM papers WHERE id = ANY($1)")
        .bind(vec![open_row, mixed_row])
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0, "the work rows are gone");
}

/// A claim made private between the split and its reversal keeps its edges
/// private: the reversal restores no public tuple over it, and says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_never_widens_the_edge_of_a_claim_made_private_since(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-later").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, private later").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "split atom, private").await;
    decomposes(&pool, t, x).await;
    for claim in [t, x] {
        ingest_edges(&pool, merged, claim, agent).await;
    }
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\tmixed\n")).unwrap();
    let manifest = scratch("split.jsonl");
    let apply = apply_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &merged.to_string(),
            "--works",
            p(&works),
            "--work-visibility",
            "narrowest",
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
    assert_eq!(apply.code, 0, "{}", apply.show());
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(t)
        .bind(group)
        .execute(&pool)
        .await
        .expect("narrow the thesis");
    let rev = run_op(
        &pool,
        &["reverse-split-paper", "--manifest", p(&manifest), "--apply"],
    )
    .await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout
            .contains("2 edge(s) moved back whose tenancy is not the recorded one"),
        "{}",
        rev.show()
    );
    let public: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND visibility = 'public'",
    )
    .bind(merged)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(public, 0);
}

/// Two groups' claims in one work: no paper row has two owner groups, so
/// `narrowest` still refuses, names the work and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_work_of_two_groups_fits_no_row_and_is_refused(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-g1").await;
    let (other, group2) = fixture::seed_agent_with_group(&pool, "split-paper-g2").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, two groups").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "split atom of one").await;
    let y = fixture::seed_group_claim(&pool, other, group2, "split atom of two").await;
    for (child, by) in [(x, agent), (y, other)] {
        decomposes(&pool, t, child).await;
        ingest_edges(&pool, merged, child, by).await;
    }
    ingest_edges(&pool, merged, t, agent).await;
    let before = edge_tenancies(&pool, &[t, x, y]).await;
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\ttwo-groups\n")).unwrap();
    let manifest = scratch("split.jsonl");
    let r = apply_op(
        &pool,
        &[
            "split-paper",
            "--paper",
            &merged.to_string(),
            "--works",
            p(&works),
            "--work-visibility",
            "narrowest",
            "--apply",
            "--confirm-count",
            "6",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stdout.contains("new row: NONE FITS"), "{}", r.show());
    assert!(
        r.stdout
            .contains("narrower than the merged row: 2 claim(s) in the works"),
        "{}",
        r.show()
    );
    assert!(r.stderr.contains("two-groups"), "{}", r.show());
    assert!(!manifest.exists());
    assert_eq!(edge_tenancies(&pool, &[t, x, y]).await, before);
}

/// Narrow `id` to `group` with `sql` in a session that has not committed when
/// `args` starts, and commit once that run waits on it (or has ended without
/// waiting). The run, and whether it waited.
async fn run_while_narrowing(
    pool: &PgPool,
    args: &[&str],
    sql: &str,
    id: Uuid,
    group: Uuid,
) -> (Run, bool) {
    run_while_acting(pool, args, sql, id, group, "SELECT 1").await
}

/// [`run_while_narrowing`], the session running `then` before it commits.
async fn run_while_acting(
    pool: &PgPool,
    args: &[&str],
    sql: &str,
    id: Uuid,
    group: Uuid,
    then: &str,
) -> (Run, bool) {
    let mut narrowing = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *narrowing)
        .await
        .unwrap();
    sqlx::query(sql)
        .bind(id)
        .bind(group)
        .execute(&mut *narrowing)
        .await
        .expect("narrow");
    let url = fixture::database_url_for(pool).await;
    let mut child = Command::new(BIN)
        .args(args)
        .args(["--lock-timeout", "60s"])
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epigraph-operator");
    let mut waited = false;
    for _ in 0..300 {
        waited = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                             WHERE a.datname = current_database() \
                               AND $1 = ANY(pg_blocking_pids(a.pid)))",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if waited || child.try_wait().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    sqlx::query(then)
        .execute(&mut *narrowing)
        .await
        .expect("the act is not the victim of a deadlock");
    narrowing.commit().await.expect("the narrowing commits");
    let out = child.wait_with_output().expect("the run's output");
    (
        Run {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        waited,
    )
}

const NARROW_CLAIM: &str =
    "UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1";

/// Which end of a recorded edge the racing session narrows.
#[derive(Clone, Copy)]
enum End {
    MergedPaper,
    Claim,
}

/// Split narrowly, then narrow `end` in a session that has NOT committed when
/// the reversal starts. The reversal must wait for that session and then
/// leave the end's edges the group's.
async fn a_reversal_waits_for_an_uncommitted_narrowing(pool: &PgPool, end: End) {
    let (agent, group) = fixture::seed_agent_with_group(pool, "split-paper-race").await;
    let merged = paper(pool, "unknown").await;
    let t = fixture::seed_public_claim(pool, agent, "split thesis, raced").await;
    let x = fixture::seed_group_claim(pool, agent, group, "split atom, raced").await;
    decomposes(pool, t, x).await;
    for claim in [t, x] {
        ingest_edges(pool, merged, claim, agent).await;
    }
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\tmixed\n")).unwrap();
    let manifest = scratch("split.jsonl");
    let merged_arg = merged.to_string();
    let mut args = vec!["split-paper", "--paper", &merged_arg, "--works", p(&works)];
    args.extend(["--work-visibility", "narrowest", "--apply"]);
    args.extend(["--confirm-count", "4", "--manifest-out", p(&manifest)]);
    args.extend(["--reason", "test"]);
    let apply = apply_op(pool, &args).await;
    assert_eq!(apply.code, 0, "{}", apply.show());

    let (sql, id) = match end {
        End::MergedPaper => (
            "UPDATE papers SET visibility = 'group', owner_group_id = $2 WHERE id = $1",
            merged,
        ),
        End::Claim => (NARROW_CLAIM, t),
    };
    let args = ["reverse-split-paper", "--manifest", p(&manifest), "--apply"];
    let (run, waited) = run_while_narrowing(pool, &args, sql, id, group).await;
    let shown = run.show();
    assert_eq!(run.code, 0, "{shown}");
    let public: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_type = 'paper' AND source_id = $1 \
            AND target_id = $2 AND visibility = 'public'",
    )
    .bind(merged)
    .bind(t)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(public, 0, "an edge wider than its narrowed end: {shown}");
    assert!(
        waited,
        "the reversal did not wait for the narrowing: {shown}"
    );
    assert_eq!(asserted_rows(pool, merged).await, 2, "moved back: {shown}");
}

/// Every `asserts` edge of `paper`, whoever may read it.
async fn asserted_rows(pool: &PgPool, paper: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_type = 'paper' AND source_id = $1 \
            AND relationship = 'asserts'",
    )
    .bind(paper)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_waits_for_the_merged_paper_being_narrowed(pool: PgPool) {
    a_reversal_waits_for_an_uncommitted_narrowing(&pool, End::MergedPaper).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_waits_for_a_claim_being_narrowed(pool: PgPool) {
    a_reversal_waits_for_an_uncommitted_narrowing(&pool, End::Claim).await;
}

/// The dry run showed a group's row; the claim is public by the time of the
/// apply, so the row would be too, titled for readers nobody approved.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_whose_rows_have_other_readers_than_the_dry_run_is_refused(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-widened").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_group_claim(&pool, agent, group, "split thesis, then public").await;
    ingest_edges(&pool, merged, t, agent).await;
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\tone\tConfidential Title\n")).unwrap();
    let manifest = scratch("split.jsonl");
    let merged_arg = merged.to_string();
    let mut args = vec!["split-paper", "--paper", &merged_arg, "--works", p(&works)];
    args.extend(["--work-visibility", "narrowest"]);
    let dry = run_op(&pool, &args).await;
    assert!(
        dry.stdout.contains(&format!("new row: group {group}")),
        "{}",
        dry.show()
    );
    let digest = confirmed(&dry);
    args.extend(["--apply", "--confirm-count", "2"]);
    args.extend(["--manifest-out", p(&manifest), "--reason", "test"]);
    let without = run_op(&pool, &args).await;
    assert_eq!(without.code, 1, "{}", without.show());
    assert!(
        without.stderr.contains("needs --confirm-tenancy"),
        "{}",
        without.show()
    );

    // Stands in for the audited publicize act, whose own tests are elsewhere.
    let widening: Vec<String> = sqlx::query_scalar(
        "SELECT tgname::text FROM pg_trigger WHERE tgrelid = 'public.claims'::regclass \
            AND tgfoid = 'public.epigraph_claims_block_widening()'::regprocedure",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!widening.is_empty());
    for trigger in &widening {
        sqlx::query(&format!("ALTER TABLE claims DISABLE TRIGGER {trigger}"))
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
        .bind(t)
        .execute(&pool)
        .await
        .expect("widen the thesis");

    args.extend(["--confirm-tenancy", &digest]);
    let r = run_op(&pool, &args).await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("--confirm-tenancy is not the digest"),
        "{}",
        r.show()
    );
    let titled: i64 =
        sqlx::query_scalar("SELECT count(*) FROM papers WHERE title = 'Confidential Title'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(titled, 0);
    assert!(!manifest.exists());
}

/// The FIRST apply against a claim being narrowed: it waits, sees the private
/// claim, and refuses the public row its dry run showed. Without the lock on
/// the claims it would leave a public titled row over a private claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_waits_for_a_claim_being_narrowed(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-apply-race").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, raced").await;
    ingest_edges(&pool, merged, t, agent).await;
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\tone\tA Title\n")).unwrap();
    let manifest = scratch("split.jsonl");
    let merged_arg = merged.to_string();
    let mut args = vec!["split-paper", "--paper", &merged_arg, "--works", p(&works)];
    args.extend(["--work-visibility", "narrowest"]);
    let digest = confirmed(&run_op(&pool, &args).await);
    args.extend([
        "--apply",
        "--confirm-count",
        "2",
        "--confirm-tenancy",
        &digest,
    ]);
    args.extend(["--manifest-out", p(&manifest), "--reason", "test"]);
    let (run, waited) = run_while_narrowing(&pool, &args, NARROW_CLAIM, t, group).await;
    let public: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM papers WHERE title = 'A Title' AND visibility = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        public,
        0,
        "a public row over a private claim: {}",
        run.show()
    );
    assert!(waited, "{}", run.show());
    assert_eq!(run.code, 1, "{}", run.show());
    assert_eq!(asserted_rows(&pool, merged).await, 1, "nothing moved");
}

/// A narrowing the apply waited for, and which leaves every row's readers as
/// confirmed, is in the manifest's "before" of the edges: they were the
/// group's when they moved.
#[sqlx::test(migrations = "../../migrations")]
async fn the_manifest_records_the_edges_as_the_locks_left_them(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "split-paper-stale").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, stale").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "split atom, stale").await;
    decomposes(&pool, t, x).await;
    for claim in [t, x] {
        ingest_edges(&pool, merged, claim, agent).await;
    }
    let works = scratch("works.tsv");
    std::fs::write(&works, format!("{t}\tmixed\n")).unwrap();
    let manifest = scratch("split.jsonl");
    let merged_arg = merged.to_string();
    let mut args = vec!["split-paper", "--paper", &merged_arg, "--works", p(&works)];
    args.extend(["--work-visibility", "narrowest"]);
    let digest = confirmed(&run_op(&pool, &args).await);
    args.extend([
        "--apply",
        "--confirm-count",
        "4",
        "--confirm-tenancy",
        &digest,
    ]);
    args.extend(["--manifest-out", p(&manifest), "--reason", "test"]);
    let (run, waited) = run_while_narrowing(&pool, &args, NARROW_CLAIM, t, group).await;
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(waited, "{}", run.show());
    let recorded: Vec<serde_json::Value> = std::fs::read_to_string(&manifest)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|l: &serde_json::Value| l.get("edge_id").is_some())
        .collect();
    assert_eq!(recorded.len(), 4);
    for line in recorded {
        assert_eq!(line["tenancy"]["visibility"], "group", "{line}");
    }
}

/// The works file is edited between the dry run and the apply: two theses swap
/// works, and every count, title and tenancy stays as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_that_assigns_theses_otherwise_than_the_dry_run_is_refused(pool: PgPool) {
    use std::os::unix::fs::PermissionsExt;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "split-paper-swap").await;
    let merged = paper(&pool, "unknown").await;
    let a = fixture::seed_public_claim(&pool, agent, "split thesis, swap a").await;
    let b = fixture::seed_public_claim(&pool, agent, "split thesis, swap b").await;
    for claim in [a, b] {
        ingest_edges(&pool, merged, claim, agent).await;
    }
    let merged = merged.to_string();
    let proposed = scratch("proposed.tsv");
    let args = [
        "split-paper",
        "--paper",
        &merged,
        "--works-out",
        p(&proposed),
    ];
    let out = run_op(&pool, &args).await;
    let mode = std::fs::metadata(&proposed).unwrap_or_else(|e| panic!("{e}: {}", out.show()));
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);

    let (works, manifest) = (scratch("works.tsv"), scratch("split.jsonl"));
    std::fs::write(&works, format!("{a}\twa\tTitle A\n{b}\twb\tTitle B\n")).unwrap();
    let mut args = vec!["split-paper", "--paper", &merged, "--works", p(&works)];
    let digest = confirmed(&run_op(&pool, &args).await);
    args.extend([
        "--apply",
        "--confirm-count",
        "4",
        "--confirm-tenancy",
        &digest,
    ]);
    args.extend(["--manifest-out", p(&manifest), "--reason", "test"]);
    std::fs::write(&works, format!("{b}\twa\tTitle A\n{a}\twb\tTitle B\n")).unwrap();
    let swapped = run_op(&pool, &args).await;
    assert_eq!(swapped.code, 1, "{}", swapped.show());
    assert!(
        swapped.stderr.contains("--confirm-tenancy"),
        "{}",
        swapped.show()
    );
    assert!(!manifest.exists());
}

/// An act that has a claim and goes on to the paper asserting it, as one that
/// publicizes the claim does, must not meet the apply coming the other way.
/// The claim also gains an edge in it, or it does not: the apply goes on, or
/// refuses a plan its locks do not cover.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_takes_the_claims_before_the_paper(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "split-paper-order").await;
    let merged = paper(&pool, "unknown").await;
    let t = fixture::seed_public_claim(&pool, agent, "split thesis, order").await;
    let late = fixture::seed_public_claim(&pool, agent, "split thesis, late").await;
    ingest_edges(&pool, merged, t, agent).await;
    let (works, manifest) = (scratch("works.tsv"), scratch("split.jsonl"));
    std::fs::write(&works, format!("{t}\tw\tT\n")).unwrap();
    let merged = merged.to_string();
    let mut args = vec!["split-paper", "--paper", &merged, "--works", p(&works)];
    let digest = confirmed(&run_op(&pool, &args).await);
    args.extend([
        "--apply",
        "--confirm-count",
        "2",
        "--confirm-tenancy",
        &digest,
    ]);
    args.extend(["--manifest-out", p(&manifest), "--reason", "test"]);
    let hold = "SELECT 1 FROM claims WHERE id = $1 AND $2::uuid IS NOT NULL FOR UPDATE";
    let gain = "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                SELECT p.id, 'paper', c.id, 'claim', 'asserts' FROM papers p, claims c \
                 WHERE p.doi = 'unknown' AND c.content = 'split thesis, late'";
    let (run, waited) = run_while_acting(&pool, &args, hold, t, late, gain).await;
    assert!(waited, "{}", run.show());
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(
        run.stderr.contains("edges changed while the run waited"),
        "{}",
        run.show()
    );
    assert!(!manifest.exists());
    sqlx::query("DELETE FROM edges WHERE target_id = $1 AND relationship = 'asserts'")
        .bind(late)
        .execute(&pool)
        .await
        .expect("drop the late edge");

    let touch = "UPDATE papers SET title = title WHERE doi = 'unknown'";
    let (run, waited) = run_while_acting(&pool, &args, hold, t, late, touch).await;
    assert!(waited, "{}", run.show());
    assert_eq!(run.code, 0, "{}", run.show());
}

/// Nor may an act that has the paper and goes on to its edges, as a merge or a
/// narrowing of the paper does, nor one that has the claim and goes on to its
/// edges and then the paper: the apply waits for each and goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_waits_for_the_acts_that_reach_the_edges_first(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "split-paper-acts").await;
    let paper_first = "SELECT 1 FROM papers WHERE id = $1 AND $2::uuid IS NOT NULL FOR UPDATE";
    let claim_first =
        "SELECT 1 FROM claims WHERE id = $2 AND $1::uuid IS NOT NULL FOR NO KEY UPDATE";
    let edges = "UPDATE edges SET source_id = source_id, target_id = target_id \
                  WHERE source_type = 'paper'";
    let edges_then_paper = "WITH e AS (UPDATE edges SET source_id = source_id \
                                        WHERE source_type = 'paper' RETURNING source_id) \
                            SELECT 1 FROM papers WHERE id IN (SELECT source_id FROM e) \
                               FOR UPDATE";
    for (n, key, hold, act) in [
        (0, "unknown", paper_first, edges),
        (1, "n/a", claim_first, edges_then_paper),
    ] {
        let merged = paper(&pool, key).await;
        let t = fixture::seed_public_claim(&pool, agent, &format!("split thesis, act {n}")).await;
        ingest_edges(&pool, merged, t, agent).await;
        let (works, manifest) = (scratch("works.tsv"), scratch("split.jsonl"));
        std::fs::write(&works, format!("{t}\tact{n}\tT\n")).unwrap();
        let id = merged.to_string();
        let mut args = vec!["split-paper", "--paper", &id, "--works", p(&works)];
        let digest = confirmed(&run_op(&pool, &args).await);
        args.extend(["--apply", "--confirm-count", "2"]);
        args.extend(["--confirm-tenancy", &digest]);
        args.extend(["--manifest-out", p(&manifest), "--reason", "test"]);
        let (run, waited) = run_while_acting(&pool, &args, hold, merged, t, act).await;
        assert!(waited, "{key}: {}", run.show());
        assert_eq!(run.code, 0, "{key}: {}", run.show());
    }
}
