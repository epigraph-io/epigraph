//! `epigraph-operator merge-papers` and `reverse-merge-papers` (backlog
//! ab6aa8f4), driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 -> head, on a REAL `NOSUPERUSER` login in
//! `epigraph_maintenance`: the maintenance role's privileges (no DELETE on
//! `papers` or `paper_ingest_records`, EXECUTE on 376's key definer) are what
//! shape the verb, and a superuser DSN would hide every refusal of them.
//!
//! # The fixture
//!
//! One public document, keyed twice (synthetic arXiv id): the CANONICAL row
//! under the arXiv DOI, a DUPLICATE under its raw arXiv link, the shape an
//! arXiv link given as `source.doi` left before backlog 82ae05b3. The
//! duplicate carries a marked `asserts` edge and `ingested_claim` record onto
//! one claim, a RETRACTED `asserts` edge onto another, an `authored` edge
//! and two ingest records (one principal the canonical row has none for,
//! one it has).
//!
//! The canonical row already holds two in-force edges onto the duplicate's
//! claim, both by the same ingester: an `ingested_claim` record, the same
//! fact as the duplicate's (so the merge must close the duplicate's as it
//! re-points it), and a PUBLIC `asserts` edge, which differs in tenancy from
//! the duplicate's group-private one (so the merge must leave that open).
//! The duplicate's `ingested_claim` record onto a second claim, by its own
//! ingester, sits beside the canonical row's record of that claim by ANOTHER
//! principal: one record per principal, so it too stays open.

mod viewer_fixture;

use epigraph_db::repos::paper::{document_key_rows_sql, document_key_spellings};
use epigraph_db::INGEST_WRITTEN_SETTING;
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const CANONICAL_KEY: &str = "10.48550/arXiv.2601.04321";
const DUPLICATE_KEY: &str = "https://arxiv.org/abs/2601.04321";
const WORLD: Uuid = Uuid::nil();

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
    let role = format!("merge_maint_{}", Uuid::new_v4().simple());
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

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-merge-papers-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

async fn paper(pool: &PgPool, key: &str, visibility: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A Synthetic Preprint', $2, $3) RETURNING id",
    )
    .bind(key)
    .bind(visibility)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

/// A `paper -rel-> claim` edge carrying the ingest marker of `by`, retracted
/// when `retracted`.
async fn paper_edge(
    pool: &PgPool,
    paper: Uuid,
    claim: Uuid,
    rel: &str,
    by: Uuid,
    retracted: bool,
) -> Uuid {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(INGEST_WRITTEN_SETTING)
        .execute(&mut *tx)
        .await
        .unwrap();
    let marker = serde_json::json!({"tool": "ingest_document", "by": by.to_string()});
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, valid_to) \
         VALUES ($1, 'paper', $2, 'claim', $3, \
                 jsonb_build_object('ingest_written', $4::jsonb), \
                 CASE WHEN $5 THEN now() - interval '1 day' END) \
         RETURNING id",
    )
    .bind(paper)
    .bind(claim)
    .bind(rel)
    .bind(&marker)
    .bind(retracted)
    .fetch_one(&mut *tx)
    .await
    .expect("paper edge");
    tx.commit().await.unwrap();
    id
}

async fn authored(pool: &PgPool, agent: Uuid, paper: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'paper', 'authored') RETURNING id",
    )
    .bind(agent)
    .bind(paper)
    .fetch_one(pool)
    .await
    .expect("authored")
}

async fn ingest_record(pool: &PgPool, paper: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO paper_ingest_records (paper_id, ingested_by, tool) \
         VALUES ($1, $2, 'ingest_document')",
    )
    .bind(paper)
    .bind(agent)
    .execute(pool)
    .await
    .expect("ingest record");
}

/// `(id, visibility, owner, co-owner)` of each edge in `ids`, by id.
async fn tenancy(pool: &PgPool, ids: &[Uuid]) -> Vec<(Uuid, String, Uuid, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT id, visibility::text, owner_group_id, co_owner_group_id FROM edges \
          WHERE id = ANY($1) ORDER BY id",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// How many edges name `paper` (as source or as target).
async fn edges_naming(pool: &PgPool, paper: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE (source_type = 'paper' AND source_id = $1) \
             OR (target_type = 'paper' AND target_id = $1)",
    )
    .bind(paper)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn edge_end(pool: &PgPool, edge: Uuid) -> (Uuid, Uuid, Option<serde_json::Value>) {
    sqlx::query_as(
        "SELECT source_id, target_id, properties->'ingest_written' FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Whether edge `id` is in force (no `valid_to`, or one in the future).
async fn in_force(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT valid_to IS NULL OR valid_to > now() FROM edges WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// How many in-force `paper -rel-> claim` edges there are.
async fn in_force_between(pool: &PgPool, paper: Uuid, claim: Uuid, rel: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE source_type = 'paper' AND source_id = $1 AND target_id = $2 \
            AND relationship = $3 AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(paper)
    .bind(claim)
    .bind(rel)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn key_of(pool: &PgPool, paper: Uuid) -> String {
    sqlx::query_scalar("SELECT doi FROM papers WHERE id = $1")
        .bind(paper)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The rows a lookup of `key` reaches (every public `papers` lookup's
/// statement, `document_key_rows_sql`).
async fn rows_for_key(pool: &PgPool, key: &str) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT id FROM ({}) AS m",
        document_key_rows_sql("id, doi", 1)
    ))
    .bind(document_key_spellings(key))
    .fetch_all(pool)
    .await
    .unwrap();
    ids.sort();
    ids
}

async fn records_of(pool: &PgPool, paper: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT ingested_by FROM paper_ingest_records WHERE paper_id = $1 ORDER BY ingested_by",
    )
    .bind(paper)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn events(pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn key_audit(pool: &PgPool, paper: Uuid) -> Vec<(String, Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT act, old_doi, new_doi FROM paper_correction_audit \
          WHERE paper_id = $1 ORDER BY at, id",
    )
    .bind(paper)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn to_move(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("to_move: "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no to_move line in\n{stdout}"))
        .to_string()
}

struct Fx {
    claim: Uuid,
    canonical: Uuid,
    duplicate: Uuid,
    asserts: Uuid,
    ingested: Uuid,
    other_record: Uuid,
    retracted: Uuid,
    authored: Uuid,
    lone: Uuid,
    both: Uuid,
}

async fn seed(pool: &PgPool) -> Fx {
    let (agent, group) = fixture::seed_agent_with_group(pool, "merge-ingester").await;
    let (other, _) = fixture::seed_agent_with_group(pool, "merge-other").await;
    let canonical = paper(pool, CANONICAL_KEY, "public", WORLD).await;
    let duplicate = paper(pool, DUPLICATE_KEY, "public", WORLD).await;
    let c1 = fixture::seed_public_claim(pool, agent, "merge claim one").await;
    let c2 = fixture::seed_public_claim(pool, agent, "merge claim two").await;
    let c3 = fixture::seed_public_claim(pool, agent, "merge claim on the canonical row").await;
    let asserts = paper_edge(pool, duplicate, c1, "asserts", agent, false).await;
    let ingested = paper_edge(pool, duplicate, c1, "ingested_claim", agent, false).await;
    let retracted = paper_edge(pool, duplicate, c2, "asserts", agent, true).await;
    paper_edge(pool, canonical, c3, "asserts", other, false).await;
    // The same facts on the canonical row, by the same ingester.
    paper_edge(pool, canonical, c1, "ingested_claim", agent, false).await;
    paper_edge(pool, canonical, c1, "asserts", agent, false).await;
    // One record per principal: another principal's record of c2 on the
    // canonical row, the ingester's own on the duplicate.
    paper_edge(pool, canonical, c2, "ingested_claim", other, false).await;
    let other_record = paper_edge(pool, duplicate, c2, "ingested_claim", agent, false).await;
    let authored = authored(pool, agent, duplicate).await;
    // One edge private to the ingester's group although both its endpoints
    // are public: the re-point must not widen it.
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(asserts)
    .bind(group)
    .execute(pool)
    .await
    .expect("a group-private edge");
    // `agent` has a record on the duplicate only; `other` on both.
    ingest_record(pool, duplicate, agent).await;
    ingest_record(pool, duplicate, other).await;
    ingest_record(pool, canonical, other).await;
    Fx {
        claim: c1,
        canonical,
        duplicate,
        asserts,
        ingested,
        other_record,
        retracted,
        authored,
        lone: agent,
        both: other,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn merge_folds_the_duplicate_and_the_reversal_restores_it(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let fx = seed(&pool).await;
    let moved = [
        fx.asserts,
        fx.ingested,
        fx.other_record,
        fx.retracted,
        fx.authored,
    ];
    let tenancy_before = tenancy(&pool, &moved).await;
    assert!(
        tenancy_before
            .iter()
            .any(|t| t.0 == fx.asserts && t.1 == "group"),
        "the fixture has a group-private edge: {tenancy_before:?}"
    );
    let (dup, canon) = (fx.duplicate.to_string(), fx.canonical.to_string());
    assert_eq!(
        rows_for_key(&pool, DUPLICATE_KEY).await.len(),
        2,
        "before the merge a lookup of the document reaches both rows"
    );

    // Dry run: read-only, counts every edge (the retracted one and the
    // authorship included).
    let dry = run_with(
        &["merge-papers", "--duplicate", &dup, "--canonical", &canon],
        &dsn,
    );
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(to_move(&dry.stdout), "5", "{}", dry.show());
    assert!(!dry.stdout.contains("REFUSED"), "{}", dry.show());
    assert!(
        dry.stdout.contains("parallel: 1 in-force edge(s)"),
        "the dry run counts the one parallel edge: {}",
        dry.show()
    );
    assert_eq!(
        edges_naming(&pool, fx.duplicate).await,
        5,
        "dry run moves nothing"
    );
    assert_eq!(key_of(&pool, fx.duplicate).await, DUPLICATE_KEY);

    // A wrong --confirm-count writes nothing.
    let manifest = scratch("merge-1.jsonl");
    let wrong = run_with(
        &[
            "merge-papers",
            "--duplicate",
            &dup,
            "--canonical",
            &canon,
            "--apply",
            "--confirm-count",
            "4",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "publication_record",
        ],
        &dsn,
    );
    assert_eq!(wrong.code, 1, "{}", wrong.show());
    assert!(!manifest.exists(), "a refused run leaves no manifest");
    assert_eq!(edges_naming(&pool, fx.duplicate).await, 5);
    assert_eq!(events(&pool, "paper.merge").await, 0);

    let run = run_with(
        &[
            "merge-papers",
            "--duplicate",
            &dup,
            "--canonical",
            &canon,
            "--apply",
            "--confirm-count",
            "5",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "publication_record",
        ],
        &dsn,
    );
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(edges_naming(&pool, fx.duplicate).await, 0, "{}", run.show());
    assert_eq!(
        tenancy(&pool, &moved).await,
        tenancy_before,
        "the re-point keeps every edge's tenancy"
    );
    for e in [fx.asserts, fx.ingested, fx.other_record, fx.retracted] {
        let (source, _, marker) = edge_end(&pool, e).await;
        assert_eq!(source, fx.canonical, "edge {e} re-pointed");
        assert!(marker.is_some(), "edge {e} keeps its ingest marker");
    }
    assert_eq!(edge_end(&pool, fx.authored).await.1, fx.canonical);
    let retracted_still: bool =
        sqlx::query_scalar("SELECT valid_to IS NOT NULL FROM edges WHERE id = $1")
            .bind(fx.retracted)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(retracted_still, "a retracted edge moves retracted");
    // The duplicate's record of a fact the canonical row already held for
    // the same principal and readers is closed, so it is held once in force;
    // its group-private `asserts` edge differs in tenancy and stays open.
    assert!(
        !in_force(&pool, fx.ingested).await,
        "the parallel edge is closed: {}",
        run.show()
    );
    assert_eq!(
        in_force_between(&pool, fx.canonical, fx.claim, "ingested_claim").await,
        1
    );
    assert!(in_force(&pool, fx.asserts).await, "{}", run.show());
    assert!(
        in_force(&pool, fx.other_record).await,
        "another principal's record is no parallel: {}",
        run.show()
    );
    assert_eq!(
        in_force_between(&pool, fx.canonical, fx.claim, "asserts").await,
        2,
        "the public and the group-private asserts edge both stay in force"
    );
    // The ingest record of the principal the canonical row lacked is copied.
    let mut want = vec![fx.lone, fx.both];
    want.sort();
    assert_eq!(records_of(&pool, fx.canonical).await, want);
    // The duplicate is retired, audited, and no lookup reaches it.
    let retired = format!("urn:epigraph:merged:{}", fx.duplicate);
    assert_eq!(key_of(&pool, fx.duplicate).await, retired);
    assert_eq!(
        key_audit(&pool, fx.duplicate).await,
        vec![(
            "doi.correct".to_string(),
            Some(DUPLICATE_KEY.to_string()),
            Some(retired.clone())
        )]
    );
    assert_eq!(rows_for_key(&pool, DUPLICATE_KEY).await, vec![fx.canonical]);
    assert_eq!(rows_for_key(&pool, CANONICAL_KEY).await, vec![fx.canonical]);
    assert_eq!(events(&pool, "paper.merge").await, 1);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&manifest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the manifest is owner-only");
    }
    let text = std::fs::read_to_string(&manifest).unwrap();
    assert!(text.lines().last().unwrap().contains("committed"), "{text}");

    // A second merge of the same pair is refused (already retired).
    let again = run_with(
        &["merge-papers", "--duplicate", &dup, "--canonical", &canon],
        &dsn,
    );
    assert_eq!(again.code, 1, "{}", again.show());
    assert!(again.stdout.contains("already retired"), "{}", again.show());

    // A dry reversal changes nothing.
    let dry_rev = run_with(&["reverse-merge-papers", "--manifest", p(&manifest)], &dsn);
    assert_eq!(dry_rev.code, 0, "{}", dry_rev.show());
    assert_eq!(edges_naming(&pool, fx.duplicate).await, 0);
    assert_eq!(key_of(&pool, fx.duplicate).await, retired);

    // The edge the merge closed got another window since: the reversal would
    // re-point it but leave the window, so it says so and exits 3.
    for (shift, code) in [("1 hour", 3), ("-1 hour", 0)] {
        sqlx::query("UPDATE edges SET valid_to = valid_to + $2::text::interval WHERE id = $1")
            .bind(fx.ingested)
            .bind(shift)
            .execute(&pool)
            .await
            .unwrap();
        let r = run_with(&["reverse-merge-papers", "--manifest", p(&manifest)], &dsn);
        assert_eq!(r.code, code, "{shift}: {}", r.show());
        assert_eq!(
            r.stdout.contains("1 with a window changed since"),
            code == 3,
            "{shift}: {}",
            r.show()
        );
    }

    let rev = run_with(
        &[
            "reverse-merge-papers",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
        &dsn,
    );
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout.contains("5 re-pointed back (1 re-opened)"),
        "{}",
        rev.show()
    );
    assert!(
        in_force(&pool, fx.ingested).await,
        "the reversal re-opens the edge the merge closed"
    );
    assert!(
        !in_force(&pool, fx.retracted).await,
        "a retracted edge stays so"
    );
    assert_eq!(
        tenancy(&pool, &moved).await,
        tenancy_before,
        "the reversal keeps every edge's tenancy"
    );
    assert_eq!(edges_naming(&pool, fx.duplicate).await, 5);
    assert_eq!(edge_end(&pool, fx.authored).await.1, fx.duplicate);
    assert_eq!(edge_end(&pool, fx.asserts).await.0, fx.duplicate);
    assert_eq!(key_of(&pool, fx.duplicate).await, DUPLICATE_KEY);
    assert_eq!(
        key_audit(&pool, fx.duplicate).await.len(),
        2,
        "the restore is audited"
    );
    assert_eq!(events(&pool, "paper.merge_reverse").await, 1);

    // A second reversal changes nothing.
    let rev2 = run_with(
        &[
            "reverse-merge-papers",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
        &dsn,
    );
    assert_eq!(rev2.code, 3, "{}", rev2.show());
    assert!(rev2.stdout.contains("0 re-pointed back"), "{}", rev2.show());
    assert!(rev2.stdout.contains("not restored"), "{}", rev2.show());
    assert_eq!(events(&pool, "paper.merge_reverse").await, 1);
    drop_login(&pool, &login).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_that_is_not_one_document_in_one_scope_is_refused(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (_, group) = fixture::seed_agent_with_group(&pool, "merge-group").await;
    let canonical = paper(&pool, CANONICAL_KEY, "public", WORLD).await;
    // Another scope: a group's copy of the same document.
    let private = paper(&pool, DUPLICATE_KEY, "group", group).await;
    // Another document.
    let other_doc = paper(&pool, "10.48550/arXiv.2601.09999", "public", WORLD).await;
    // A licensed duplicate.
    let licensed = paper(&pool, "arXiv:2601.04321", "public", WORLD).await;
    sqlx::query("UPDATE papers SET licence = 'CC-BY-4.0' WHERE id = $1")
        .bind(licensed)
        .execute(&pool)
        .await
        .unwrap();
    let canon = canonical.to_string();
    for (dup, why) in [
        (private, "different scopes"),
        (other_doc, "do not name one document"),
        (licensed, "carries the licence"),
    ] {
        let d = dup.to_string();
        let dry = run_with(
            &["merge-papers", "--duplicate", &d, "--canonical", &canon],
            &dsn,
        );
        assert_eq!(dry.code, 1, "{why}: {}", dry.show());
        assert!(
            dry.stdout.contains("REFUSED") && dry.stdout.contains(why),
            "{}",
            dry.show()
        );
        let manifest = scratch("refused.jsonl");
        let apply = run_with(
            &[
                "merge-papers",
                "--duplicate",
                &d,
                "--canonical",
                &canon,
                "--apply",
                "--confirm-count",
                "0",
                "--manifest-out",
                p(&manifest),
                "--reason",
                "publication_record",
            ],
            &dsn,
        );
        assert_eq!(apply.code, 1, "{why}: {}", apply.show());
        assert!(!manifest.exists());
        assert!(
            !key_of(&pool, dup).await.starts_with("urn:epigraph:merged:"),
            "{why}: nothing retired"
        );
    }
    assert_eq!(events(&pool, "paper.merge").await, 0);
    drop_login(&pool, &login).await;
}

/// Another paper's row was merged INTO the duplicate (`paper_merges`, a
/// publicize or share). Reverting that merge re-points its edges only while
/// they still name the duplicate, so folding the duplicate into the canonical
/// row would strand it: while such a merge is in force the pair is refused,
/// naming the merge, with nothing written. Once it is reverted the same merge
/// applies.
///
/// Verified to fail without the refusal: the dry run lists none and the apply
/// merges the pair.
#[sqlx::test(migrations = "../../migrations")]
async fn a_duplicate_that_received_an_unreverted_merge_is_refused(pool: PgPool) {
    let fx = seed(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "merge-earlier").await;
    let earlier = paper(&pool, "urn:epigraph:paper-merged:earlier", "group", group).await;
    let merge: Uuid = sqlx::query_scalar(
        "INSERT INTO paper_merges (act, merged_paper_id, merged_into, old_doi, retired_doi, \
                                   from_group_id, to_group_id, principal_id, reason, \
                                   moved_edges, closed_edges, records_copied, disagreements, \
                                   correction_audit_id) \
         VALUES ('publicize', $1, $2, $3, 'urn:epigraph:paper-merged:earlier', $4, NULL, $5, \
                 'an earlier merge', '[]', '[]', '{}', '{}', gen_random_uuid()) RETURNING id",
    )
    .bind(earlier)
    .bind(fx.duplicate)
    .bind(DUPLICATE_KEY)
    .bind(group)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("a merge into the duplicate");
    let (role, dsn) = maintenance_login(&pool).await;
    let (dup, canon) = (fx.duplicate.to_string(), fx.canonical.to_string());
    let before = edges_naming(&pool, fx.duplicate).await;
    let pair = ["merge-papers", "--duplicate", &dup, "--canonical", &canon];

    let dry = run_with(&pair, &dsn);
    assert!(
        dry.stdout.contains("REFUSED: ") && dry.stdout.contains(&merge.to_string()),
        "the dry run names the merge; {}",
        dry.show()
    );
    let manifest = scratch("earlier.jsonl");
    let count = before.to_string();
    let apply: Vec<&str> = pair
        .iter()
        .copied()
        .chain([
            "--apply",
            "--confirm-count",
            &count,
            "--reason",
            "publication_record",
            "--manifest-out",
            p(&manifest),
        ])
        .collect();
    let refused = run_with(&apply, &dsn);
    assert_ne!(refused.code, 0, "{}", refused.show());
    assert_eq!(key_of(&pool, fx.duplicate).await, DUPLICATE_KEY);
    assert_eq!(edges_naming(&pool, fx.duplicate).await, before);
    assert_eq!(events(&pool, "paper.merge").await, 0);

    // The control: the same pair, once that merge is no longer in force.
    sqlx::query("UPDATE paper_merges SET reverted_at = now() WHERE id = $1")
        .bind(merge)
        .execute(&pool)
        .await
        .expect("the earlier merge is reverted");
    let applied = run_with(&apply, &dsn);
    drop_login(&pool, &role).await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert_eq!(edges_naming(&pool, fx.duplicate).await, 0);
}

/// `(marked_at, audit_id)` of `paper`'s unresolved-key mark, if any.
async fn unresolved_mark(pool: &PgPool, paper: Uuid) -> Option<(String, Uuid)> {
    sqlx::query_as("SELECT marked_at::text, audit_id FROM paper_key_unresolved WHERE paper_id = $1")
        .bind(paper)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// The retirement's key correction (376's `epigraph_correct_paper_doi`)
/// deletes the duplicate's unresolved-key mark. The dry run must say so, the
/// manifest must record it, and the reversal must put back the same mark.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unresolved_key_mark_is_recorded_and_the_reversal_restores_it(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let canonical = paper(&pool, CANONICAL_KEY, "public", WORLD).await;
    let duplicate = paper(&pool, DUPLICATE_KEY, "public", WORLD).await;
    let _: Uuid = sqlx::query_scalar("SELECT epigraph_mark_paper_key_unresolved($1, 'probe')")
        .bind(duplicate)
        .fetch_one(&pool)
        .await
        .expect("mark the duplicate's key unresolved");
    let mark = unresolved_mark(&pool, duplicate).await.expect("marked");
    let (dup, canon) = (duplicate.to_string(), canonical.to_string());

    let dry = run_with(
        &["merge-papers", "--duplicate", &dup, "--canonical", &canon],
        &dsn,
    );
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("marked unresolved") && dry.stdout.contains(&mark.1.to_string()),
        "the dry run names the mark the merge clears: {}",
        dry.show()
    );

    let manifest = scratch("merge-mark.jsonl");
    let run = run_with(
        &[
            "merge-papers",
            "--duplicate",
            &dup,
            "--canonical",
            &canon,
            "--apply",
            "--confirm-count",
            "0",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "publication_record",
        ],
        &dsn,
    );
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(
        unresolved_mark(&pool, duplicate).await,
        None,
        "the re-key clears the mark"
    );
    let text = std::fs::read_to_string(&manifest).unwrap();
    assert!(text.contains("\"unresolved_mark\""), "{text}");

    let rev = run_with(
        &[
            "reverse-merge-papers",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
        &dsn,
    );
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(key_of(&pool, duplicate).await, DUPLICATE_KEY);
    assert_eq!(
        unresolved_mark(&pool, duplicate).await,
        Some(mark),
        "the reversal restores the same mark: {}",
        rev.show()
    );
    drop_login(&pool, &login).await;
}

/// An `agent -rel-> paper` row marked by `by`'s ingest, naming `replaces` as
/// the author it replaced, written `age_days` ago; retracted `closed_days`
/// ago when given.
async fn author_row(
    pool: &PgPool,
    (agent, rel, paper): (Uuid, &str, Uuid),
    by: Uuid,
    replaces: Option<Uuid>,
    age_days: i32,
    closed_days: Option<i32>,
) -> Uuid {
    let mut props = serde_json::json!({
        "ingest_written": {"tool": "ingest_document", "by": by.to_string()}
    });
    if let Some(x) = replaces {
        props[epigraph_db::AUTHORED_REPLACES_KEY] = serde_json::json!(x.to_string());
    }
    let mut tx = pool.begin().await.unwrap();
    for setting in [
        INGEST_WRITTEN_SETTING,
        epigraph_db::INGEST_AUTHORSHIP_SETTING,
    ] {
        sqlx::query("SELECT set_config($1, 'on', true)")
            .bind(setting)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, created_at, valid_to) \
         VALUES ($1, 'agent', $2, 'paper', $3, $4, now() - make_interval(days => $5), \
                 now() - make_interval(days => $6)) \
         RETURNING id",
    )
    .bind(agent)
    .bind(paper)
    .bind(rel)
    .bind(&props)
    .bind(age_days)
    .bind(closed_days)
    .fetch_one(&mut *tx)
    .await
    .expect("author row");
    tx.commit().await.unwrap();
    id
}

/// An operator's replacement record also says WHOM it replaced, so the merge
/// closes one only beside a canonical record of the same replaced author
/// that is no older. The duplicate's record of ANOTHER removed author stays
/// in force, and that author's credit is still withheld on the canonical row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_keeps_replacement_records_that_name_different_removed_authors(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let record = epigraph_db::AUTHOR_REPLACEMENT_RELATIONSHIP;
    let (by, _) = fixture::seed_agent_with_group(&pool, "merge-replacer").await;
    let canonical = paper(&pool, CANONICAL_KEY, "public", WORLD).await;
    let duplicate = paper(&pool, DUPLICATE_KEY, "public", WORLD).await;
    let mut agents = Vec::new();
    for i in 0..7 {
        let (a, _) = fixture::seed_agent_with_group(&pool, &format!("merge-author-{i}")).await;
        agents.push(a);
    }
    let (y, y2, y3) = (agents[0], agents[1], agents[2]);
    let (x1, x2, x3, x4) = (agents[3], agents[4], agents[5], agents[6]);

    // `y` stands on both rows, and replaced x1 on the canonical one, x2 on
    // the duplicate.
    author_row(&pool, (y, "authored", canonical), by, None, 9, None).await;
    let plain = author_row(&pool, (y, "authored", duplicate), by, None, 9, None).await;
    author_row(&pool, (x1, "authored", canonical), by, None, 9, Some(5)).await;
    author_row(&pool, (x2, "authored", duplicate), by, None, 9, Some(5)).await;
    let kept = author_row(&pool, (y, record, canonical), by, Some(x1), 5, None).await;
    let other_removed = author_row(&pool, (y, record, duplicate), by, Some(x2), 5, None).await;
    // The same replaced author on both rows: the canonical record is newer
    // for x3 and older for x4.
    author_row(&pool, (y, record, canonical), by, Some(x3), 3, None).await;
    let same_older = author_row(&pool, (y, record, duplicate), by, Some(x3), 4, None).await;
    author_row(&pool, (y, record, canonical), by, Some(x4), 4, None).await;
    let same_newer = author_row(&pool, (y, record, duplicate), by, Some(x4), 3, None).await;
    // The key on the `authored` row itself, beside a plain row and the
    // reverse.
    author_row(&pool, (y2, "authored", canonical), by, None, 5, None).await;
    let keyed = author_row(&pool, (y2, "authored", duplicate), by, Some(x3), 5, None).await;
    author_row(&pool, (y3, "authored", canonical), by, Some(x4), 5, None).await;
    let beside_keyed = author_row(&pool, (y3, "authored", duplicate), by, None, 5, None).await;

    let (dup, canon) = (duplicate.to_string(), canonical.to_string());
    let dry = run_with(
        &["merge-papers", "--duplicate", &dup, "--canonical", &canon],
        &dsn,
    );
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("parallel: 3 in-force edge(s)"),
        "{}",
        dry.show()
    );
    let manifest = scratch("merge-replacements.jsonl");
    let count = to_move(&dry.stdout);
    let apply = run_with(
        &[
            "merge-papers",
            "--duplicate",
            &dup,
            "--canonical",
            &canon,
            "--apply",
            "--confirm-count",
            &count,
            "--manifest-out",
            p(&manifest),
            "--reason",
            "publication_record",
        ],
        &dsn,
    );
    assert_eq!(apply.code, 0, "{}", apply.show());

    for (edge, open, what) in [
        (kept, true, "the canonical row's own record"),
        (other_removed, true, "a record of another removed author"),
        (same_older, false, "the same replacement, held no older"),
        (
            same_newer,
            true,
            "the same author, but the canonical record is older",
        ),
        (
            keyed,
            true,
            "an authored row naming a removed author, beside a plain one",
        ),
        (
            beside_keyed,
            false,
            "a plain authored row beside a keyed one",
        ),
        (plain, false, "a plain authored row beside a plain one"),
    ] {
        assert_eq!(in_force(&pool, edge).await, open, "{what}");
        assert_eq!(edge_end(&pool, edge).await.1, canonical, "{what}");
    }
    let (_maintenance, viewer) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let mut withheld =
        epigraph_db::PaperRepository::retracted_author_ids_conn(&mut conn, &viewer, canonical)
            .await
            .expect("withheld authors");
    withheld.sort_unstable();
    let mut want = vec![x1, x2];
    want.sort_unstable();
    assert_eq!(withheld, want, "both removed authors stay uncredited");
    // `y2` keeps two in-force rows after the merge.
    let listed =
        epigraph_db::PaperRepository::list_authors_by(&mut *conn, &viewer, canonical, by, 10)
            .await
            .expect("listed authors");
    let mut listed: Vec<Uuid> = listed.iter().map(|a| a.agent_id).collect();
    listed.sort_unstable();
    let mut want = vec![y, y2, y3];
    want.sort_unstable();
    assert_eq!(listed, want, "each standing author is listed once");
    drop(conn);
    drop_login(&pool, &login).await;
}

/// `--reason` is one of the codes of `epigraph_paper_merge_reasons('merge')`,
/// checked before any connection; a dry run may leave it out. What was given is
/// not repeated. Mutation: a code added, removed or moved in the list; the
/// check made under `--apply` only, or dropped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_merge_takes_a_reason_code(pool: PgPool) {
    use epigraph_cli::operator::merge_papers::{validate, Options, REASONS};
    let sql: Vec<String> =
        sqlx::query_scalar("SELECT unnest(public.epigraph_paper_merge_reasons('merge'))")
            .fetch_all(&pool)
            .await
            .expect("codes");
    assert_eq!(sql, REASONS);
    let given = |reason: &str, apply: bool| Options {
        duplicate: Uuid::from_u128(1),
        canonical: Uuid::from_u128(2),
        apply,
        confirm_count: Some(0),
        manifest_out: Some(scratch("reason-code")),
        reason: reason.into(),
        lock_timeout: "5s".into(),
    };
    for apply in [false, true] {
        for code in REASONS {
            validate(&given(code, apply)).expect(code);
        }
        for text in [
            "as Bo Farrant wrote",
            " ",
            " same_document_key",
            "same_orcid",
        ] {
            let e = validate(&given(text, apply)).expect_err(text).to_string();
            assert!(e.contains(&REASONS.join(", ")), "{e}");
            assert!(!e.contains("Farrant") && !e.contains("same_orcid"), "{e}");
        }
    }
    validate(&given("", false)).expect("a dry run needs none");
    validate(&given("", true)).expect_err("a merge needs one");
}
