//! `epigraph-operator author-orcid-report` (backlog def105f5), driven through
//! the real binary on the maintenance DSN against a `#[sqlx::test]` database
//! migrated 001 -> head.

mod viewer_fixture;

use epigraph_db::AuthorRecord;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

async fn report(pool: &PgPool, args: &[&str]) -> Value {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .arg("author-orcid-report")
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .output()
        .expect("spawn epigraph-operator");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

async fn paper(pool: &PgPool, key: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A Synthetic Preprint', 'public', \
                 '00000000-0000-0000-0000-000000000000') RETURNING id",
    )
    .bind(key)
    .fetch_one(pool)
    .await
    .expect("paper")
}

async fn author(pool: &PgPool, stated: Option<&str>) -> Uuid {
    let (id, _) = fixture::seed_agent_with_group(pool, "orcid-report").await;
    sqlx::query("UPDATE agents SET orcid = $2 WHERE id = $1")
        .bind(id)
        .bind(stated)
        .execute(pool)
        .await
        .expect("profile");
    id
}

/// An ingest's `authored` edge, as the document walk writes it.
async fn authored(
    pool: &PgPool,
    agent: Uuid,
    paper: Uuid,
    position: i64,
    record: Option<AuthorRecord>,
) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    let (row, _) = epigraph_db::create_ingest_author_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        Uuid::nil(),
        agent,
        paper,
        Some(json!({"position": position, "role": "author", "affiliations": []})),
        record.as_ref(),
    )
    .await
    .expect("authored edge");
    tx.commit().await.expect("commit");
    row.id
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_report_counts_papers_by_their_authors_recorded_orcids(pool: PgPool) {
    let orcid = |o: &str| {
        Some(AuthorRecord::Orcid {
            orcid: o.to_string(),
            spelling: "Ada Quill".to_string(),
        })
    };
    let known = author(&pool, None).await;
    let states_one = author(&pool, Some("0000-0001-5109-3700")).await;
    let by_name = author(&pool, None).await;

    let all = paper(&pool, "10.5555/orcid-report.all").await;
    authored(&pool, known, all, 0, orcid("0000-0002-1825-0097")).await;
    // Known by ORCID from the other paper; listed second here.
    let some = paper(&pool, "10.5555/orcid-report.some").await;
    authored(&pool, known, some, 1, None).await;
    authored(&pool, states_one, some, 0, None).await;
    let none = paper(&pool, "10.5555/orcid-report.none").await;
    authored(&pool, by_name, none, 1, None).await;
    authored(&pool, states_one, none, 0, None).await;
    paper(&pool, "10.5555/orcid-report.zero").await;
    let other_key = paper(&pool, "urn:orcid-report").await;
    authored(&pool, by_name, other_key, 0, None).await;
    // An authorship no longer in force lists nobody.
    let ended = authored(&pool, by_name, all, 1, None).await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica role");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(ended)
        .execute(&mut *tx)
        .await
        .expect("end it");
    tx.commit().await.expect("commit");

    let r = report(&pool, &[]).await;
    let want = json!({
        "papers_with_doi": 4,
        "papers_without_authors": 1,
        "papers_all_authors_have_orcid": 1,
        "papers_some_authors_have_orcid": 1,
        "papers_no_author_has_orcid": 1,
        "authors": 3,
        "authors_with_orcid": 1,
        "authors_without_orcid": 2,
        "stated_on_profile_only": 1,
        "papers": [
            {"paper_id": none, "doi": "10.5555/orcid-report.none", "authors": 2,
             "without_orcid": [states_one, by_name]},
            {"paper_id": some, "doi": "10.5555/orcid-report.some", "authors": 2,
             "without_orcid": [states_one]},
        ],
        "papers_not_listed": 0,
    });
    assert_eq!(r, want);

    let r = report(&pool, &["--limit", "1"]).await;
    assert_eq!(r["papers"].as_array().map(Vec::len), Some(1));
    assert_eq!(r["papers_not_listed"], 1);
}
