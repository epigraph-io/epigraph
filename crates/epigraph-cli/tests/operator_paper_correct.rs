//! `epigraph-operator paper-correct` (backlog 75b37199), driven through the
//! real binary against a `#[sqlx::test]` database migrated 001 -> head, on a
//! REAL `NOSUPERUSER` maintenance login: migration 376 grants EXECUTE on
//! `epigraph_correct_paper_metadata` to `epigraph_maintenance` only, so a
//! superuser DSN would prove nothing about the grant.
//!
//! Pinned: a dry run calls the definer and rolls back, so the paper keeps its
//! title and NO audit row is written; `--apply` changes the title (the journal
//! untouched) and writes exactly one `metadata.correct` audit row with both
//! values before and after; a definer refusal (a call that changes nothing)
//! exits 1 with nothing written; `--help` says the verb is maintenance-only.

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

fn run_with(args: &[&str], dsn: Option<&str>) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env_remove(DSN_ENV);
    if let Some(dsn) = dsn {
        cmd.env(DSN_ENV, dsn);
    }
    let out = cmd.output().expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("paper_correct_maint_{}", Uuid::new_v4().simple());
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

async fn paper(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, journal, visibility, owner_group_id) \
         VALUES ($1, 'A Wrong Title', 'Journal of Fixtures', 'public', \
                 '00000000-0000-0000-0000-000000000000') RETURNING id",
    )
    .bind(format!("10.5555/paper-correct.{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .expect("paper")
}

async fn state(pool: &PgPool, id: Uuid) -> (Option<String>, Option<String>) {
    sqlx::query_as("SELECT title, journal FROM papers WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("state")
}

type AuditRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

async fn audit(pool: &PgPool, id: Uuid) -> Vec<AuditRow> {
    sqlx::query_as(
        "SELECT act, old_title, new_title, old_journal, new_journal, reason \
           FROM paper_correction_audit WHERE paper_id = $1 ORDER BY at",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("audit")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_writes_nothing_and_apply_corrects_with_one_audit_row(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let id = paper(&pool).await;
    let pid = id.to_string();
    let base = [
        "paper-correct",
        "--paper",
        pid.as_str(),
        "--title",
        "The Right Title",
        "--reason",
        "title as printed on the article",
    ];

    let dry = run_with(&base, Some(&dsn));
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("title: \"A Wrong Title\" -> \"The Right Title\""),
        "the dry run prints old -> new:\n{}",
        dry.show()
    );
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert_eq!(
        state(&pool, id).await,
        (
            Some("A Wrong Title".to_string()),
            Some("Journal of Fixtures".to_string())
        ),
        "a dry run changes nothing"
    );
    assert!(
        audit(&pool, id).await.is_empty(),
        "a dry run writes no audit row"
    );

    let mut applied = base.to_vec();
    applied.push("--apply");
    let run = run_with(&applied, Some(&dsn));
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(run.stdout.contains("APPLIED"), "{}", run.show());
    assert_eq!(
        state(&pool, id).await,
        (
            Some("The Right Title".to_string()),
            Some("Journal of Fixtures".to_string())
        ),
        "--apply changes the title and leaves the journal"
    );
    assert_eq!(
        audit(&pool, id).await,
        vec![(
            "metadata.correct".to_string(),
            Some("A Wrong Title".to_string()),
            Some("The Right Title".to_string()),
            Some("Journal of Fixtures".to_string()),
            Some("Journal of Fixtures".to_string()),
            "title as printed on the article".to_string(),
        )],
        "exactly one audit row, with both fields before and after"
    );

    // The same call again changes nothing: the definer refuses (PMC05), the
    // verb exits 1, and nothing more is written.
    let again = run_with(&applied, Some(&dsn));
    assert_eq!(again.code, 1, "{}", again.show());
    assert!(again.stderr.contains("PMC05"), "{}", again.show());
    assert_eq!(audit(&pool, id).await.len(), 1, "no second audit row");

    drop_login(&pool, &login).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_paper_is_refused_with_nothing_written(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let missing = Uuid::new_v4().to_string();
    let run = run_with(
        &[
            "paper-correct",
            "--paper",
            &missing,
            "--journal",
            "Another Journal",
            "--reason",
            "probe",
            "--apply",
        ],
        Some(&dsn),
    );
    assert_eq!(run.code, 1, "{}", run.show());
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM paper_correction_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    drop_login(&pool, &login).await;
}

#[test]
fn help_says_paper_correct_is_maintenance_only() {
    let out = Command::new(BIN)
        .args(["paper-correct", "--help"])
        .env_remove("DATABASE_URL")
        .env_remove(DSN_ENV)
        .output()
        .expect("spawn epigraph-operator");
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{help}");
    assert!(
        help.trim_start()
            .starts_with("Correct a paper's title or journal"),
        "{help}"
    );
    assert!(help.contains("MAINTENANCE-ONLY"), "{help}");
    assert!(help.contains(DSN_ENV), "{help}");
}

#[test]
fn neither_field_is_refused_before_any_connection() {
    let id = Uuid::new_v4().to_string();
    let run = run_with(
        &["paper-correct", "--paper", &id, "--reason", "probe"],
        None,
    );
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(
        run.stderr.contains("--title and/or --journal"),
        "{}",
        run.show()
    );
}
