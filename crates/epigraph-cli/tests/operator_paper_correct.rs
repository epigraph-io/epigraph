//! `epigraph-operator paper-correct` (backlog 75b37199, 0827d7c5), driven through the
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
//! `--doi` goes through `epigraph_correct_paper_doi` the same way: a dry run
//! writes nothing, `--apply` writes one `doi.correct` row, a key another paper
//! holds or a resolver-prefixed one is refused, and `--doi` with `--title` is
//! one transaction that a refusal of either half undoes.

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

async fn key(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT doi FROM papers WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("key")
}

/// Every audit row of `id`: act, old and new key, new title, reason.
async fn acts(
    pool: &PgPool,
    id: Uuid,
) -> Vec<(
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
)> {
    sqlx::query_as(
        "SELECT act, old_doi, new_doi, new_title, reason \
           FROM paper_correction_audit WHERE paper_id = $1 ORDER BY act",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("acts")
}

fn correct(dsn: &str, id: Uuid, extra: &[&str]) -> Run {
    let id = id.to_string();
    let mut args = vec!["paper-correct", "--paper", &id, "--reason", "as printed"];
    args.extend(extra);
    run_with(&args, Some(dsn))
}

#[sqlx::test(migrations = "../../migrations")]
async fn doi_dry_run_writes_nothing_and_apply_writes_one_doi_row(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let id = paper(&pool).await;
    let old = key(&pool, id).await;
    let new = "10.5555/the-right-key";

    let dry = correct(&dsn, id, &["--doi", new]);
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains(&format!("doi: {old:?} -> {new:?}")),
        "{}",
        dry.show()
    );
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert_eq!(key(&pool, id).await, old, "a dry run keeps the key");
    assert!(acts(&pool, id).await.is_empty(), "and writes no audit row");

    let run = correct(&dsn, id, &["--doi", new, "--apply"]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(run.stdout.contains("act doi.correct"), "{}", run.show());
    assert_eq!(key(&pool, id).await, new);
    assert_eq!(
        state(&pool, id).await,
        (
            Some("A Wrong Title".to_string()),
            Some("Journal of Fixtures".to_string())
        ),
        "--doi alone leaves the title and journal"
    );
    assert_eq!(
        acts(&pool, id).await,
        vec![(
            "doi.correct".to_string(),
            Some(old),
            Some(new.to_string()),
            None,
            "as printed".to_string()
        )],
    );
    drop_login(&pool, &login).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_doi_and_a_title_are_corrected_together_or_not_at_all(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let id = paper(&pool).await;
    let old = key(&pool, id).await;
    let untouched = (
        Some("A Wrong Title".to_string()),
        Some("Journal of Fixtures".to_string()),
    );

    // The title half changes nothing (PMC05) after the key half succeeded.
    let r = correct(
        &dsn,
        id,
        &[
            "--doi",
            "10.5555/right",
            "--title",
            "A Wrong Title",
            "--apply",
        ],
    );
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("PMC05"), "{}", r.show());
    assert!(!r.stdout.contains("APPLIED"), "{}", r.show());
    assert_eq!(key(&pool, id).await, old, "the key half is undone");

    // The key half is refused: another paper holds it, or it is not bare.
    let held = key(&pool, paper(&pool).await).await;
    for (doi, code) in [
        (held.as_str(), "PKC07"),
        ("https://doi.org/10.5555/right", "give 10.5555/right;"),
    ] {
        let r = correct(&dsn, id, &["--doi", doi, "--title", "Right", "--apply"]);
        assert_eq!(r.code, 1, "{}", r.show());
        assert!(r.stderr.contains(code), "{}", r.show());
    }
    assert_eq!(key(&pool, id).await, old);
    assert_eq!(state(&pool, id).await, untouched);
    assert!(acts(&pool, id).await.is_empty(), "no audit row survives");

    let r = correct(
        &dsn,
        id,
        &["--doi", "10.5555/right", "--title", "Right", "--apply"],
    );
    assert_eq!(r.code, 0, "{}", r.show());
    let got = acts(&pool, id).await;
    assert_eq!(
        got.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(),
        ["doi.correct", "metadata.correct"]
    );
    assert_eq!(key(&pool, id).await, "10.5555/right");
    assert_eq!(state(&pool, id).await.0.as_deref(), Some("Right"));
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
            .starts_with("Correct a paper's DOI, title or journal"),
        "{help}"
    );
    assert!(help.contains("MAINTENANCE-ONLY"), "{help}");
    assert!(help.contains(DSN_ENV), "{help}");
}

#[test]
fn no_field_is_refused_before_any_connection() {
    let id = Uuid::new_v4().to_string();
    let run = run_with(
        &["paper-correct", "--paper", &id, "--reason", "probe"],
        None,
    );
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(
        run.stderr.contains("--doi, --title and/or --journal"),
        "{}",
        run.show()
    );
}

async fn set_key(pool: &PgPool, id: Uuid, doi: &str) {
    sqlx::query("UPDATE papers SET doi = $2 WHERE id = $1")
        .bind(id)
        .bind(doi)
        .execute(pool)
        .await
        .expect("set the key");
}

/// `--doi` is taken only as a bare DOI in its stored form, and the refusal, made
/// before any connection, says which form to give.
#[test]
fn a_doi_not_in_its_stored_form_is_refused_with_the_form_to_give() {
    let arxiv = "give 10.48550/arXiv.2401.12345;";
    let bare = "give the bare form 10.<registrant>/<suffix>";
    for (doi, says) in [
        ("2401.12345", arxiv),
        ("arXiv:2401.12345", arxiv),
        ("10.48550/arXiv.2401.12345v2", arxiv),
        ("10.48550/ARXIV.2401.12345", arxiv),
        ("https://doi.org/10.5555/x", "give 10.5555/x;"),
        (" 10.5555/x", "give 10.5555/x;"),
        ("foo", bare),
        ("10.1016", bare),
        ("", bare),
    ] {
        let r = correct(
            "postgres://nobody@127.0.0.1:1/none",
            Uuid::new_v4(),
            &["--doi", doi, "--apply"],
        );
        assert_eq!(r.code, 1, "{doi:?}: {}", r.show());
        assert!(r.stderr.contains(says), "{doi:?}: {}", r.show());
    }
}

/// A key another paper of the same scope holds is refused whatever spelling that
/// paper stores it in. The same key in another scope is allowed, and noted; a
/// bare arXiv id with no twin is corrected.
#[sqlx::test(migrations = "../../migrations")]
async fn a_key_another_paper_holds_in_any_spelling_is_refused(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (id, twin) = (paper(&pool).await, paper(&pool).await);
    let old = "10.48550/arXiv.2401.12345v2";
    let new = "10.48550/arXiv.2401.12345";
    set_key(&pool, id, old).await;
    for stored in [
        new,
        "10.48550/arXiv.2401.12345v1",
        "2401.12345",
        "https://arxiv.org/abs/2401.12345v3",
    ] {
        set_key(&pool, twin, stored).await;
        for mode in [&["--doi", new][..], &["--doi", new, "--apply"]] {
            let r = correct(&dsn, id, mode);
            assert_eq!(r.code, 1, "{stored:?}: {}", r.show());
            assert!(
                r.stderr
                    .contains(&format!("paper {twin} of the same scope")),
                "{stored:?}: {}",
                r.show()
            );
        }
        assert_eq!(key(&pool, id).await, old, "{stored:?}");
    }
    assert!(acts(&pool, id).await.is_empty(), "no audit row survives");

    // Neither a longer id nor another scope's row is the same key here.
    let (_, group) = viewer_fixture::seed_agent_with_group(&pool, "private-paper").await;
    let private = paper(&pool).await;
    sqlx::query("UPDATE papers SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(private)
        .bind(group)
        .execute(&pool)
        .await
        .expect("a private paper");
    set_key(&pool, private, new).await;
    set_key(&pool, twin, "10.5555/arXiv.2401.123456").await;
    set_key(&pool, id, "2401.12345").await;
    let r = correct(&dsn, id, &["--doi", new, "--apply"]);
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains(&format!("NOTE: paper {private}, in another scope")),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("visibility public)"), "{}", r.show());
    assert!(!r.stdout.contains(&twin.to_string()), "{}", r.show());
    assert_eq!(key(&pool, id).await, new);
    drop_login(&pool, &login).await;
}
