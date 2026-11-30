//! Migration 376 (backlog 3be6b9f1): an operator corrects a `papers` row's
//! title and journal through the audited maintenance definer
//! `epigraph_correct_paper_metadata`, which writes one `metadata.correct`
//! row of `paper_correction_audit` with both fields before and after.
//!
//! Operator calls run on a pool whose connections are `SET SESSION
//! AUTHORIZATION epigraph_maintenance`; application calls on an
//! `epigraph_app` pool stamped (session scope) as a seeded agent writing its
//! own group, so the 42501 there is the EXECUTE privilege, not an unstamped
//! session's row security. Fixtures are seeded and read back on the
//! superuser pool. Every refusal is checked for its code, for the paper row
//! left as it was, and for no audit row written.
//!
//! # Verified to fail
//!
//! Without the definer every test fails (it does not exist; measured on the
//! tree before this commit). Each mutation of 376 below was measured;
//! mutations aimed at different tests shared a run, and each failure message
//! names its case:
//!
//! * EXECUTE granted to `epigraph_app`: fails
//!   `the_app_role_cannot_correct_paper_metadata` (the call succeeds) and
//!   `the_metadata_definer_is_a_maintenance_owned_definer`.
//! * the audit INSERT writing no row: fails
//!   `the_maintenance_role_corrects_title_and_journal_and_audits_each`.
//! * the no-change refusal (PMC05) removed: fails
//!   `each_metadata_refusal_changes_nothing`.
//! * the blank/padded value refusal (PMC03) removed: fails
//!   `each_metadata_refusal_changes_nothing`.
//! * the audit INSERT recording NULL for the principal: fails
//!   `a_group_papers_metadata_is_corrected_with_the_stamped_principal`.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

/// An `epigraph_app` pool stamped, for the whole session, as a seeded agent
/// that reads and writes its own group (the five GUCs `ScopedPool` stamps).
async fn app_pool(pool: &PgPool) -> PgPool {
    use sqlx::Executor;
    let (agent, group) = fixture::seed_agent_with_group(pool, "pmc-app").await;
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_app")
                    .await?;
                sqlx::query(
                    "SELECT set_config('epigraph.group_ids', $1, false), \
                            set_config('epigraph.writable_group_ids', $1, false), \
                            set_config('epigraph.principal_id', $2, false), \
                            set_config('epigraph.elevation_id', '', false), \
                            set_config('epigraph.family_id', '', false)",
                )
                .bind(group.to_string())
                .bind(agent.to_string())
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("stamped app pool")
}

/// A pool whose connections are `SET SESSION AUTHORIZATION epigraph_maintenance`.
async fn maintenance_pool(pool: &PgPool) -> PgPool {
    use sqlx::Executor;
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_maintenance")
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("maintenance pool")
}

/// The SQLSTATE and message of an expected database error.
fn refusal<T: std::fmt::Debug>(r: Result<T, sqlx::Error>) -> (String, String) {
    match r {
        Ok(v) => panic!("expected a database error, got Ok({v:?})"),
        Err(e) => {
            let d = e
                .as_database_error()
                .unwrap_or_else(|| panic!("expected a database error, got {e:?}"));
            (
                d.code().map(|c| c.to_string()).unwrap_or_default(),
                d.message().to_string(),
            )
        }
    }
}

async fn seed_paper(pool: &PgPool, doi: &str) -> Uuid {
    let world = fixture::world_group(pool).await;
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, journal, visibility, owner_group_id) \
         VALUES ($1, 'Old title', 'Old journal', 'public', $2) RETURNING id",
    )
    .bind(doi)
    .bind(world)
    .fetch_one(pool)
    .await
    .expect("seed paper")
}

async fn metadata_of(pool: &PgPool, paper: Uuid) -> (Option<String>, Option<String>) {
    sqlx::query_as("SELECT title, journal FROM papers WHERE id = $1")
        .bind(paper)
        .fetch_one(pool)
        .await
        .expect("metadata read")
}

/// `(act, paper_id, old_title, new_title, old_journal, new_journal, reason,
/// actor)` of every audit row, oldest first.
type AuditRow = (
    String,
    Uuid,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    String,
);

async fn audit_rows(pool: &PgPool) -> Vec<AuditRow> {
    sqlx::query_as(
        "SELECT act, paper_id, old_title, new_title, old_journal, new_journal, reason, actor \
           FROM paper_correction_audit ORDER BY at, id",
    )
    .fetch_all(pool)
    .await
    .expect("audit read")
}

async fn correct(
    pool: &PgPool,
    paper: Option<Uuid>,
    title: Option<&str>,
    journal: Option<&str>,
    reason: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT epigraph_correct_paper_metadata($1, $2, $3, $4)")
        .bind(paper)
        .bind(title)
        .bind(journal)
        .bind(reason)
        .fetch_one(pool)
        .await
}

fn s(v: &str) -> Option<String> {
    Some(v.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_maintenance_role_corrects_title_and_journal_and_audits_each(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pmc-ok").await;
    let maint = maintenance_pool(&pool).await;

    let first = correct(
        &maint,
        Some(paper),
        Some("New title"),
        None,
        Some("as printed"),
    )
    .await
    .expect("a title correction");
    assert_eq!(
        metadata_of(&pool, paper).await,
        (s("New title"), s("Old journal")),
        "a NULL journal is left as it is"
    );
    correct(
        &maint,
        Some(paper),
        None,
        Some("New journal"),
        Some("masthead"),
    )
    .await
    .expect("a journal correction");
    correct(
        &maint,
        Some(paper),
        Some("Final title"),
        Some("Final journal"),
        Some("errata"),
    )
    .await
    .expect("both at once");
    assert_eq!(
        metadata_of(&pool, paper).await,
        (s("Final title"), s("Final journal"))
    );

    let m = "epigraph_maintenance".to_string();
    assert_eq!(
        audit_rows(&pool).await,
        vec![
            (
                "metadata.correct".to_string(),
                paper,
                s("Old title"),
                s("New title"),
                s("Old journal"),
                s("Old journal"),
                "as printed".to_string(),
                m.clone(),
            ),
            (
                "metadata.correct".to_string(),
                paper,
                s("New title"),
                s("New title"),
                s("Old journal"),
                s("New journal"),
                "masthead".to_string(),
                m.clone(),
            ),
            (
                "metadata.correct".to_string(),
                paper,
                s("New title"),
                s("Final title"),
                s("New journal"),
                s("Final journal"),
                "errata".to_string(),
                m,
            ),
        ],
        "one audit row per call, with both fields before and after"
    );
    let first_id: Uuid =
        sqlx::query_scalar("SELECT id FROM paper_correction_audit WHERE reason = 'as printed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(first, first_id, "the definer returns its audit row");

    // A NULL field is set from NULL.
    let bare: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, visibility, owner_group_id) \
         SELECT '10.9999/pmc-bare', 'public', id FROM groups WHERE kind = 'world' \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    correct(&maint, Some(bare), None, Some("A journal"), Some("filled"))
        .await
        .expect("a journal set on a paper that had none");
    assert_eq!(metadata_of(&pool, bare).await, (None, s("A journal")));
}

/// `(what, paper, title, journal, reason, expected code)`.
type RefusalCase<'a> = (
    &'a str,
    Option<Uuid>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    &'a str,
);

#[sqlx::test(migrations = "../../migrations")]
async fn each_metadata_refusal_changes_nothing(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pmc-subject").await;
    let maint = maintenance_pool(&pool).await;
    let unknown = Uuid::new_v4();

    let cases: Vec<RefusalCase> = vec![
        ("no paper id", None, Some("T"), None, Some("r"), "PMC01"),
        ("NULL reason", Some(paper), Some("T"), None, None, "PMC02"),
        (
            "blank reason",
            Some(paper),
            Some("T"),
            None,
            Some(" \t "),
            "PMC02",
        ),
        (
            "empty title",
            Some(paper),
            Some(""),
            None,
            Some("r"),
            "PMC03",
        ),
        (
            "blank journal",
            Some(paper),
            None,
            Some("  "),
            Some("r"),
            "PMC03",
        ),
        (
            "padded title",
            Some(paper),
            Some(" T"),
            None,
            Some("r"),
            "PMC03",
        ),
        (
            "padded journal",
            Some(paper),
            None,
            Some("J\n"),
            Some("r"),
            "PMC03",
        ),
        (
            "unknown paper",
            Some(unknown),
            Some("T"),
            None,
            Some("r"),
            "PMC04",
        ),
        ("both NULL", Some(paper), None, None, Some("r"), "PMC05"),
        (
            "both unchanged",
            Some(paper),
            Some("Old title"),
            Some("Old journal"),
            Some("r"),
            "PMC05",
        ),
        (
            "title unchanged",
            Some(paper),
            Some("Old title"),
            None,
            Some("r"),
            "PMC05",
        ),
    ];
    for (what, p, title, journal, reason, code) in cases {
        let r = correct(&maint, p, title, journal, reason).await;
        assert!(r.is_err(), "{what}: expected {code}, got {r:?}");
        let (state, msg) = refusal(r);
        assert!(
            msg.starts_with(&format!("{code}: ")),
            "{what}: expected {code}, got {state} {msg}"
        );
        assert_eq!(
            metadata_of(&pool, paper).await,
            (s("Old title"), s("Old journal")),
            "{what}"
        );
        assert_eq!(audit_rows(&pool).await, vec![], "{what}: no audit row");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_correct_paper_metadata(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pmc-app").await;
    let app = app_pool(&pool).await;

    let (state, msg) =
        refusal(correct(&app, Some(paper), Some("App title"), None, Some("r")).await);
    assert_eq!(
        state, "42501",
        "correct_paper_metadata from the app role: {msg}"
    );
    assert_eq!(
        metadata_of(&pool, paper).await,
        (s("Old title"), s("Old journal"))
    );
    assert_eq!(audit_rows(&pool).await, vec![]);
}

/// `(SECURITY DEFINER, owner, proconfig, PUBLIC may execute, epigraph_app may
/// execute, epigraph_maintenance may execute)`.
type DefinerShape = (bool, String, Vec<String>, bool, bool, bool);

#[sqlx::test(migrations = "../../migrations")]
async fn the_metadata_definer_is_a_maintenance_owned_definer(pool: PgPool) {
    let (definer, owner, config, public_exec, app_exec, maint_exec): DefinerShape =
        sqlx::query_as(
        "SELECT p.prosecdef, p.proowner::regrole::text, COALESCE(p.proconfig, '{}'), \
                EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, \
                                                 acldefault('f', p.proowner))) a \
                         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'), \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                has_function_privilege('epigraph_maintenance', p.oid, 'EXECUTE') \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_correct_paper_metadata(uuid, text, text, text)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog read");
    assert!(definer, "SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance");
    assert_eq!(config, vec!["search_path=pg_catalog, pg_temp".to_string()]);
    assert!(!public_exec, "PUBLIC may not EXECUTE");
    assert!(!app_exec, "epigraph_app may not EXECUTE");
    assert!(maint_exec, "epigraph_maintenance may EXECUTE");
}

/// A pool whose connections are `SET SESSION AUTHORIZATION
/// epigraph_maintenance` and stamped with `principal` as the session
/// principal (`epigraph.principal_id`).
async fn stamped_maintenance_pool(pool: &PgPool, principal: Uuid) -> PgPool {
    use sqlx::Executor;
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_maintenance")
                    .await?;
                sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
                    .bind(principal.to_string())
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("stamped maintenance pool")
}

/// A group-private paper (FORCE row security, 246) is corrected too: the
/// definer reads and updates past the maintenance session's row security.
/// The stamped principal is recorded on the audit row; an unstamped
/// session records none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_papers_metadata_is_corrected_with_the_stamped_principal(pool: PgPool) {
    let (_, group) = fixture::seed_agent_with_group(&pool, "pmc-owner").await;
    let private: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, journal, visibility, owner_group_id) \
         VALUES ('10.9999/pmc-private', 'Old title', 'Old journal', 'group', $1) \
         RETURNING id",
    )
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("seed group paper");
    let principal = Uuid::new_v4();
    let stamped = stamped_maintenance_pool(&pool, principal).await;

    let audit = correct(
        &stamped,
        Some(private),
        Some("Private title"),
        Some("Private journal"),
        Some("as printed"),
    )
    .await
    .expect("a group paper's metadata is corrected");
    assert_eq!(
        metadata_of(&pool, private).await,
        (s("Private title"), s("Private journal"))
    );
    assert_eq!(
        audit_rows(&pool).await,
        vec![(
            "metadata.correct".to_string(),
            private,
            s("Old title"),
            s("Private title"),
            s("Old journal"),
            s("Private journal"),
            "as printed".to_string(),
            "epigraph_maintenance".to_string(),
        )]
    );
    let (stamped_principal, old_doi): (Option<Uuid>, Option<String>) =
        sqlx::query_as("SELECT principal_id, old_doi FROM paper_correction_audit WHERE id = $1")
            .bind(audit)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stamped_principal, Some(principal), "the stamped principal");
    assert_eq!(old_doi.as_deref(), Some("10.9999/pmc-private"), "the key");

    let unstamped = maintenance_pool(&pool).await;
    let second = correct(
        &unstamped,
        Some(private),
        Some("Later title"),
        None,
        Some("r"),
    )
    .await
    .expect("an unstamped correction");
    let none: Option<Uuid> =
        sqlx::query_scalar("SELECT principal_id FROM paper_correction_audit WHERE id = $1")
            .bind(second)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(none, None, "an unstamped session records no principal");
}
