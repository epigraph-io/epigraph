//! Migration 376 (backlog 8173292a): an operator corrects a `papers` row's
//! document key, or marks it unresolved, only through the audited
//! maintenance definers `epigraph_correct_paper_doi` and
//! `epigraph_mark_paper_key_unresolved`, each of which writes one
//! `paper_correction_audit` row.
//!
//! Operator calls run on a pool whose connections are `SET SESSION
//! AUTHORIZATION epigraph_maintenance`; application calls on an
//! `epigraph_app` pool stamped (session scope) as a seeded agent writing its
//! own group, so a 42501 there is the EXECUTE or table privilege, not an
//! unstamped session's row security. Fixtures are seeded and read back on the
//! superuser pool. Every refusal is checked for its code, for the paper row
//! left as it was, and for no audit row and no flag written.
//!
//! # Verified to fail
//!
//! Without 376 every test fails (the definers and tables do not exist;
//! measured). Each mutation of 376 below was measured; mutations aimed at
//! different tests shared a run, and each failure message names its case:
//!
//! * EXECUTE on both definers granted to `epigraph_app`: fails
//!   `the_app_role_cannot_run_the_key_definers` (the call succeeds) and
//!   `the_key_definers_are_maintenance_owned_definers`.
//! * the `doi.correct` audit INSERT writing no row: fails
//!   `the_maintenance_role_corrects_a_key_and_audits_it`,
//!   `a_group_copy_may_take_the_key_a_public_row_holds` and
//!   `correcting_a_key_clears_its_unresolved_mark`.
//! * the same-scope holder refusal (PKC07) removed: fails
//!   `each_key_correction_refusal_changes_nothing` (the resolver-URL holder
//!   is admitted) and `correcting_a_key_clears_its_unresolved_mark`.
//! * the holder match without its prefix strip: fails
//!   `each_key_correction_refusal_changes_nothing` (resolver-URL holder).
//! * the holder match without its fold (exact case): fails
//!   `each_key_correction_refusal_changes_nothing` (case-variant holder).
//! * the holder check widened to every scope: fails
//!   `a_group_copy_may_take_the_key_a_public_row_holds`.
//! * the licence refusal (PKC06) removed: fails
//!   `each_key_correction_refusal_changes_nothing`.
//! * the no-op refusal (PKC05) removed: fails
//!   `each_key_correction_refusal_changes_nothing`.
//! * the flag DELETE in `epigraph_correct_paper_doi` removed: fails
//!   `correcting_a_key_clears_its_unresolved_mark`.
//! * the already-marked refusal (PKC09) removed: fails
//!   `marking_a_key_unresolved_flags_and_audits_it`.
//! * the placeholder arm of PKC03 removed: fails
//!   `a_placeholder_key_is_refused`.
//! * the `doi.correct` audit INSERT recording NULL for the principal: fails
//!   `a_stamped_principal_is_recorded_on_each_key_audit_row`.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

/// An `epigraph_app` pool stamped, for the whole session, as a seeded agent
/// that reads and writes its own group (the five GUCs `ScopedPool` stamps).
async fn app_pool(pool: &PgPool) -> PgPool {
    use sqlx::Executor;
    let (agent, group) = fixture::seed_agent_with_group(pool, "pkc-app").await;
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

async fn seed_paper(pool: &PgPool, doi: &str, scope: Option<Uuid>) -> Uuid {
    let (visibility, group) = match scope {
        Some(g) => ("group", g),
        None => ("public", fixture::world_group(pool).await),
    };
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, journal, visibility, owner_group_id) \
         VALUES ($1, 'Seeded title', 'Seeded journal', $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed paper")
}

async fn doi_of(pool: &PgPool, paper: Uuid) -> String {
    sqlx::query_scalar("SELECT doi FROM papers WHERE id = $1")
        .bind(paper)
        .fetch_one(pool)
        .await
        .expect("doi read")
}

/// `(act, paper_id, old_doi, new_doi, reason, principal_id, actor)` of every
/// audit row, oldest first.
type AuditRow = (
    String,
    Uuid,
    Option<String>,
    Option<String>,
    String,
    Option<Uuid>,
    String,
);

async fn audit_rows(pool: &PgPool) -> Vec<AuditRow> {
    sqlx::query_as(
        "SELECT act, paper_id, old_doi, new_doi, reason, principal_id, actor \
           FROM paper_correction_audit ORDER BY at, id",
    )
    .fetch_all(pool)
    .await
    .expect("audit read")
}

async fn flagged(pool: &PgPool) -> Vec<(Uuid, Uuid)> {
    sqlx::query_as("SELECT paper_id, audit_id FROM paper_key_unresolved ORDER BY paper_id")
        .fetch_all(pool)
        .await
        .expect("flag read")
}

async fn correct(
    pool: &PgPool,
    paper: Option<Uuid>,
    doi: Option<&str>,
    reason: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT epigraph_correct_paper_doi($1, $2, $3)")
        .bind(paper)
        .bind(doi)
        .bind(reason)
        .fetch_one(pool)
        .await
}

async fn mark(
    pool: &PgPool,
    paper: Option<Uuid>,
    reason: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT epigraph_mark_paper_key_unresolved($1, $2)")
        .bind(paper)
        .bind(reason)
        .fetch_one(pool)
        .await
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_maintenance_role_corrects_a_key_and_audits_it(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pkc-wrong", None).await;
    let maint = maintenance_pool(&pool).await;

    let audit = correct(
        &maint,
        Some(paper),
        Some("10.9999/pkc-right"),
        Some("publisher page"),
    )
    .await
    .expect("the maintenance role corrects a key");

    assert_eq!(doi_of(&pool, paper).await, "10.9999/pkc-right");
    let rows = audit_rows(&pool).await;
    assert_eq!(
        rows,
        vec![(
            "doi.correct".to_string(),
            paper,
            Some("10.9999/pkc-wrong".to_string()),
            Some("10.9999/pkc-right".to_string()),
            "publisher page".to_string(),
            None,
            "epigraph_maintenance".to_string(),
        )],
        "exactly one audit row, with the key before and after, the reason and the actor"
    );
    let (id, at_set): (Uuid, bool) =
        sqlx::query_as("SELECT id, at IS NOT NULL AND at <= now() FROM paper_correction_audit")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(id, audit, "the definer returns its audit row");
    assert!(at_set, "the audit row is timed");

    // A group paper is correctable too (the definer reads past row security).
    let (_, group) = fixture::seed_agent_with_group(&pool, "pkc-owner").await;
    let private = seed_paper(&pool, "10.9999/pkc-private-wrong", Some(group)).await;
    correct(
        &maint,
        Some(private),
        Some("10.9999/pkc-private-right"),
        Some("errata"),
    )
    .await
    .expect("a group paper's key is corrected");
    assert_eq!(doi_of(&pool, private).await, "10.9999/pkc-private-right");
    assert_eq!(audit_rows(&pool).await.len(), 2);
}

/// `(what, paper, new key, reason, expected code)`.
type RefusalCase<'a> = (
    &'a str,
    Option<Uuid>,
    Option<&'a str>,
    Option<&'a str>,
    &'a str,
);

#[sqlx::test(migrations = "../../migrations")]
async fn each_key_correction_refusal_changes_nothing(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pkc-subject", None).await;
    seed_paper(&pool, "10.9999/pkc-held", None).await;
    seed_paper(&pool, "10.9999/PKC-Case", None).await;
    seed_paper(&pool, "https://doi.org/10.9999/pkc-legacy", None).await;
    let licensed = seed_paper(&pool, "10.9999/pkc-licensed", None).await;
    sqlx::query("UPDATE papers SET licence = 'CC-BY-4.0' WHERE id = $1")
        .bind(licensed)
        .execute(&pool)
        .await
        .unwrap();
    let maint = maintenance_pool(&pool).await;
    let unknown = Uuid::new_v4();

    let cases: Vec<RefusalCase> = vec![
        (
            "no paper id",
            None,
            Some("10.9999/pkc-new"),
            Some("r"),
            "PKC01",
        ),
        (
            "NULL reason",
            Some(paper),
            Some("10.9999/pkc-new"),
            None,
            "PKC02",
        ),
        (
            "blank reason",
            Some(paper),
            Some("10.9999/pkc-new"),
            Some(" \t "),
            "PKC02",
        ),
        ("NULL key", Some(paper), None, Some("r"), "PKC03"),
        ("empty key", Some(paper), Some(""), Some("r"), "PKC03"),
        (
            "padded key",
            Some(paper),
            Some(" 10.9999/pkc-new"),
            Some("r"),
            "PKC03",
        ),
        (
            "resolver URL",
            Some(paper),
            Some("https://doi.org/10.9999/pkc-new"),
            Some("r"),
            "PKC03",
        ),
        (
            "doi: prefix",
            Some(paper),
            Some("DOI:10.9999/pkc-new"),
            Some("r"),
            "PKC03",
        ),
        (
            "unknown paper",
            Some(unknown),
            Some("10.9999/pkc-new"),
            Some("r"),
            "PKC04",
        ),
        (
            "no-op",
            Some(paper),
            Some("10.9999/pkc-subject"),
            Some("r"),
            "PKC05",
        ),
        (
            "licensed paper",
            Some(licensed),
            Some("10.9999/pkc-new"),
            Some("r"),
            "PKC06",
        ),
        // The spelling variants before the exact holder: 246's index alone
        // refuses an exact holder (23505), so only the variants show the
        // holder check's own arms.
        (
            "held under a resolver URL",
            Some(paper),
            Some("10.9999/pkc-legacy"),
            Some("r"),
            "PKC07",
        ),
        (
            "held in another case",
            Some(paper),
            Some("10.9999/pkc-case"),
            Some("r"),
            "PKC07",
        ),
        (
            "held exactly",
            Some(paper),
            Some("10.9999/pkc-held"),
            Some("r"),
            "PKC07",
        ),
    ];
    for (what, p, doi, reason, code) in cases {
        let r = correct(&maint, p, doi, reason).await;
        assert!(r.is_err(), "{what}: expected {code}, got {r:?}");
        let (state, msg) = refusal(r);
        assert!(
            msg.starts_with(&format!("{code}: ")),
            "{what}: expected {code}, got {state} {msg}"
        );
        assert_eq!(doi_of(&pool, paper).await, "10.9999/pkc-subject", "{what}");
        assert_eq!(
            doi_of(&pool, licensed).await,
            "10.9999/pkc-licensed",
            "{what}"
        );
        assert_eq!(audit_rows(&pool).await, vec![], "{what}: no audit row");
    }
}

/// Since 246 a key is unique per scope, so the holder check is per scope: a
/// group's copy may carry the key of a public row, and a public row the key of
/// a group's row. (Positive control for PKC07.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_copy_may_take_the_key_a_public_row_holds(pool: PgPool) {
    let (_, group) = fixture::seed_agent_with_group(&pool, "pkc-scope").await;
    seed_paper(&pool, "10.9999/pkc-public-key", None).await;
    seed_paper(&pool, "10.9999/pkc-group-key", Some(group)).await;
    let group_copy = seed_paper(&pool, "10.9999/pkc-group-wrong", Some(group)).await;
    let public_row = seed_paper(&pool, "10.9999/pkc-public-wrong", None).await;
    let maint = maintenance_pool(&pool).await;

    correct(
        &maint,
        Some(group_copy),
        Some("10.9999/pkc-public-key"),
        Some("r"),
    )
    .await
    .expect("a group row takes a key only a public row holds");
    correct(
        &maint,
        Some(public_row),
        Some("10.9999/PKC-GROUP-KEY"),
        Some("r"),
    )
    .await
    .expect("a public row takes a key only a group row holds");
    assert_eq!(doi_of(&pool, group_copy).await, "10.9999/pkc-public-key");
    assert_eq!(doi_of(&pool, public_row).await, "10.9999/PKC-GROUP-KEY");

    // A case-only correction of the paper's own key is a change, not a holder.
    correct(
        &maint,
        Some(public_row),
        Some("10.9999/pkc-group-key"),
        Some("case"),
    )
    .await
    .expect("a paper re-cases its own key");
    assert_eq!(audit_rows(&pool).await.len(), 3);
}

#[sqlx::test(migrations = "../../migrations")]
async fn marking_a_key_unresolved_flags_and_audits_it(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pkc-dangling", None).await;
    let maint = maintenance_pool(&pool).await;

    for (what, p, reason, code) in [
        ("no paper id", None, Some("r"), "PKC01"),
        ("NULL reason", Some(paper), None, "PKC02"),
        ("blank reason", Some(paper), Some("  "), "PKC02"),
        ("unknown paper", Some(Uuid::new_v4()), Some("r"), "PKC04"),
    ] {
        let (state, msg) = refusal(mark(&maint, p, reason).await);
        assert!(
            msg.starts_with(&format!("{code}: ")),
            "{what}: expected {code}, got {state} {msg}"
        );
        assert_eq!(audit_rows(&pool).await, vec![], "{what}: no audit row");
        assert_eq!(flagged(&pool).await, vec![], "{what}: no flag");
    }

    let audit = mark(&maint, Some(paper), Some("no resolver answers"))
        .await
        .expect("the maintenance role marks a key unresolved");
    assert_eq!(
        doi_of(&pool, paper).await,
        "10.9999/pkc-dangling",
        "the key is kept"
    );
    assert_eq!(flagged(&pool).await, vec![(paper, audit)]);
    assert_eq!(
        audit_rows(&pool).await,
        vec![(
            "key.mark_unresolved".to_string(),
            paper,
            Some("10.9999/pkc-dangling".to_string()),
            None,
            "no resolver answers".to_string(),
            None,
            "epigraph_maintenance".to_string(),
        )]
    );

    let (state, msg) = refusal(mark(&maint, Some(paper), Some("again")).await);
    assert!(msg.starts_with("PKC09: "), "a second mark: {state} {msg}");
    assert_eq!(
        audit_rows(&pool).await.len(),
        1,
        "the no-op wrote no audit row"
    );
    assert_eq!(flagged(&pool).await, vec![(paper, audit)]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn correcting_a_key_clears_its_unresolved_mark(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pkc-marked", None).await;
    let other = seed_paper(&pool, "10.9999/pkc-other-marked", None).await;
    let maint = maintenance_pool(&pool).await;
    mark(&maint, Some(paper), Some("dangling")).await.unwrap();
    let other_mark = mark(&maint, Some(other), Some("dangling")).await.unwrap();

    correct(
        &maint,
        Some(paper),
        Some("10.9999/pkc-resolved"),
        Some("found it"),
    )
    .await
    .unwrap();
    assert_eq!(
        flagged(&pool).await,
        vec![(other, other_mark)],
        "the corrected paper's mark is gone, the other's stays"
    );

    // A refused correction keeps the mark.
    let (_, msg) =
        refusal(correct(&maint, Some(other), Some("10.9999/pkc-resolved"), Some("r")).await);
    assert!(msg.starts_with("PKC07: "), "{msg}");
    assert_eq!(flagged(&pool).await, vec![(other, other_mark)]);

    // Deleting a paper takes its mark with it.
    sqlx::query("DELETE FROM papers WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(flagged(&pool).await, vec![]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_run_the_key_definers(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pkc-app", None).await;
    let app = app_pool(&pool).await;

    let (state, msg) =
        refusal(correct(&app, Some(paper), Some("10.9999/pkc-app-new"), Some("r")).await);
    assert_eq!(state, "42501", "correct_paper_doi from the app role: {msg}");
    let (state, msg) = refusal(mark(&app, Some(paper), Some("r")).await);
    assert_eq!(
        state, "42501",
        "mark_paper_key_unresolved from the app role: {msg}"
    );

    for sql in [
        "SELECT count(*) FROM paper_correction_audit",
        "SELECT count(*) FROM paper_key_unresolved",
    ] {
        let (state, msg) = refusal(sqlx::query_scalar::<_, i64>(sql).fetch_one(&app).await);
        assert_eq!(state, "42501", "{sql}: {msg}");
    }
    let (state, msg) = refusal(
        sqlx::query(
            "INSERT INTO paper_correction_audit (paper_id, act, old_doi, new_doi, reason, actor) \
             VALUES ($1, 'doi.correct', 'a', 'b', 'forged', 'epigraph_maintenance')",
        )
        .bind(paper)
        .execute(&app)
        .await,
    );
    assert_eq!(state, "42501", "forged audit row: {msg}");

    assert_eq!(doi_of(&pool, paper).await, "10.9999/pkc-app");
    assert_eq!(audit_rows(&pool).await, vec![]);
    assert_eq!(flagged(&pool).await, vec![]);
}

/// `(SECURITY DEFINER, owner, proconfig, PUBLIC may execute, epigraph_app may
/// execute, epigraph_maintenance may execute)` of one function.
type DefinerShape = (bool, String, Vec<String>, bool, bool, bool);

/// Each definer is SECURITY DEFINER on `pg_catalog, pg_temp`, owned by the
/// maintenance role, and executable by it and by nobody else (neither PUBLIC
/// nor the application role).
#[sqlx::test(migrations = "../../migrations")]
async fn the_key_definers_are_maintenance_owned_definers(pool: PgPool) {
    for sig in [
        "public.epigraph_correct_paper_doi(uuid, text, text)",
        "public.epigraph_mark_paper_key_unresolved(uuid, text)",
    ] {
        let (definer, owner, config, public_exec, app_exec, maint_exec): DefinerShape =
            sqlx::query_as(
                "SELECT p.prosecdef, p.proowner::regrole::text, COALESCE(p.proconfig, '{}'), \
                    EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, \
                                                     acldefault('f', p.proowner))) a \
                             WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'), \
                    has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                    has_function_privilege('epigraph_maintenance', p.oid, 'EXECUTE') \
               FROM pg_proc p WHERE p.oid = $1::regprocedure",
            )
            .bind(sig)
            .fetch_one(&pool)
            .await
            .expect("catalog read");
        assert!(definer, "{sig} is SECURITY DEFINER");
        assert_eq!(owner, "epigraph_maintenance", "{sig} owner");
        assert_eq!(
            config,
            vec!["search_path=pg_catalog, pg_temp".to_string()],
            "{sig}"
        );
        assert!(!public_exec, "{sig}: PUBLIC may not EXECUTE");
        assert!(!app_exec, "{sig}: epigraph_app may not EXECUTE");
        assert!(maint_exec, "{sig}: epigraph_maintenance may EXECUTE");
    }
}

/// A pool whose connections are `SET SESSION AUTHORIZATION
/// epigraph_maintenance` and stamped with `principal` as the session
/// principal (`epigraph.principal_id`), as an operator tool that names its
/// caller would stamp it.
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

/// Every placeholder spelling both transports' writers refuse as "no
/// identifier" (`is_placeholder_document_key`: `DOI_PLACEHOLDERS`, any case,
/// any trailing `/`) is refused PKC03, so no paper is keyed on one; a real
/// key that merely contains a placeholder word is accepted (positive control).
#[sqlx::test(migrations = "../../migrations")]
async fn a_placeholder_key_is_refused(pool: PgPool) {
    use epigraph_core::domain::evidence::DOI_PLACEHOLDERS;
    let paper = seed_paper(&pool, "10.9999/pkc-placeholder-subject", None).await;
    let maint = maintenance_pool(&pool).await;

    let mut keys: Vec<String> = Vec::new();
    for p in DOI_PLACEHOLDERS {
        keys.push(p.to_string());
        keys.push(p.to_ascii_uppercase());
        keys.push(format!("{p}/"));
        keys.push(format!("{p}//"));
    }
    keys.push("/".to_string());
    keys.push("///".to_string());
    for key in &keys {
        assert!(
            epigraph_db::repos::paper::is_placeholder_document_key(key),
            "{key:?}: the writers' rule calls it a placeholder"
        );
        let (state, msg) = refusal(correct(&maint, Some(paper), Some(key), Some("r")).await);
        assert!(
            msg.starts_with("PKC03: "),
            "{key:?}: expected PKC03, got {state} {msg}"
        );
        assert_eq!(
            doi_of(&pool, paper).await,
            "10.9999/pkc-placeholder-subject",
            "{key:?}"
        );
        assert_eq!(audit_rows(&pool).await, vec![], "{key:?}: no audit row");
    }

    correct(&maint, Some(paper), Some("10.9999/unknown"), Some("r"))
        .await
        .expect("a real key holding a placeholder word is not a placeholder");
    assert_eq!(doi_of(&pool, paper).await, "10.9999/unknown");
}

/// An operator session that stamps its principal has it recorded on the
/// `doi.correct` and `key.mark_unresolved` rows (`epigraph_principal_id()`),
/// next to the session user.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stamped_principal_is_recorded_on_each_key_audit_row(pool: PgPool) {
    let paper = seed_paper(&pool, "10.9999/pkc-stamped-wrong", None).await;
    let principal = Uuid::new_v4();
    let maint = stamped_maintenance_pool(&pool, principal).await;

    mark(&maint, Some(paper), Some("dangling"))
        .await
        .expect("a stamped mark");
    correct(
        &maint,
        Some(paper),
        Some("10.9999/pkc-stamped-right"),
        Some("publisher page"),
    )
    .await
    .expect("a stamped correction");

    assert_eq!(
        audit_rows(&pool).await,
        vec![
            (
                "key.mark_unresolved".to_string(),
                paper,
                Some("10.9999/pkc-stamped-wrong".to_string()),
                None,
                "dangling".to_string(),
                Some(principal),
                "epigraph_maintenance".to_string(),
            ),
            (
                "doi.correct".to_string(),
                paper,
                Some("10.9999/pkc-stamped-wrong".to_string()),
                Some("10.9999/pkc-stamped-right".to_string()),
                "publisher page".to_string(),
                Some(principal),
                "epigraph_maintenance".to_string(),
            ),
        ]
    );
}
