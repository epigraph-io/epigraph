//! Migration 543: only a writer of a paper's owner group changes its fields.
//!
//! Every write here runs as the application role (`epigraph_app`), stamped by
//! `ScopedPool` from a resolved `Viewer`, or not stamped at all.
//!
//! * `who_may_read_insert_and_change_a_paper`: the owner team's writer, its
//!   reader, another team's writer, an operated agent with and without the
//!   grant of its operator, and a session of no team, against a public paper
//!   of the team, its private paper, and a public paper no group writes.
//! * `a_second_teams_import_of_a_public_paper_returns_the_row_unchanged` and
//!   `..._holds_the_rows_lock`: the row is shared, its fields are not.
//! * `a_public_import_of_a_document_another_team_holds_privately`: the answer
//!   is the one for a document nobody holds.
//! * `the_sql_functions_that_write_papers`: with `write_gate_lint.rs` and
//!   `write_gate_crates_lint.rs` (the statements in Rust), the whole list.
//! * the undo, twice, and 543 again; the refusal over another policy.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{TenancyDecl, VisibilityChoice};
use epigraph_db::repos::SourceDigestSet;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, PaperRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

const WORLD: Uuid = Uuid::nil();

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The application role's sessions, a team with a writer and a reader, a
/// writer of another team, and an agent whose human operator is an admin of
/// the first team, as itself and with the grant the team write resolves.
struct World {
    scoped: ScopedPool,
    plain: PgPool,
    team: Uuid,
    other: Uuid,
    reader_home: Uuid,
    writer: Viewer,
    reader: Viewer,
    stranger: Viewer,
    operated: Viewer,
    granted: Viewer,
}

async fn world(pool: &PgPool) -> World {
    let (human, human_home) = fixture::seed_human_operator(pool, "p543-human").await;
    let (writer, _) = fixture::seed_human_operator(pool, "p543-writer").await;
    let (reader, reader_home) = fixture::seed_human_operator(pool, "p543-reader").await;
    let (stranger, other) = fixture::seed_human_operator(pool, "p543-stranger").await;
    let (operated, _) = fixture::seed_agent_with_group(pool, "p543-operated").await;
    let team = fixture::verb_team_group(pool, "p543 team", human).await;
    fixture::verb_team_group_add(pool, team, writer, "writer").await;
    fixture::verb_team_group_add(pool, team, reader, "reader").await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(operated)
    .bind(human)
    .bind(human_home)
    .execute(pool)
    .await
    .expect("link the agent to its human");
    fixture::seed_membership(pool, operated, human_home, "writer").await;

    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let as_agent = |agent| async move { Viewer::resolve(pool, agent).await.expect("viewer") };
    let operated_viewer = as_agent(operated).await;
    let resolved = ClaimRepository::resolve_write_decl(
        &mut pool.acquire().await.expect("acquire"),
        operated,
        VisibilityChoice::Team(Some(team)),
    )
    .await
    .expect("the operator's team write resolves");
    let grant = resolved
        .operator_grant
        .expect("PREMISE: the agent writes the team only through its operator");
    let granted = operated_viewer
        .with_team_write_grant(&grant)
        .expect("a scoped viewer of the grant's agent");
    World {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        team,
        other,
        reader_home,
        writer: as_agent(writer).await,
        reader: as_agent(reader).await,
        stranger: as_agent(stranger).await,
        operated: operated_viewer,
        granted,
    }
}

/// A paper with neither title, journal nor digest, written by the harness.
async fn bare_paper(pool: &PgPool, doi: &str, visibility: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, visibility, owner_group_id) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(visibility)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed a paper")
}

/// The whole row, for "nothing changed".
async fn row_of(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT p::text FROM papers p WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the row back")
}

fn outcome(r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> String {
    match r {
        Ok(done) => done.rows_affected().to_string(),
        Err(e) => e
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()))
            .unwrap_or_else(|| e.to_string()),
    }
}

/// `sql` on `paper` in a transaction of `viewer` (none: an unstamped session)
/// that is rolled back: the rows it returned or changed, or the SQLSTATE.
async fn attempt(w: &World, viewer: Option<&Viewer>, sql: &str, id: Uuid) -> String {
    match viewer {
        Some(v) => {
            let mut tx = w.scoped.begin_as(v).await.expect("stamped tx");
            outcome(sqlx::query(sql).bind(id).execute(&mut *tx).await)
        }
        None => {
            let mut tx = w.plain.begin().await.expect("unstamped tx");
            outcome(sqlx::query(sql).bind(id).execute(&mut *tx).await)
        }
    }
}

/// The columns the application role may UPDATE at all (255, 377).
const CHANGES: [&str; 3] = [
    "UPDATE papers SET title = 'changed' WHERE id = $1",
    "UPDATE papers SET journal = 'changed' WHERE id = $1",
    "UPDATE papers SET source_digest = repeat('a', 64) WHERE id = $1",
];

/// A session; (reads, changes) of the public, private and unowned paper; and
/// its insert of a paper of the team.
type Row<'a> = (
    &'a str,
    Option<&'a Viewer>,
    [(&'a str, &'a str); 3],
    &'a str,
);

#[sqlx::test(migrations = "../../migrations")]
async fn who_may_read_insert_and_change_a_paper(pool: PgPool) {
    let w = world(&pool).await;
    let public = bare_paper(&pool, "10.5543/public", "public", w.team).await;
    let private = bare_paper(&pool, "10.5543/private", "group", w.team).await;
    let unowned = bare_paper(&pool, "10.5543/unowned", "public", WORLD).await;
    let absent = Uuid::new_v4();

    let table: [Row; 6] = [
        (
            "the team's writer",
            Some(&w.writer),
            [("1", "1"), ("1", "1"), ("1", "42501")],
            "1",
        ),
        (
            "the team's reader",
            Some(&w.reader),
            [("1", "42501"), ("1", "42501"), ("1", "42501")],
            "42501",
        ),
        (
            "another team's writer",
            Some(&w.stranger),
            [("1", "42501"), ("0", "0"), ("1", "42501")],
            "42501",
        ),
        (
            "an operated agent without the grant",
            Some(&w.operated),
            [("1", "42501"), ("1", "42501"), ("1", "42501")],
            "42501",
        ),
        (
            "an operated agent writing for the team",
            Some(&w.granted),
            [("1", "1"), ("1", "1"), ("1", "42501")],
            "1",
        ),
        (
            "a session of no team",
            None,
            [("1", "42501"), ("0", "0"), ("1", "42501")],
            "42501",
        ),
    ];
    // Every cell is measured before the test fails, so a failure shows them all.
    let mut wrong = Vec::new();
    let mut check = |what: String, got: String, want: &str| {
        if got != want {
            wrong.push(format!("{what}: {got}, not {want}"));
        }
    };
    for (who, viewer, papers, inserts) in table {
        for ((name, id), (reads, changes)) in [
            ("public", public),
            ("private", private),
            ("unowned", unowned),
        ]
        .into_iter()
        .zip(papers)
        {
            check(
                format!("{who} reads the {name} paper"),
                attempt(&w, viewer, "SELECT 1 FROM papers WHERE id = $1", id).await,
                reads,
            );
            // The row lock an ingest needs follows the read, not the change.
            check(
                format!("{who} locks the {name} paper"),
                attempt(
                    &w,
                    viewer,
                    "SELECT 1 FROM papers WHERE id = $1 FOR NO KEY UPDATE",
                    id,
                )
                .await,
                reads,
            );
            let before = row_of(&pool, id).await;
            for sql in CHANGES {
                check(
                    format!("{who}, {name}: {sql}"),
                    attempt(&w, viewer, sql, id).await,
                    changes,
                );
            }
            check(
                format!("{who}, {name}: the row afterwards"),
                row_of(&pool, id).await,
                &before,
            );
        }
        for sql in CHANGES {
            // As a paper the session may not read.
            check(
                format!("{who}, an id that does not exist: {sql}"),
                attempt(&w, viewer, sql, absent).await,
                "0",
            );
        }
        let insert = format!(
            "INSERT INTO papers (id, doi, visibility, owner_group_id) \
             VALUES ($1, '10.5543/new', 'group', '{}')",
            w.team
        );
        check(
            format!("{who} inserts a paper of the team"),
            attempt(&w, viewer, &insert, Uuid::new_v4()).await,
            inserts,
        );
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One import of `doi` by `viewer`, committed.
async fn import(
    w: &World,
    viewer: &Viewer,
    doi: &str,
    decl: TenancyDecl,
) -> epigraph_db::repos::paper::StoredPaper {
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let stored = PaperRepository::get_or_create_stored(
        &mut tx,
        doi,
        Some("The importer's title"),
        Some("The importer's journal"),
        decl,
        None,
    )
    .await
    .expect("the import of a readable paper does not fail");
    tx.commit().await.expect("commit");
    stored
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_second_teams_import_of_a_public_paper_returns_the_row_unchanged(pool: PgPool) {
    let w = world(&pool).await;
    let digest = "b".repeat(64);
    for (doi, owner) in [("10.5543/teams", w.team), ("10.5543/nobodys", WORLD)] {
        let paper = bare_paper(&pool, doi, "public", owner).await;
        let before = row_of(&pool, paper).await;
        // Another team's writer, and a reader of the paper's own team: neither
        // writes the owner group.
        for (viewer, home) in [(&w.stranger, w.other), (&w.reader, w.reader_home)] {
            let decl = TenancyDecl::public(home);

            let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
            let planned =
                PaperRepository::planned(&mut *tx, doi, Some("The importer's title"), decl)
                    .await
                    .expect("planned");
            drop(tx);
            assert_eq!(
                (planned.id, planned.title, planned.exists),
                (paper, None, true),
                "{doi}: no title is announced that the import will not store"
            );

            let stored = import(&w, viewer, doi, decl).await;
            assert_eq!((stored.id, stored.title), (paper, None), "{doi}");

            let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
            assert_eq!(
                PaperRepository::set_source_digest_if_null(&mut tx, paper, &digest)
                    .await
                    .expect("an ingest of a shared paper goes on without recording a digest"),
                SourceDigestSet::NotWritable,
                "{doi}"
            );
            tx.commit().await.expect("commit");
            assert_eq!(row_of(&pool, paper).await, before, "{doi}");
            let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM papers WHERE doi = $1")
                .bind(doi)
                .fetch_one(&pool)
                .await
                .expect("count");
            assert_eq!(rows, 1, "{doi}: no second public row");
        }
    }

    // The owner's writer, and an operated agent writing for the team, fill it.
    let doi = "10.5543/teams";
    let stored = import(&w, &w.granted, doi, TenancyDecl::public(w.team)).await;
    assert_eq!(stored.title.as_deref(), Some("The importer's title"));
    let mut tx = w.scoped.begin_as(&w.writer).await.expect("stamped tx");
    assert_eq!(
        PaperRepository::set_source_digest_if_null(&mut tx, stored.id, &digest)
            .await
            .expect("the owner records the digest"),
        SourceDigestSet::Set
    );
    tx.commit().await.expect("commit");
    // What the row holds is still compared for a team that does not write it.
    let mut tx = w.scoped.begin_as(&w.stranger).await.expect("stamped tx");
    assert_eq!(
        PaperRepository::set_source_digest_if_null(&mut tx, stored.id, &digest)
            .await
            .expect("same"),
        SourceDigestSet::Unchanged
    );
    assert_eq!(
        PaperRepository::set_source_digest_if_null(&mut tx, stored.id, &"c".repeat(64))
            .await
            .expect("other"),
        SourceDigestSet::Mismatch { stored: digest }
    );
}

/// An ingest reads the paper's author list under the paper's row lock, and a
/// merge or a correction of the paper takes the same lock, so an import that
/// changes nothing has to hold it too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_teams_import_holds_the_rows_lock(pool: PgPool) {
    let w = world(&pool).await;
    let doi = "10.5543/locked";
    let paper = bare_paper(&pool, doi, "public", w.team).await;
    let mut tx = w.scoped.begin_as(&w.stranger).await.expect("stamped tx");
    let got =
        PaperRepository::get_or_create(&mut tx, doi, Some("t"), None, TenancyDecl::public(w.other))
            .await
            .expect("import");
    assert_eq!(got, paper);
    let probe = "SELECT 1 FROM papers WHERE id = $1 FOR NO KEY UPDATE NOWAIT";
    assert_eq!(
        outcome(sqlx::query(probe).bind(paper).execute(&pool).await),
        "55P03",
        "another writer of the paper waits for the import"
    );
    // Exclusive among importers: a shared lock would let two in side by side,
    // and one of them could then not go on to change the row.
    for (lock, want) in [("SHARE", "55P03"), ("KEY SHARE", "1")] {
        let sql = format!("SELECT 1 FROM papers WHERE id = $1 FOR {lock} NOWAIT");
        assert_eq!(
            outcome(sqlx::query(&sql).bind(paper).execute(&pool).await),
            want,
            "FOR {lock} beside the import"
        );
    }
    tx.rollback().await.expect("rollback");
    assert_eq!(
        outcome(sqlx::query(probe).bind(paper).execute(&pool).await),
        "1",
        "CALIBRATION: the import held it"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_import_of_a_document_another_team_holds_privately(pool: PgPool) {
    let w = world(&pool).await;
    let held = "10.5543/held-privately";
    let private = bare_paper(&pool, held, "group", w.team).await;
    let before = row_of(&pool, private).await;
    for doi in [held, "10.5543/held-by-nobody"] {
        let decl = TenancyDecl::public(w.other);
        let mut tx = w.scoped.begin_as(&w.stranger).await.expect("stamped tx");
        let planned = PaperRepository::planned(&mut *tx, doi, Some("t"), decl)
            .await
            .expect("planned");
        drop(tx);
        assert!(!planned.exists, "{doi}");
        let stored = import(&w, &w.stranger, doi, decl).await;
        assert_eq!(
            stored.id,
            epigraph_db::repos::paper::public_paper_id(doi),
            "{doi}: a new public row under the id its key gives"
        );
        assert_eq!(stored.title.as_deref(), Some("The importer's title"));
    }
    assert_eq!(row_of(&pool, private).await, before);
}

/// Every function of the migrated catalog whose body writes `papers`. With the
/// two Rust registers this is the whole list of writers; each of these runs as
/// the maintenance role, whose arm the policy keeps: as a definer, or, for
/// 570's step, inside one (`epigraph_narrow_claims`). A new one fails here.
#[sqlx::test(migrations = "../../migrations")]
async fn the_sql_functions_that_write_papers(pool: PgPool) {
    let found: Vec<(String, bool, String)> = sqlx::query_as(
        r"SELECT p.proname::text, p.prosecdef, pg_get_userbyid(p.proowner)::text
            FROM pg_proc p
           WHERE p.pronamespace = 'public'::regnamespace
             AND regexp_replace(p.prosrc, '--[^\n]*', '', 'g')
                 ~* '\m(update|insert\s+into|delete\s+from|merge\s+into)\s+(only\s+)?(public\.)?papers\M'
           ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("catalog");
    let maintenance = "epigraph_maintenance";
    let expected: Vec<(String, bool, String)> = [
        ("epigraph_correct_paper_doi", true),
        ("epigraph_correct_paper_metadata", true),
        ("epigraph_narrow_act_papers", false),
        ("epigraph_revert_paper_merge", true),
        ("epigraph_set_paper_licence", true),
        ("epigraph_widen_act_papers", true),
    ]
    .into_iter()
    .map(|(f, definer)| (f.to_string(), definer, maintenance.to_string()))
    .collect();
    assert_eq!(found, expected);
}

// ── The undo ──

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every policy of `papers`, and its flags.
async fn policies(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p::text FROM pg_policies p WHERE schemaname = 'public' AND tablename = 'papers' \
         UNION ALL \
         SELECT relrowsecurity::text || relforcerowsecurity::text || COALESCE(relacl::text, '') \
           FROM pg_class WHERE oid = 'public.papers'::regclass \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("policies")
}

#[sqlx::test(migrations = false)]
async fn the_543_undo_puts_246s_policy_back_and_543_applies_again(pool: PgPool) {
    migrate(&pool, &up_to(542)).await;
    let before = policies(&pool).await;
    migrate(&pool, &up_to(543)).await;
    let through = policies(&pool).await;
    let changed: Vec<_> = through.iter().filter(|p| !before.contains(p)).collect();
    assert_eq!(changed.len(), 1, "543 changes one policy: {changed:?}");
    assert!(changed[0].contains("papers_update"), "{changed:?}");

    let undo = repo_file("docs/runbooks/543-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(policies(&pool).await, before, "after the {run} run");
    }
    let redo = repo_file("migrations/543_papers_update_owner_writes.sql");
    sqlx::raw_sql(&format!("BEGIN;\n{redo}\nCOMMIT;"))
        .execute(&pool)
        .await
        .expect("543 applies again after its undo");
    assert_eq!(policies(&pool).await, through);
}

/// Both files refuse over a policy they do not know, whichever half differs,
/// and leave it as it is.
#[sqlx::test(migrations = "../../migrations")]
async fn both_files_refuse_over_another_policy(pool: PgPool) {
    let undo = repo_file("docs/runbooks/543-undo.sql");
    let redo = repo_file("migrations/543_papers_update_owner_writes.sql");
    let redo = format!("BEGIN;\n{redo}\nCOMMIT;");
    for (undone_first, change) in [
        (
            false,
            "ALTER POLICY papers_update ON papers WITH CHECK (false)",
        ),
        (false, "ALTER POLICY papers_update ON papers USING (false)"),
        (
            true,
            "ALTER POLICY papers_update ON papers WITH CHECK (false)",
        ),
        (true, "ALTER POLICY papers_update ON papers USING (false)"),
    ] {
        let mut conn = pool.acquire().await.expect("acquire");
        let start = policies(&pool).await;
        if undone_first {
            sqlx::raw_sql(&undo)
                .execute(&mut *conn)
                .await
                .expect("undo 543");
        }
        sqlx::query(change).execute(&mut *conn).await.expect(change);
        let theirs = policies(&pool).await;
        let file = if undone_first { &redo } else { &undo };
        let refused = sqlx::raw_sql(file).execute(&mut *conn).await;
        assert_eq!(outcome(refused), "55000", "{change}");
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("close the refused transaction");
        assert_eq!(policies(&pool).await, theirs, "{change}");

        // Back to 543 for the next case.
        sqlx::raw_sql(
            "ALTER POLICY papers_update ON papers \
             USING ((SELECT epigraph_bypass()) OR (SELECT epigraph_definer_bypass()) \
                    OR visibility = 'public' \
                    OR owner_group_id = ANY ((SELECT epigraph_session_groups())::uuid[])) \
             WITH CHECK ((SELECT epigraph_bypass()) OR (SELECT epigraph_definer_bypass()) \
                    OR owner_group_id = ANY ((SELECT epigraph_writable_groups())::uuid[]))",
        )
        .execute(&mut *conn)
        .await
        .expect("restore");
        assert_eq!(policies(&pool).await, start);
    }
}
