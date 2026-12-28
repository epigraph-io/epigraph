//! Migration 556: an instance admin corrects the name of an ingested author
//! (`IngestAuthorRepository::correct_name_conn`).
//!
//! * a live custodian corrects a public author record: only the name changes,
//!   and one `platform.custodial_act` row holds both names and the reason;
//! * everybody else is refused `AIL01`: an ordinary person, the record itself,
//!   a session with no principal, a maintenance session, and a custodian who is
//!   not elevated while admin scopes are armed;
//! * a group's own record and an unrecorded node are answered as an unknown id;
//!   a principal, an organization, a record of two ORCIDs and a merged record
//!   are refused;
//! * a name that is no name is refused;
//! * the function's owner, path and grants; the undo.
//!
//! The acts run as `epigraph_app` on a transaction stamped from the caller's
//! viewer, as a request does. The harness superuser seeds and reads back. All
//! names are invented. What a later ingest does with a corrected record is in
//! `epigraph-mcp/tests/ingest_author_orcid.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::pool::{ScopedPool, SessionGucMode};
use epigraph_db::{
    create_ingest_author_edge_if_absent_conn, AuthorRecord, DbError, IngestAuthorRepository,
    RefusalKind, Viewer,
};
use sqlx::PgPool;
use uuid::Uuid;

const ORCID_A: &str = "0000-0002-1825-0097";
const ORCID_B: &str = "0000-0001-5109-3700";

async fn app_pool(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

async fn person(pool: &PgPool, label: &str) -> Uuid {
    fixture::seed_human_operator(pool, label).await.0
}

async fn admin(pool: &PgPool) -> Uuid {
    let a = person(pool, "name-admin").await;
    fixture::make_custodian(pool, a).await;
    a
}

/// An author node of `name`, with no authorship yet.
async fn author_node(pool: &PgPool, name: &str) -> Uuid {
    let (_, key) = epigraph_crypto::did_key::did_key_for_author(None, name);
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES ($1, $2, 'seed-derived') RETURNING id",
    )
    .bind(key.as_slice())
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("author node")
}

/// Record `author` on a new public document, as the ingest does.
async fn recorded(pool: &PgPool, author: Uuid, record: &AuthorRecord) -> Uuid {
    let (writer, _) = fixture::seed_agent_with_group(pool, "name-ingester").await;
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title) VALUES ($1, 'A Fixture Paper') RETURNING id",
    )
    .bind(format!("10.9999/name.{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("paper");
    let scoped = app_pool(pool).await;
    let v = Viewer::resolve(pool, writer).await.expect("viewer");
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let (edge, created) = create_ingest_author_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        writer,
        author,
        paper,
        Some(serde_json::json!({"position": 0, "role": "author"})),
        Some(record),
    )
    .await
    .expect("author edge");
    tx.commit().await.expect("commit");
    assert!(created, "CALIBRATION: a new authorship");
    let public: bool = sqlx::query_scalar("SELECT visibility = 'public' FROM edges WHERE id = $1")
        .bind(edge.id)
        .fetch_one(pool)
        .await
        .expect("visibility");
    assert!(public, "CALIBRATION: a public authorship");
    edge.id
}

async fn by_name(pool: &PgPool, name: &str) -> Uuid {
    let id = author_node(pool, name).await;
    let name = epigraph_crypto::did_key::author_name_identity(name);
    recorded(pool, id, &AuthorRecord::Name { name }).await;
    id
}

fn orcid(orcid: &str) -> AuthorRecord {
    AuthorRecord::Orcid {
        orcid: orcid.to_string(),
        spelling: "A Spelling".to_string(),
    }
}

async fn correct_as(
    pool: &PgPool,
    who: Option<Uuid>,
    author: Uuid,
    name: &str,
    reason: &str,
) -> Result<epigraph_db::AuthorNameCorrection, DbError> {
    let scoped = app_pool(pool).await;
    let v = match who {
        Some(w) => Viewer::resolve(pool, w).await.expect("viewer"),
        None => fixture::public_viewer(pool).await,
    };
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = IngestAuthorRepository::correct_name_conn(&mut tx, author, name, reason).await;
    if r.is_ok() {
        tx.commit().await.expect("commit");
    }
    r
}

/// The refusal's kind and message.
fn refused(r: Result<epigraph_db::AuthorNameCorrection, DbError>) -> (RefusalKind, String) {
    match r {
        Err(DbError::Refused { kind, message }) => (kind, message),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Everything a refused correction must leave: the names, and the audit rows.
async fn state(pool: &PgPool) -> (Vec<(Uuid, Option<String>)>, i64) {
    let names = sqlx::query_as("SELECT id, display_name FROM agents ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("names");
    let audit = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE details->>'act' = 'agent.name_correct'",
    )
    .fetch_one(pool)
    .await
    .expect("audit");
    (names, audit)
}

/// A row without its name and its `updated_at`, and every edge.
async fn the_rest(pool: &PgPool, author: Uuid) -> (serde_json::Value, serde_json::Value) {
    sqlx::query_as(
        "SELECT (SELECT to_jsonb(a) - 'display_name' - 'updated_at' FROM agents a WHERE a.id = $1), \
                (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM edges e)",
    )
    .bind(author)
    .fetch_one(pool)
    .await
    .expect("the rest")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_corrects_the_name_and_nothing_else(pool: PgPool) {
    let adm = admin(&pool).await;
    for (author, old) in [(by_name(&pool, "Imogen Rsak").await, "Imogen Rsak"), {
        let id = author_node(&pool, "I. Rsak").await;
        recorded(&pool, id, &orcid(ORCID_A)).await;
        (id, "I. Rsak")
    }] {
        let before = the_rest(&pool, author).await;
        let done = correct_as(&pool, Some(adm), author, "  Imogen Rask\n", "misspelt")
            .await
            .expect("an admin corrects the name");
        assert_eq!(done.agent_id, author);
        assert_eq!(done.old_name.as_deref(), Some(old));
        assert_eq!(done.new_name, "Imogen Rask");
        let stored: String = sqlx::query_scalar("SELECT display_name FROM agents WHERE id = $1")
            .bind(author)
            .fetch_one(&pool)
            .await
            .expect("name");
        assert_eq!(stored, "Imogen Rask");
        assert_eq!(the_rest(&pool, author).await, before, "nothing else moved");
        let (actor, details): (Uuid, serde_json::Value) = sqlx::query_as(
            "SELECT agent_id, details FROM security_events \
              WHERE event_type = 'platform.custodial_act' AND details->>'target' = $1::text",
        )
        .bind(author.to_string())
        .fetch_one(&pool)
        .await
        .expect("exactly one audit row");
        assert_eq!(actor, adm);
        assert_eq!(details["act"], "agent.name_correct", "{details}");
        assert!(details["assignment_id"].is_string(), "{details}");
        assert_eq!(
            details["details"],
            serde_json::json!({"old_name": old, "new_name": "Imogen Rask",
                               "reason": "misspelt", "migration": 556})
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_a_live_custodian_corrects_a_name(pool: PgPool) {
    let adm = admin(&pool).await;
    let ordinary = person(&pool, "name-ordinary").await;
    let author = by_name(&pool, "Oskar Vnen").await;
    let before = state(&pool).await;
    // Each before anything is said about the record: an unknown one, too.
    for target in [author, Uuid::new_v4()] {
        for who in [Some(ordinary), Some(author), None] {
            let (kind, text) =
                refused(correct_as(&pool, who, target, "Oskar Venn", "misspelt").await);
            assert_eq!(kind, RefusalKind::Authority, "{who:?}: {text}");
            assert!(text.starts_with("AIL01: "), "{who:?}: {text}");
        }
    }
    // The harness superuser is a maintenance session: no person, no act.
    let mut conn = pool.acquire().await.expect("conn");
    let r = IngestAuthorRepository::correct_name_conn(&mut conn, author, "Oskar Venn", "misspelt")
        .await;
    assert!(refused(r).1.starts_with("AIL01: "));
    drop(conn);
    assert_eq!(state(&pool).await, before, "nothing was changed");

    // Armed, the custodian has to be elevated.
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT public.epigraph_set_admin_scope_enforcement(true, 'fixture')")
            .execute(&mut *conn)
            .await
            .expect("arm admin scopes");
        (conn, ())
    })
    .await;
    let (_, text) = refused(correct_as(&pool, Some(adm), author, "Oskar Venn", "misspelt").await);
    assert!(text.starts_with("AIL01: "), "{text}");
    assert_eq!(state(&pool).await, before, "nothing was changed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_record_that_is_no_public_author_is_refused(pool: PgPool) {
    let adm = admin(&pool).await;
    let unrecorded = author_node(&pool, "Una Birsk").await;

    let private = by_name(&pool, "Pia Hlom").await;
    let (_, group) = fixture::seed_agent_with_group(&pool, "name-private").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE source_id = $1",
    )
    .bind(private)
    .bind(group)
    .execute(&pool)
    .await
    .expect("the authorship made private");

    let scoped: Uuid = {
        let mut tx = pool.begin().await.expect("begin");
        let key = epigraph_crypto::did_key::group_author_key(None, "Sol Tvrat");
        let id = epigraph_db::AgentRepository::create_group_author_conn(
            &mut tx,
            group,
            &key,
            "Sol Tvrat",
        )
        .await
        .expect("the group's own record");
        tx.commit().await.expect("commit");
        id
    };

    // A principal, although an ingest recorded it.
    let principal = by_name(&pool, "Per Prinz").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(principal)
    .execute(&pool)
    .await
    .expect("a membership");
    let organization = by_name(&pool, "org:Acme").await;
    let two = author_node(&pool, "Two People").await;
    recorded(&pool, two, &orcid(ORCID_A)).await;
    recorded(&pool, two, &orcid(ORCID_B)).await;
    let (kept, merged) = (
        author_node(&pool, "Mona Kept").await,
        author_node(&pool, "Mona Kpet").await,
    );
    recorded(&pool, kept, &orcid(ORCID_A)).await;
    recorded(&pool, merged, &orcid(ORCID_A)).await;
    sqlx::query("SELECT public.epigraph_merge_authors($1, $2, 'same_orcid')")
        .bind(kept)
        .bind(merged)
        .execute(&pool)
        .await
        .expect("merge");

    let before = state(&pool).await;
    let unknown = Uuid::new_v4();
    let answer = |id: Uuid| {
        format!("AIL02: {id} is no public author record of a document ingest; nothing was changed")
    };
    for (what, id) in [
        ("unknown", unknown),
        ("unrecorded", unrecorded),
        ("private", private),
        ("scoped", scoped),
    ] {
        let (kind, text) = refused(correct_as(&pool, Some(adm), id, "Right Name", "why").await);
        assert_eq!((kind, text), (RefusalKind::Input, answer(id)), "{what}");
    }
    // Told apart by its reason; a merged record has lost its authorships.
    for (what, id, says) in [
        ("principal", principal, "AIL03: "),
        ("organization", organization, "is an organization"),
        ("two", two, "more than one ORCID"),
        ("merged", merged, "nothing was changed"),
    ] {
        let (kind, text) = refused(correct_as(&pool, Some(adm), id, "Right Name", "why").await);
        assert_eq!(kind, RefusalKind::Input, "{what}: {text}");
        assert!(text.contains(says), "{what}: {text}");
    }
    assert_eq!(state(&pool).await, before, "nothing was changed");
    correct_as(&pool, Some(adm), kept, "Mona Keft", "why")
        .await
        .expect("CONTROL: the record it was merged into is corrected");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_name_that_is_no_name_is_refused(pool: PgPool) {
    let adm = admin(&pool).await;
    let author = by_name(&pool, "Cato Rennikc").await;
    let before = state(&pool).await;
    let long = "x".repeat(256);
    for (name, reason) in [
        ("", "why"),
        (" \t\n", "why"),
        (long.as_str(), "why"),
        ("org:Cato Rennick", "why"),
        ("Cato\u{7}Rennick", "why"),
        ("Cato\u{202e}Rennick", "why"),
        ("Cato\u{200b}Rennick", "why"),
        ("Cato Rennikc", "why"),
        (" Cato Rennikc ", "why"),
        ("Cato Rennick", ""),
        ("Cato Rennick", " \n"),
    ] {
        let (kind, text) = refused(correct_as(&pool, Some(adm), author, name, reason).await);
        assert_eq!(kind, RefusalKind::Input, "{name:?}: {text}");
        assert!(text.starts_with("AIL02: "), "{name:?}: {text}");
    }
    assert_eq!(state(&pool).await, before, "nothing was changed");
    // 255 characters fit, and letters of any script are letters.
    for name in [
        "\u{f6}".repeat(255).as_str(),
        "\u{738b}\u{4f1f}",
        "O\u{2019}Neil, Jr.",
        "\u{646}\u{200c}\u{645}",
    ] {
        let done = correct_as(&pool, Some(adm), author, name, "why")
            .await
            .unwrap_or_else(|e| panic!("{name:?}: {e}"));
        assert_eq!(done.new_name, name);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_function_is_the_maintenance_roles_and_the_undo_drops_it(pool: PgPool) {
    const SIG: &str = "public.epigraph_correct_author_name(uuid, text, text)";
    let (definer, owner, config, public, app): (bool, String, Vec<String>, bool, bool) =
        sqlx::query_as(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.proconfig, \
                    has_function_privilege('public', p.oid, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', p.oid, 'EXECUTE') \
               FROM pg_proc p WHERE p.oid = $1::regprocedure",
        )
        .bind(SIG)
        .fetch_one(&pool)
        .await
        .expect("pg_proc");
    assert!(definer);
    assert_eq!(owner, "epigraph_maintenance");
    assert_eq!(config, ["search_path=pg_catalog, pg_temp"]);
    assert!(!public, "not for PUBLIC");
    assert!(app, "for the application role");

    let adm = admin(&pool).await;
    let author = by_name(&pool, "Dalia Wnyn").await;
    correct_as(&pool, Some(adm), author, "Dalia Wynn", "misspelt")
        .await
        .expect("correct");
    let after = state(&pool).await;
    for _ in 0..2 {
        sqlx::raw_sql(include_str!("../../../docs/runbooks/556-undo.sql"))
            .execute(&pool)
            .await
            .expect("undo");
        let left: Option<String> = sqlx::query_scalar("SELECT to_regprocedure($1)::text")
            .bind(SIG)
            .fetch_one(&pool)
            .await
            .expect("regprocedure");
        assert_eq!(left, None);
    }
    assert_eq!(state(&pool).await, after, "the name and its audit row stay");
    sqlx::raw_sql(include_str!(
        "../../../migrations/556_correct_ingested_author_name.sql"
    ))
    .execute(&pool)
    .await
    .expect("556 applies again");
    correct_as(&pool, Some(adm), author, "Dalia Winn", "again")
        .await
        .expect("and works");
}
