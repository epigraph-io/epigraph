//! Migration 493 (backlog 16f30831, K9): a DOI is one external identity
//! whatever its letter case.
//!
//! What is pinned:
//!
//! * the trigger and `ExternalRef::new` key an id the same way: a `doi` id
//!   with its ASCII letters lower-cased, any other id as written;
//! * the migration re-keys the rows written before it (one row per DOI and
//!   record, the first entry's), keeps every `properties.external` and every
//!   other scheme's rows, and the CHECK refuses an unfolded row;
//! * it refuses 23505, changing nothing, when two current records of one owner
//!   group declare one DOI in different case, and 55000 over another body;
//! * under a role that row security filters, even one that owns everything it
//!   changes, it fails and changes nothing;
//! * `docs/runbooks/493-undo.sql` restores 429's body and the rows as written,
//!   is idempotent and refuses a later re-statement. Under such a role it
//!   refuses 55000 and changes nothing; a maintenance login completes it.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/maintenance_login.rs"]
mod login;

use epigraph_db::ExternalRef;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const UNDO: &str = include_str!("../../../docs/runbooks/493-undo.sql");
/// md5 of 429's prosrc.
const BODY_429: &str = "b46d33f1322e409bef32f264d454bf84";

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

/// Migrate up to and including `version`, on one connection.
async fn migrate(pool: &PgPool, version: i64) -> Result<(), String> {
    let migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| format!("{e:?}"));
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

async fn sync_fn(pool: &PgPool) -> (String, String, Option<String>) {
    sqlx::query_as(
        "SELECT md5(p.prosrc), r.rolname::text, p.proacl::text \
           FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
          WHERE p.oid = to_regprocedure('public.epigraph_sync_external_identifiers()')",
    )
    .fetch_one(pool)
    .await
    .expect("the sync function")
}

async fn paper(pool: &PgPool, key: &str, group: Uuid, external: Value) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id, properties) \
         VALUES ($1, 'A paper', 'group', $2, $3) RETURNING id",
    )
    .bind(key)
    .bind(group)
    .bind(json!({ "external": external }))
    .fetch_one(pool)
    .await
    .expect("seed a declared paper")
}

/// `(scheme, external_id, version, is_current)` of one record, in key order.
async fn rows_of(pool: &PgPool, id: Uuid) -> Vec<(String, String, Option<String>, bool)> {
    sqlx::query_as(
        "SELECT scheme, external_id, version, is_current FROM external_identifiers \
          WHERE record_id = $1 ORDER BY scheme, external_id COLLATE \"C\"",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("crosswalk rows")
}

fn row(scheme: &str, id: &str, version: Option<&str>) -> (String, String, Option<String>, bool) {
    (scheme.into(), id.into(), version.map(str::to_string), true)
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_trigger_and_the_lookup_key_an_id_alike(pool: PgPool) {
    let (_, group) = fixture::seed_agent_with_group(&pool, "k9fold").await;
    for (n, (scheme, id, keyed)) in [
        (" DOI ", " 10.1000/AbC ", "10.1000/abc"),
        // ASCII letters only, whatever the database's locale.
        ("doi", "10.1000/\u{c9}A\u{130}", "10.1000/\u{c9}a\u{130}"),
        ("nanopub", "RAbC", "RAbC"),
        ("doi+x", "AbC", "AbC"),
    ]
    .into_iter()
    .enumerate()
    {
        let declared = json!([{"scheme": scheme, "id": id}]);
        let p = paper(&pool, &format!("10.5555/fold-{n}"), group, declared.clone()).await;
        let looked_up = ExternalRef::new(scheme, id, None).expect("valid");
        assert_eq!(rows_of(&pool, p).await[0].1, keyed, "{scheme}:{id} stored");
        assert_eq!(looked_up.id, keyed, "{scheme}:{id} looked up");
        let kept: Value =
            sqlx::query_scalar("SELECT properties -> 'external' FROM papers WHERE id = $1")
                .bind(p)
                .fetch_one(&pool)
                .await
                .expect("properties");
        assert_eq!(kept, declared, "the record keeps the source's spelling");
    }
    let unfolded = sqlx::query(
        "INSERT INTO external_identifiers (record_kind, record_id, scheme, external_id, \
         record_group_id, is_current) VALUES ('paper', $1, 'doi', '10.1/A', $2, true)",
    )
    .bind(Uuid::new_v4())
    .bind(group)
    .execute(&pool)
    .await;
    assert_eq!(
        unfolded.as_ref().err().and_then(sqlstate).as_deref(),
        Some("23514"),
        "no path stores an unfolded DOI: {unfolded:?}"
    );
}

#[sqlx::test(migrations = false)]
async fn the_migration_re_keys_earlier_rows_and_the_undo_puts_them_back(pool: PgPool) {
    migrate(&pool, 492).await.expect("migrate below 493");
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9refold").await;
    let twice = json!([
        {"scheme": "doi", "id": "10.5555/Two", "version": "1"},
        {"scheme": "nanopub", "id": "RAbC"},
        {"scheme": "DOI", "id": "10.5555/TWO", "version": "2"},
    ]);
    let p = paper(&pool, "10.5555/two", group, twice.clone()).await;
    let folded = paper(
        &pool,
        "10.5555/low",
        group,
        json!([{"scheme": "doi", "id": "10.5555/low"}]),
    )
    .await;
    let a = fixture::seed_group_claim(&pool, agent, group, "a retired declaring claim").await;
    let b = fixture::seed_group_claim(&pool, agent, group, "the other end").await;
    let edge = fixture::seed_edge(&pool, a, b).await;
    for (table, id, doi) in [
        ("claims", a, "10.5555/CLAIM"),
        ("edges", edge, "10.5555/EDGE"),
    ] {
        sqlx::query(&format!(
            "UPDATE {table} SET properties = jsonb_set(properties, '{{external}}', $2) \
              WHERE id = $1"
        ))
        .bind(id)
        .bind(json!([{"scheme": "doi", "id": doi}]))
        .execute(&pool)
        .await
        .expect("declare");
    }
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
    )
    .bind(a)
    .execute(&pool)
    .await
    .expect("retire");
    let before_fn = sync_fn(&pool).await;
    assert_eq!(before_fn.0, BODY_429, "CALIBRATION: 429's body");
    let written = vec![
        row("doi", "10.5555/TWO", Some("2")),
        row("doi", "10.5555/Two", Some("1")),
        row("nanopub", "RAbC", None),
    ];
    assert_eq!(rows_of(&pool, p).await, written, "CALIBRATION: as written");

    migrate(&pool, 493).await.expect("apply 493");
    let after_fn = sync_fn(&pool).await;
    assert_ne!(after_fn.0, before_fn.0);
    assert_eq!(
        (&after_fn.1, &after_fn.2),
        (&before_fn.1, &before_fn.2),
        "493 keeps the function's owner and ACL"
    );
    assert_eq!(
        rows_of(&pool, p).await,
        vec![
            row("doi", "10.5555/two", Some("1")),
            row("nanopub", "RAbC", None)
        ],
        "one row per DOI, the first entry's; another scheme's row untouched"
    );
    assert_eq!(
        rows_of(&pool, folded).await,
        vec![row("doi", "10.5555/low", None)]
    );
    assert_eq!(
        rows_of(&pool, edge).await,
        vec![row("doi", "10.5555/edge", None)]
    );
    assert_eq!(
        rows_of(&pool, a).await,
        vec![("doi".into(), "10.5555/claim".into(), None, false)],
        "a retired record's row stays lineage"
    );
    let kept: Value =
        sqlx::query_scalar("SELECT properties -> 'external' FROM papers WHERE id = $1")
            .bind(p)
            .fetch_one(&pool)
            .await
            .expect("properties");
    assert_eq!(kept, twice, "no record is rewritten");

    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert_eq!(sync_fn(&pool).await, before_fn, "run {run}: 429's body");
        assert_eq!(rows_of(&pool, p).await, written, "run {run}: as written");
        assert_eq!(
            rows_of(&pool, a).await,
            vec![("doi".into(), "10.5555/CLAIM".into(), None, false)]
        );
        assert_eq!(
            rows_of(&pool, edge).await,
            vec![row("doi", "10.5555/EDGE", None)]
        );
    }

    restate(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let refused = sqlx::raw_sql(UNDO).execute(&mut *conn).await;
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the refused undo");
    assert_eq!(
        refused.as_ref().err().and_then(sqlstate).as_deref(),
        Some("55000"),
        "the undo refuses a body it did not come from: {refused:?}"
    );
}

/// Add one comment line to the sync function, as another migration might.
async fn restate(pool: &PgPool) {
    sqlx::raw_sql(
        "DO $$ BEGIN EXECUTE replace(pg_get_functiondef(\
         to_regprocedure('public.epigraph_sync_external_identifiers()')), \
         'AS $function$', 'AS $function$-- a re-statement' || chr(10)); END $$",
    )
    .execute(pool)
    .await
    .expect("re-state");
}

#[sqlx::test(migrations = false)]
async fn the_migration_refuses_two_current_holders_and_an_unknown_body(pool: PgPool) {
    migrate(&pool, 492).await.expect("migrate below 493");
    let (_, group) = fixture::seed_agent_with_group(&pool, "k9clash").await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "k9clash-other").await;
    let doi = |id: &str| json!([{"scheme": "doi", "id": id}]);
    let upper = paper(&pool, "10.5555/clash-1", group, doi("10.5555/CLASH")).await;
    let lower = paper(&pool, "10.5555/clash-2", group, doi("10.5555/clash")).await;
    // Another owner group's record is no clash.
    let elsewhere = paper(&pool, "10.5555/clash-3", other, doi("10.5555/Clash")).await;

    let err = migrate(&pool, 493).await.expect_err("two current holders");
    assert!(
        err.contains("23505") && err.contains("493: 1 DOI(s)"),
        "{err}"
    );
    assert_eq!(sync_fn(&pool).await.0, BODY_429, "nothing was changed");
    assert_eq!(
        rows_of(&pool, upper).await,
        vec![row("doi", "10.5555/CLASH", None)]
    );

    sqlx::query("UPDATE papers SET properties = properties - 'external' WHERE id = $1")
        .bind(lower)
        .execute(&pool)
        .await
        .expect("remove one declaration");
    restate(&pool).await;
    let err = migrate(&pool, 493).await.expect_err("an unknown body");
    assert!(
        err.contains("55000") && err.contains("epigraph_sync_external_identifiers"),
        "{err}"
    );
    // Back to 429's body: it applies, and each owner group keeps its holder.
    sqlx::raw_sql(
        "DO $$ BEGIN EXECUTE replace(pg_get_functiondef(\
         to_regprocedure('public.epigraph_sync_external_identifiers()')), \
         '-- a re-statement' || chr(10), ''); END $$",
    )
    .execute(&pool)
    .await
    .expect("restore the body");
    // A row whose record is gone is not dropped in silence.
    let orphan = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO external_identifiers \
             (record_kind, record_id, scheme, external_id, record_group_id, is_current) \
         VALUES ('paper', $1, 'doi', '10.5555/ORPHAN', $2, false)",
    )
    .bind(orphan)
    .bind(group)
    .execute(&pool)
    .await
    .expect("a row without a record");
    let err = migrate(&pool, 493).await.expect_err("a row would be lost");
    assert!(
        err.contains("55000") && err.contains("DOI rows of 1 record(s)"),
        "{err}"
    );
    assert_eq!(
        rows_of(&pool, orphan).await,
        vec![("doi".into(), "10.5555/ORPHAN".into(), None, false)],
        "nothing was changed"
    );
    sqlx::query("DELETE FROM external_identifiers WHERE record_id = $1")
        .bind(orphan)
        .execute(&pool)
        .await
        .expect("remove the row");
    migrate(&pool, 493)
        .await
        .expect("one holder per owner group");
    for id in [upper, elsewhere] {
        assert_eq!(
            rows_of(&pool, id).await,
            vec![row("doi", "10.5555/clash", None)]
        );
    }
}

const FILTERED: &str = "k9_493_filtered";

/// Run `sql` in one transaction on a session of [`FILTERED`], a role that owns
/// the crosswalk and its sync function but that row security filters.
async fn run_filtered(pool: &PgPool, sql: &str) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await.expect("conn");
    sqlx::raw_sql(&format!("SET SESSION AUTHORIZATION {FILTERED}"))
        .execute(&mut *conn)
        .await
        .expect("become the filtered role");
    let r = sqlx::raw_sql(sql).execute(&mut *conn).await.map(|_| ());
    sqlx::raw_sql("ROLLBACK; RESET SESSION AUTHORIZATION; RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("restore the session");
    r
}

/// Make [`FILTERED`] the owner of the crosswalk and its sync function.
async fn own_as_filtered(pool: &PgPool) {
    // A role is cluster-wide: another run may have left it.
    sqlx::raw_sql(&format!(
        "DO $$ BEGIN CREATE ROLE {FILTERED} NOSUPERUSER NOBYPASSRLS; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$; \
         GRANT ALL ON SCHEMA public TO {FILTERED}; \
         GRANT SELECT ON ALL TABLES IN SCHEMA public TO {FILTERED}; \
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {FILTERED}; \
         ALTER TABLE public.external_identifiers OWNER TO {FILTERED}; \
         ALTER FUNCTION public.epigraph_sync_external_identifiers() OWNER TO {FILTERED}"
    ))
    .execute(pool)
    .await
    .expect("the filtered role");
}

#[sqlx::test(migrations = false)]
async fn a_role_row_security_filters_changes_nothing(pool: PgPool) {
    migrate(&pool, 492).await.expect("migrate below 493");
    let (_, group) = fixture::seed_agent_with_group(&pool, "k9filter").await;
    let doi = json!([{"scheme": "doi", "id": "10.5555/FILTER"}]);
    let p = paper(&pool, "10.5555/filter", group, doi).await;
    own_as_filtered(&pool).await;
    let file = MIGRATOR
        .migrations
        .iter()
        .find(|m| m.version == 493)
        .expect("493");
    let up = format!("BEGIN; {}\nCOMMIT;", file.sql);
    // The role reads no row to re-derive; the CHECK's own scan, which row
    // security does not filter, finds the unfolded one.
    let e = run_filtered(&pool, &up).await.expect_err("493");
    assert_eq!(sqlstate(&e).as_deref(), Some("23514"), "{e}");
    assert!(
        e.to_string().contains("external_identifiers_doi_folded"),
        "{e}"
    );
    assert_eq!(sync_fn(&pool).await.0, BODY_429, "nothing was changed");
    assert_eq!(
        rows_of(&pool, p).await,
        vec![row("doi", "10.5555/FILTER", None)]
    );

    migrate(&pool, 493).await.expect("apply 493 as a superuser");
    assert_eq!(
        rows_of(&pool, p).await,
        vec![row("doi", "10.5555/filter", None)]
    );

    sqlx::raw_sql(&format!("DROP OWNED BY {FILTERED} CASCADE"))
        .execute(&pool)
        .await
        .expect("drop what the role owns in this database");
}

/// The undo reads the rows it puts back, so it must not start under a login that
/// row security filters: with no row in sight it once reported success.
#[sqlx::test(migrations = false)]
async fn the_undo_refuses_a_login_that_does_not_see_every_row(pool: PgPool) {
    migrate(&pool, 493).await.expect("migrate to 493");
    let (_, group) = fixture::seed_agent_with_group(&pool, "k9undo").await;
    let hidden = paper(
        &pool,
        "10.5555/hidden",
        group,
        json!([{"scheme": "doi", "id": "10.5555/HIDDEN"}]),
    )
    .await;
    let open: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id, properties) \
         VALUES ('10.5555/open', 'An open paper', 'public', $1, $2) RETURNING id",
    )
    .bind(fixture::world_group(&pool).await)
    .bind(json!({"external": [{"scheme": "doi", "id": "10.5555/OPEN"}]}))
    .fetch_one(&pool)
    .await
    .expect("a paper everybody reads");
    own_as_filtered(&pool).await;
    let body = sync_fn(&pool).await;

    for seen in [1_i64, 0] {
        if seen == 0 {
            sqlx::query("DELETE FROM external_identifiers WHERE record_id = $1")
                .bind(open)
                .execute(&pool)
                .await
                .expect("take the visible row away");
        }
        let premise = format!(
            "DO $$ BEGIN ASSERT (SELECT count(*) FROM public.external_identifiers) = {seen}; END $$"
        );
        run_filtered(&pool, &premise)
            .await
            .unwrap_or_else(|e| panic!("PREMISE: the login sees {seen} row(s): {e}"));

        let e = run_filtered(&pool, UNDO)
            .await
            .expect_err("the undo must refuse a login that sees part of the rows");
        assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
        assert!(e.to_string().contains("row security filters"), "{e}");
        assert_eq!(sync_fn(&pool).await, body, "nothing was undone");
        assert_eq!(
            rows_of(&pool, hidden).await,
            vec![row("doi", "10.5555/hidden", None)]
        );
    }

    sqlx::raw_sql(&format!("DROP OWNED BY {FILTERED} CASCADE"))
        .execute(&pool)
        .await
        .expect("drop what the role owns in this database");
}

/// A maintenance login is under row security too, but its policies admit it to
/// every row: the undo completes.
#[sqlx::test(migrations = false)]
async fn a_maintenance_login_completes_the_undo(pool: PgPool) {
    migrate(&pool, 493).await.expect("migrate to 493");
    let (_, group) = fixture::seed_agent_with_group(&pool, "k9maint").await;
    let doi = json!([{"scheme": "doi", "id": "10.5555/MAINT"}]);
    let p = paper(&pool, "10.5555/maint", group, doi).await;
    let (role, session) = login::maintenance_login(&pool, "k9_493").await;
    sqlx::raw_sql(&format!(
        "GRANT CREATE ON SCHEMA public TO {role}; \
         ALTER TABLE public.external_identifiers OWNER TO {role}; \
         ALTER FUNCTION public.epigraph_sync_external_identifiers() OWNER TO {role}"
    ))
    .execute(&pool)
    .await
    .expect("the login owns what the undo changes");
    let filtered: bool =
        sqlx::query_scalar("SELECT row_security_active('public.external_identifiers')")
            .fetch_one(&session)
            .await
            .expect("row_security_active");
    assert!(filtered, "PREMISE: row security applies to the login");

    let undone = sqlx::raw_sql(UNDO).execute(&session).await.map(|_| ());
    let (body, rows) = (sync_fn(&pool).await.0, rows_of(&pool, p).await);
    sqlx::raw_sql(&format!(
        "REASSIGN OWNED BY {role} TO CURRENT_USER; DROP OWNED BY {role}"
    ))
    .execute(&pool)
    .await
    .expect("take back what the login owned");
    login::drop_login(&pool, &role, session).await;
    undone.expect("a login that sees every row completes the undo");
    assert_eq!(body, BODY_429);
    assert_eq!(rows, vec![row("doi", "10.5555/MAINT", None)]);
}
