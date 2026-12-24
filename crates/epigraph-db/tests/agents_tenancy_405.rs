//! Migration 405 (backlog 34864fb5): a non-public ingest's name-derived
//! author node is a group row of `agents`, and nothing else ever is.
//!
//! * Row security: a group author node is read by its group's members only
//!   (and by no unstamped session), and only a writer of the group creates
//!   one. Before 405 `agents_identity` was `USING (true)`.
//! * The shape: no principal (`ed25519` signer, `derived` OAuth placeholder)
//!   can be scoped, whoever writes it; the application role cannot re-tenant
//!   an agent at all.
//! * Edges: an edge from a group author node takes the node's group, on
//!   insert (`epigraph_node_tenancy`) and on a claim's re-tenant
//!   (`epigraph_propagate_tenancy`).
//! * `docs/runbooks/405-undo.sql`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

const WORLD: Uuid = Uuid::nil();

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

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

fn key(name: &str) -> [u8; 32] {
    epigraph_crypto::did_key::did_key_for_author(None, name).1
}

struct AppWorld {
    scoped: ScopedPool,
    plain: PgPool,
    a: Viewer,
    s: Viewer,
    g: Uuid,
    h: Uuid,
}

async fn app_world(pool: &PgPool) -> AppWorld {
    let (a, g) = fixture::seed_agent_with_group(pool, "agents405-a").await;
    let (_b, h) = fixture::seed_agent_with_group(pool, "agents405-b").await;
    let (s, _) = fixture::seed_agent_with_group(pool, "agents405-stranger").await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    AppWorld {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        a: Viewer::resolve(pool, a).await.expect("viewer a"),
        s: Viewer::resolve(pool, s).await.expect("viewer s"),
        g,
        h,
    }
}

/// `a`'s group author node for `name`, created on a committed stamped
/// transaction as `a`.
async fn group_node(w: &AppWorld, name: &str) -> Uuid {
    let mut tx = w.scoped.begin_as(&w.a).await.expect("stamped tx");
    let id = AgentRepository::create_group_author_conn(&mut tx, w.g, &key(name), name)
        .await
        .expect("a's group author node");
    tx.commit().await.expect("commit");
    id
}

async fn reads(w: &AppWorld, viewer: &Viewer, id: Uuid) -> bool {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *read)
        .await
        .expect("read");
    read.commit().await.expect("close");
    n == 1
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_group_author_node_is_read_by_its_group_only(pool: PgPool) {
    let w = app_world(&pool).await;
    let name = "Ingrith Mallowbury";
    let node = group_node(&w, name).await;

    assert!(reads(&w, &w.a, node).await, "the group's member reads it");
    assert!(
        !reads(&w, &w.s, node).await,
        "a stranger must not read another group's author node"
    );
    let unstamped: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE id = $1")
        .bind(node)
        .fetch_one(&w.plain)
        .await
        .expect("unstamped read");
    assert_eq!(
        unstamped, 0,
        "an unstamped session reads public agents only"
    );

    // Idempotent per group, and the public node of the name is not it.
    assert_eq!(
        group_node(&w, name).await,
        node,
        "one node per name per group"
    );
    let row: (Option<Uuid>, Vec<u8>, String) =
        sqlx::query_as("SELECT scope_group_id, public_key, key_kind FROM agents WHERE id = $1")
            .bind(node)
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!(row.0, Some(w.g), "scoped to a's group");
    assert_ne!(
        row.1.as_slice(),
        key(name).as_slice(),
        "the group node never holds the name-derived key (the public node's)"
    );
    assert_eq!(row.2, "seed-derived", "not a verifier");

    // Only a writer of the group creates one.
    let mut tx = w.scoped.begin_as(&w.a).await.expect("stamped tx");
    let refused = AgentRepository::create_group_author_conn(&mut tx, w.h, &key(name), name).await;
    assert!(
        refused.is_err(),
        "a session that does not write group h cannot create h's author node"
    );
    drop(tx);

    // The write policy itself, not the read policy: that insert RETURNs, so
    // the read policy alone refuses it. A plain INSERT (no RETURNING, no ON
    // CONFLICT) is checked by INSERT policies only, so only
    // `agents_scoped_row_writable` can refuse this one.
    plain_scoped_insert(&w, w.g, "Calibrant Oakhollow")
        .await
        .expect("CALIBRATION: a plain insert into a group the session writes is admitted");
    let err = plain_scoped_insert(&w, w.h, "Calibrant Oakhollow")
        .await
        .expect_err("a plain insert into a group the session does not write");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

/// A plain `INSERT` of a scoped author node as `a` into `group`, rolled back.
async fn plain_scoped_insert(w: &AppWorld, group: Uuid, name: &str) -> Result<(), sqlx::Error> {
    let mut tx = w.scoped.begin_as(&w.a).await.expect("stamped tx");
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind, \
                             scope_group_id, scoped_name_key) \
         VALUES ($1, $2, $3, 'seed-derived', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(
        epigraph_crypto::AgentSigner::generate()
            .public_key()
            .as_slice(),
    )
    .bind(name)
    .bind(group)
    .bind(key(name).as_slice())
    .execute(&mut *tx)
    .await?;
    tx.rollback().await.expect("rollback");
    Ok(())
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_principal_is_ever_scoped(pool: PgPool) {
    let w = app_world(&pool).await;
    let principal = w.a.principal().expect("a");
    // 475's guard refuses a principal before the row's own constraints are
    // read (`author_narrowing_475.rs`); this test is about the constraints.
    sqlx::query("ALTER TABLE agents DISABLE TRIGGER agents_narrowing_guard")
        .execute(&pool)
        .await
        .expect("the constraints alone");
    for kind in ["ed25519", "derived"] {
        let err = sqlx::query(
            "UPDATE agents SET key_kind = $2, scope_group_id = $3, scoped_name_key = $4 \
              WHERE id = $1",
        )
        .bind(principal)
        .bind(kind)
        .bind(w.g)
        .bind(key("anyone").as_slice())
        .execute(&pool)
        .await
        .expect_err("a principal is never scoped, even for a superuser");
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{kind}: {err}");
    }
    // The control: the same UPDATE on a seed-derived row is admitted, so the
    // refusals above are the key-kind arm, not the statement.
    sqlx::query(
        "UPDATE agents SET key_kind = 'seed-derived', scope_group_id = $2, \
                scoped_name_key = $3 WHERE id = $1",
    )
    .bind(principal)
    .bind(w.g)
    .bind(key("anyone").as_slice())
    .execute(&pool)
    .await
    .expect("CALIBRATION: a seed-derived row may be scoped");
    // A scope comes with its key, and a key with its scope.
    let err = sqlx::query("UPDATE agents SET scoped_name_key = NULL WHERE id = $1")
        .bind(principal)
        .execute(&pool)
        .await
        .expect_err("a scope without its key");
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // The application role re-tenants no agent, not even its own row.
    let mut tx = w.scoped.begin_as(&w.a).await.expect("stamped tx");
    let err = sqlx::query("UPDATE agents SET scope_group_id = NULL WHERE id = $1")
        .bind(principal)
        .execute(&mut *tx)
        .await
        .expect_err("no application UPDATE of an agent's scope");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

async fn edge_tenancy(pool: &PgPool, edge: Uuid) -> (Uuid, String, Option<Uuid>) {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge tenancy")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_from_a_group_author_node_takes_its_group(pool: PgPool) {
    let w = app_world(&pool).await;
    let node = group_node(&w, "Theodric Pellingham").await;
    let author = w.a.principal().expect("a");
    let claim = fixture::seed_public_claim(&pool, author, "a statement the node asserts").await;
    let asserts: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', 'asserts') RETURNING id",
    )
    .bind(node)
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("asserts edge");
    assert_eq!(
        edge_tenancy(&pool, asserts).await,
        (w.g, "group".into(), None),
        "group author node -> public claim meets to the node's group, not ('public', world)"
    );

    // The claim is made private to ANOTHER group: the propagation re-meets
    // the edge with the node's own row, so it is co-owned, never the claim
    // group's alone (which would show h's members g's author node).
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(w.h)
        .execute(&pool)
        .await
        .expect("privatize the claim into h");
    assert_eq!(
        edge_tenancy(&pool, asserts).await,
        (w.g, "group".into(), Some(w.h)),
        "the re-meet keeps the author node's group as an owner"
    );

    // The control: a PUBLIC agent still contributes ('public', world).
    let plain: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', 'asserts') RETURNING id",
    )
    .bind(author)
    .bind(fixture::seed_public_claim(&pool, author, "a statement a public agent asserts").await)
    .fetch_one(&pool)
    .await
    .expect("public asserts edge");
    assert_eq!(
        edge_tenancy(&pool, plain).await,
        (WORLD, "public".into(), None)
    );
}

// =====================================================================
// docs/runbooks/405-undo.sql
// =====================================================================

/// The `public` catalog by name: relations, `agents` columns, functions
/// (whole definition, owner and ACL), policies (with their expressions),
/// triggers and constraints.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col agents.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) \
                || ' ' || a.attnotnull::text \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.agents'::regclass AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname || ' ' || pol.polcmd::text || ' ' \
                || COALESCE(pg_get_expr(pol.polqual, pol.polrelid), '-') || ' ' \
                || COALESCE(pg_get_expr(pol.polwithcheck, pol.polrelid), '-') \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/405-undo.sql"),
    )
    .expect("405-undo.sql")
}

/// On a database migrated through 405 with only public agents, the undo
/// leaves the catalog exactly as it was below 405, and a second run changes
/// nothing.
#[sqlx::test(migrations = false)]
async fn the_405_undo_returns_the_catalog_below_405(pool: PgPool) {
    migrate(&pool, &up_to(404)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(405)).await;
    let through = catalog(&pool).await;
    assert!(
        through
            .difference(&before)
            .any(|e| e.starts_with("fn epigraph_node_tenancy(")),
        "CALIBRATION: 405 re-states the oracle"
    );
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo_sql())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 405"
        );
    }
}

/// A group author node refuses the undo and changes nothing.
#[sqlx::test(migrations = false)]
async fn the_405_undo_refuses_while_an_author_node_is_private(pool: PgPool) {
    migrate(&pool, &up_to(405)).await;
    let (_, g) = fixture::seed_agent_with_group(&pool, "undo-owner").await;
    sqlx::query(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, \
                             scoped_name_key) \
         VALUES ($1, 'Private Author', 'seed-derived', $2, $3)",
    )
    .bind(
        epigraph_crypto::AgentSigner::generate()
            .public_key()
            .as_slice(),
    )
    .bind(g)
    .bind(key("Private Author").as_slice())
    .execute(&pool)
    .await
    .expect("a group author node");
    let before = catalog(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let err = sqlx::raw_sql(&undo_sql())
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses while an author node is private");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the aborted transaction");
    drop(conn);
    assert!(
        format!("{err:?}").contains("group author nodes"),
        "the refusal says why: {err:?}"
    );
    assert_eq!(
        catalog(&pool).await,
        before,
        "nothing was changed by the refused undo"
    );
}
