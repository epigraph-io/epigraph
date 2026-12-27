//! Migration 478 and `docs/runbooks/478-undo.sql`: what current code reads
//! exists also where a table is older than migration 001.
//!
//! `older_shape` makes such a database: `edges` without `prov_type`, `evidence`
//! without its signature rule, and a `source_artifacts` with other columns.
//! `epigraph-cli/tests/older_tables_verbs.rs` runs the product's verbs on it.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const RULE: &str = "evidence_signature_requires_signer";

const OLDER_SHAPE: &str = "
    ALTER TABLE public.edges DROP COLUMN prov_type;
    ALTER TABLE public.evidence DROP CONSTRAINT evidence_signature_requires_signer;
    DROP TABLE public.source_artifacts;
    CREATE TABLE public.source_artifacts (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        kind character varying NOT NULL,
        source_type character varying NOT NULL,
        source_id uuid,
        tier character varying NOT NULL DEFAULT 'hot'
    );
    -- What 070 gives the maintenance role on every table it finds.
    GRANT SELECT, INSERT, UPDATE ON public.source_artifacts TO epigraph_maintenance;";

/// Run every migration up to `max` on one connection and reset it: 001's
/// pg_dump header leaves session-level SETs behind.
async fn migrate_to(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let migrator = sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = migrator.run(&mut *conn).await;
    if ran.is_err() {
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("ROLLBACK");
    }
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// Migrated to 445 as an older table set, then on to `max`.
async fn older_database(pool: &PgPool, max: i64) {
    migrate_to(pool, 445).await.expect("migrate to 445");
    exec(pool, OLDER_SHAPE).await;
    migrate_to(pool, max).await.expect("the later migrations");
}

fn repo_file(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn undo(pool: &PgPool) {
    exec(pool, &repo_file("docs/runbooks/478-undo.sql")).await;
}

/// The undo refuses with 55000. The file opens its own transaction, which the
/// refusal leaves aborted.
async fn undo_refuses(pool: &PgPool) {
    let mut conn = pool.acquire().await.expect("acquire");
    let err = sqlx::raw_sql(&repo_file("docs/runbooks/478-undo.sql"))
        .execute(&mut *conn)
        .await;
    assert_eq!(code(err), "55000");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
}

/// `edges.prov_type`: type, NOT NULL, has a default.
async fn column(pool: &PgPool) -> Option<(String, bool, bool)> {
    sqlx::query_as(
        "SELECT format_type(atttypid, atttypmod), attnotnull, atthasdef FROM pg_attribute \
          WHERE attrelid = 'public.edges'::regclass AND attname = 'prov_type' \
            AND NOT attisdropped",
    )
    .fetch_optional(pool)
    .await
    .expect("column")
}

/// The signature rule: its text, validated, comment.
async fn rule(pool: &PgPool) -> Option<(String, bool, Option<String>)> {
    sqlx::query_as(
        "SELECT pg_get_expr(conbin, conrelid), convalidated, obj_description(oid, 'pg_constraint') \
           FROM pg_constraint WHERE conrelid = 'public.evidence'::regclass AND conname = $1",
    )
    .bind(RULE)
    .fetch_optional(pool)
    .await
    .expect("rule")
}

/// The principal rule's body, and everything else about the function.
async fn function(pool: &PgPool) -> (String, String) {
    sqlx::query_as(
        "SELECT prosrc, concat_ws('|', proowner::regrole, proacl::text, prosecdef, provolatile, \
                proconfig::text, obj_description(oid, 'pg_proc')) \
           FROM pg_proc WHERE oid = 'public.epigraph_agent_principal_reason(uuid)'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("function")
}

async fn reason(pool: &PgPool, agent: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT public.epigraph_agent_principal_reason($1)")
        .bind(agent)
        .fetch_one(pool)
        .await
}

/// A node that nothing makes a principal.
async fn plain_node(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'A Plain Author', 'seed-derived') \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("author node")
}

fn code<T: std::fmt::Debug>(result: sqlx::Result<T>) -> String {
    let err = result.expect_err("must be refused");
    let db = err.as_database_error().expect("a database error");
    db.code().expect("a code").into_owned()
}

async fn sign(pool: &PgPool, evidence: Uuid, signer: Option<Uuid>) -> sqlx::Result<()> {
    sqlx::query("UPDATE evidence SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2 WHERE id = $1")
        .bind(evidence)
        .bind(signer)
        .execute(pool)
        .await
        .map(|_| ())
}

async fn evidence(pool: &PgPool) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, "signs").await;
    let claim = fixture::seed_public_claim(pool, agent, "a claim with evidence").await;
    sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, claim_id) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'document', $1) RETURNING id",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("evidence")
}

/// Built from 001: 478 takes no lock on either table (writers hold both),
/// changes one arm of the function and nothing else, and the undo returns it.
#[sqlx::test(migrations = false)]
async fn a_database_built_from_001_changes_in_one_arm_only(pool: PgPool) {
    migrate_to(&pool, 477).await.expect("migrate to 477");
    let (col, chk) = (column(&pool).await, rule(&pool).await);
    assert_eq!(col, Some(("character varying(100)".into(), false, false)));
    assert!(chk.as_ref().is_some_and(|c| c.1), "PREMISE: validated");
    let (body, rest) = function(&pool).await;
    let owner = plain_node(&pool).await;
    assert_eq!(reason(&pool, owner).await.expect("answers"), None);
    sqlx::query("INSERT INTO source_artifacts (agent_id, name) VALUES ($1, 'a file')")
        .bind(owner)
        .execute(&pool)
        .await
        .expect("artifact");
    let named = Some("the owner of a source artifact".to_string());
    assert_eq!(reason(&pool, owner).await.expect("answers"), named);

    let mut writer = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE evidence, edges IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("writers");
    migrate_to(&pool, 478).await.expect("478 waits for nothing");
    writer.rollback().await.expect("rollback");

    assert_eq!((column(&pool).await, rule(&pool).await), (col, chk.clone()));
    let (new_body, new_rest) = function(&pool).await;
    assert_eq!(new_rest, rest, "owner, ACL, settings and comment");
    let differing = |a: &str, b: &str| -> Vec<String> {
        let b: Vec<&str> = b.lines().collect();
        a.lines()
            .filter(|l| !b.contains(l))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(differing(&body, &new_body).len(), 1, "one line replaced");
    let new_lines = differing(&new_body, &body);
    assert_eq!(new_lines.len(), 2, "{new_lines:?}");
    assert_eq!(reason(&pool, owner).await.expect("answers"), named);
    let other = plain_node(&pool).await;
    assert_eq!(reason(&pool, other).await.expect("answers"), None);

    // Applied over itself it changes nothing.
    exec(
        &pool,
        &repo_file("migrations/478_objects_an_older_table_can_lack.sql"),
    )
    .await;
    assert_eq!(function(&pool).await, (new_body, new_rest));
    for run in ["first", "second"] {
        undo(&pool).await;
        assert_eq!(function(&pool).await, (body.clone(), rest.clone()), "{run}");
        assert_eq!(rule(&pool).await, chk, "001's rule stays ({run} undo)");
        assert!(column(&pool).await.is_some());
    }
}

/// An older database takes 446 to 478. Before 478 the principal rule fails for
/// everybody; after it, it answers, and the column and the rule stand.
#[sqlx::test(migrations = false)]
async fn an_older_database_gets_what_it_lacks(pool: PgPool) {
    older_database(&pool, 477).await;
    let node = plain_node(&pool).await;
    assert_eq!(code(reason(&pool, node).await), "42703", "PREMISE");
    assert_eq!((column(&pool).await, rule(&pool).await), (None, None));
    let (agent, _) = fixture::seed_agent_with_group(&pool, "a principal").await;
    let broken = evidence(&pool).await;
    sign(&pool, broken, None).await.expect("no rule yet");
    exec(
        &pool,
        "INSERT INTO source_artifacts (kind, source_type) VALUES ('figure', 'paper')",
    )
    .await;

    migrate_to(&pool, 478).await.expect("478 applies");
    assert_eq!(
        column(&pool).await,
        Some(("character varying(100)".into(), false, false))
    );
    let (_, validated, comment) = rule(&pool).await.expect("the rule stands");
    assert!(!validated);
    assert_eq!(comment.as_deref(), Some("Restored by migration 478"));
    assert_eq!(reason(&pool, node).await.expect("answers"), None);
    assert!(reason(&pool, agent).await.expect("answers").is_some());

    // New rows are checked both ways; the old row stays, cannot be updated and
    // can be deleted, and then the rule validates.
    let fresh = evidence(&pool).await;
    assert_eq!(code(sign(&pool, fresh, None).await), "23514");
    sign(&pool, fresh, Some(agent)).await.expect("a signed row");
    let touch = sqlx::query("UPDATE evidence SET labels = '{x}' WHERE id = $1")
        .bind(broken)
        .execute(&pool)
        .await;
    assert_eq!(code(touch), "23514");
    sqlx::query("DELETE FROM evidence WHERE id = $1")
        .bind(broken)
        .execute(&pool)
        .await
        .expect("delete");
    exec(
        &pool,
        &format!("ALTER TABLE evidence VALIDATE CONSTRAINT {RULE}"),
    )
    .await;

    undo(&pool).await;
    assert_eq!(rule(&pool).await, None, "478 added it");
    assert!(column(&pool).await.is_some(), "the column stays");
    assert_eq!(code(reason(&pool, node).await), "42703", "475's text");
}

/// The rule Postgres reports for 478's constraint is the one 001 created.
#[sqlx::test(migrations = false)]
async fn the_restored_rule_is_001s(pool: PgPool) {
    migrate_to(&pool, 477).await.expect("migrate to 477");
    let from_001 = rule(&pool).await.expect("001's rule").0;
    exec(
        &pool,
        &format!("ALTER TABLE evidence DROP CONSTRAINT {RULE}"),
    )
    .await;
    migrate_to(&pool, 478).await.expect("478 applies");
    assert_eq!(rule(&pool).await.expect("restored").0, from_001);
}

/// Only an absent column counts as naming no agent.
#[sqlx::test(migrations = false)]
async fn every_other_error_of_the_rule_still_stops_it(pool: PgPool) {
    migrate_to(&pool, 478).await.expect("migrate to 478");
    let node = plain_node(&pool).await;
    exec(
        &pool,
        "ALTER TABLE source_artifacts DROP CONSTRAINT source_artifacts_agent_id_fkey; \
         ALTER TABLE source_artifacts ALTER COLUMN agent_id TYPE text USING agent_id::text;",
    )
    .await;
    assert_eq!(code(reason(&pool, node).await), "42883", "not a uuid");
    exec(
        &pool,
        "ALTER TABLE source_artifacts RENAME TO moved_artifacts",
    )
    .await;
    assert_eq!(code(reason(&pool, node).await), "42P01", "no table");
    exec(
        &pool,
        "ALTER TABLE moved_artifacts RENAME TO source_artifacts; \
         ALTER TABLE source_artifacts DROP COLUMN agent_id;",
    )
    .await;
    assert_eq!(reason(&pool, node).await.expect("answers"), None);
    exec(
        &pool,
        "ALTER TABLE tasks RENAME COLUMN assigned_agent TO assignee",
    )
    .await;
    assert_eq!(code(reason(&pool, node).await), "42703", "another column");
}

/// A later body that kept the arm keeps its other changes; one without the arm
/// is refused by 478 and by its undo, and nothing changes.
#[sqlx::test(migrations = false)]
async fn a_later_body_is_edited_and_an_unknown_one_refused(pool: PgPool) {
    migrate_to(&pool, 477).await.expect("migrate to 477");
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_agent_principal_reason(uuid)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("definition");
    let unknown = def.replace("source_artifacts x WHERE x.agent_id", "tasks x WHERE x.id");
    assert_ne!(unknown, def, "PREMISE: the arm is there");
    exec(&pool, &unknown).await;
    let before = function(&pool).await;
    let err = migrate_to(&pool, 478).await.expect_err("an unknown body");
    assert!(err.to_string().contains("478: "), "{err}");
    assert_eq!(function(&pool).await, before);
    undo_refuses(&pool).await;
    assert_eq!(function(&pool).await, before);

    exec(&pool, &def.replace("'a role node'", "'a role''s node'")).await;
    migrate_to(&pool, 478).await.expect("478 applies");
    let (body, _) = function(&pool).await;
    assert!(body.contains("'a role''s node'") && body.contains(") absent"));
    // The later body holds 478's arm, and is still not 478's to undo.
    undo_refuses(&pool).await;
    assert_eq!(function(&pool).await.0, body);
}

/// The undo refuses before it drops anything: on an older database, where 478
/// made the CHECK, a later body of the function keeps both.
#[sqlx::test(migrations = false)]
async fn the_undo_leaves_a_later_body_and_the_check_alone(pool: PgPool) {
    older_database(&pool, 478).await;
    let body_478: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_agent_principal_reason(uuid)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("definition");
    let later = body_478.replace("'a role node'", "'a role''s node'");
    assert_ne!(later, body_478, "PREMISE: a later body");
    exec(&pool, &later).await;
    let node = plain_node(&pool).await;
    let before = (function(&pool).await, rule(&pool).await);
    undo_refuses(&pool).await;
    assert_eq!((function(&pool).await, rule(&pool).await), before);
    assert_eq!(reason(&pool, node).await.expect("still answers"), None);

    // The later migration's undo returns 478's body; then the file runs.
    exec(&pool, &body_478).await;
    undo(&pool).await;
    assert_eq!(rule(&pool).await, None);
}

/// Tables in use: 478 gives up after its 3 s `lock_timeout`, records and
/// changes nothing, and applies when they are free.
#[sqlx::test(migrations = false)]
async fn a_busy_table_fails_478_cleanly(pool: PgPool) {
    older_database(&pool, 477).await;
    for table in ["edges", "evidence"] {
        let mut reader = pool.begin().await.expect("begin");
        sqlx::query(&format!("LOCK TABLE {table} IN ACCESS SHARE MODE"))
            .execute(&mut *reader)
            .await
            .expect("a reader");
        let err = migrate_to(&pool, 478).await.expect_err("the lock is taken");
        assert!(err.to_string().contains("lock timeout"), "{table}: {err}");
        assert_eq!((column(&pool).await, rule(&pool).await), (None, None));
        reader.rollback().await.expect("rollback");
    }
    migrate_to(&pool, 478).await.expect("free tables");
    assert!(column(&pool).await.is_some() && rule(&pool).await.is_some());
}

/// A refused run leaves the migration lock with nobody. Its connection stays in
/// use here during the next run, as it did when the reader of the test above
/// was handed it: with the lock left behind, that run waits for ever.
#[sqlx::test(migrations = false)]
async fn a_refused_run_does_not_block_the_next_one(pool: PgPool) {
    older_database(&pool, 477).await;
    let mut reader = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE edges IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .expect("a reader");
    let one = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("a pool of one connection");
    migrate_to(&one, 478).await.expect_err("the lock is taken");
    reader.rollback().await.expect("rollback");

    let in_use = one.acquire().await.expect("the refused run's connection");
    tokio::time::timeout(std::time::Duration::from_secs(60), migrate_to(&pool, 478))
        .await
        .expect("the refused run still holds the migration lock")
        .expect("a free table");
    drop(in_use);
    one.close().await;
}

/// Every function, trigger, constraint, index and column of `public`, one line
/// each. `edges.prov_type` is left out: 478's undo keeps it.
async fn schema(pool: &PgPool) -> std::collections::BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT concat_ws('|', 'function', oid::regprocedure, md5(prosrc), prosecdef, \
                provolatile, proleakproof, proowner::regrole, proacl::text, proconfig::text) \
           FROM pg_proc WHERE pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT concat_ws('|', 'trigger', tgrelid::regclass, pg_get_triggerdef(oid), tgenabled) \
           FROM pg_trigger WHERE NOT tgisinternal \
         UNION ALL \
         SELECT concat_ws('|', 'constraint', conrelid::regclass, conname, \
                pg_get_constraintdef(oid)) \
           FROM pg_constraint WHERE connamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT concat_ws('|', 'index', indexdef) FROM pg_indexes WHERE schemaname = 'public' \
         UNION ALL \
         SELECT concat_ws('|', 'column', attrelid::regclass, attname, \
                format_type(atttypid, atttypmod), attnotnull) \
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') \
            AND attnum > 0 AND NOT attisdropped \
            AND NOT (c.relname = 'edges' AND attname = 'prov_type')",
    )
    .fetch_all(pool)
    .await
    .expect("the catalogs")
    .into_iter()
    .collect()
}

/// 476 to 484 apply in number order on a database built from 001,
/// and their undos, run in the order their headers give (484 before 479 before
/// 476), return the schema 475 left.
#[sqlx::test(migrations = false)]
async fn migrations_476_to_484_and_their_undos_run_on_a_new_database(pool: PgPool) {
    migrate_to(&pool, 475).await.expect("migrate to 475");
    apply_and_undo_476_to_484(&pool, "built from 001").await;
}

/// The same on an older database.
#[sqlx::test(migrations = false)]
async fn migrations_476_to_484_and_their_undos_run_on_an_older_database(pool: PgPool) {
    older_database(&pool, 475).await;
    apply_and_undo_476_to_484(&pool, "older").await;
}

async fn apply_and_undo_476_to_484(pool: &PgPool, shape: &str) {
    let at_475 = schema(pool).await;
    migrate_to(pool, 484).await.expect("476 to 484 apply");
    let at_484 = schema(pool).await;
    for added in [
        "epigraph_widen_act_authors",
        "epigraph_evidence_under_seal_guard",
        "epigraph_lock_claims_for_share",
        "epigraph_enqueue_claim_embedding_on_return",
        "epigraph_lock_operator_claim_for_attach",
    ] {
        assert!(
            at_484.iter().any(|l| l.contains(added)) && !at_475.iter().any(|l| l.contains(added)),
            "PREMISE ({shape}): {added} is new"
        );
    }
    for file in [
        "docs/runbooks/484-undo.sql",
        "docs/runbooks/483-undo.sql",
        "docs/runbooks/482-undo.sql",
        "docs/runbooks/480-undo.sql",
        "docs/runbooks/479-undo.sql",
        "docs/runbooks/478-undo.sql",
        "docs/runbooks/477-undo.sql",
        "docs/runbooks/476-undo.sql",
    ] {
        exec(pool, &repo_file(file)).await;
    }
    let after = schema(pool).await;
    let left: Vec<_> = after.symmetric_difference(&at_475).collect();
    assert!(left.is_empty(), "{shape}: {left:#?}");
}

/// 500 to head apply over 499 and their undos, the highest number first,
/// return the schema 499 left; 499 to 476 are then undone in the same order.
/// 476's undo refuses while 503 stands, which the run to 484 above never meets.
#[sqlx::test(migrations = false)]
async fn migrations_from_476_to_head_and_their_undos_run_on_a_new_database(pool: PgPool) {
    migrate_to(&pool, 475).await.expect("migrate to 475");
    apply_and_undo_476_to_head(&pool, "built from 001").await;
}

/// The same on an older database.
#[sqlx::test(migrations = false)]
async fn migrations_from_476_to_head_and_their_undos_run_on_an_older_database(pool: PgPool) {
    older_database(&pool, 475).await;
    apply_and_undo_476_to_head(&pool, "older").await;
}

/// The undo file of `version`, where it has one.
fn undo_file(version: i64) -> Option<String> {
    let rel = format!("docs/runbooks/{version}-undo.sql");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    root.join(&rel).exists().then(|| repo_file(&rel))
}

/// Undo every migration in `versions` that has an undo file, the highest
/// number first, and return the numbers of those that have none.
async fn undo_down(pool: &PgPool, versions: std::ops::RangeInclusive<i64>) -> Vec<i64> {
    let mut without = Vec::new();
    let mut applied: Vec<i64> = MIGRATOR.migrations.iter().map(|m| m.version).collect();
    applied.sort_unstable();
    for version in applied.into_iter().rev().filter(|v| versions.contains(v)) {
        match undo_file(version) {
            Some(sql) => {
                if let Err(e) = sqlx::raw_sql(&sql).execute(pool).await {
                    panic!("{version}-undo.sql: {e}");
                }
            }
            None => without.push(version),
        }
    }
    without
}

async fn apply_and_undo_476_to_head(pool: &PgPool, shape: &str) {
    let at_475 = schema(pool).await;
    migrate_to(pool, 499).await.expect("476 to 499 apply");
    let at_499 = schema(pool).await;
    migrate_to(pool, i64::MAX).await.expect("500 to head apply");
    let at_head = schema(pool).await;
    for added in [
        "epigraph_author_merge_reasons",
        "epigraph_groups_reseal_overdue",
    ] {
        assert!(
            at_head.iter().any(|l| l.contains(added)) && !at_499.iter().any(|l| l.contains(added)),
            "PREMISE ({shape}): {added} is new"
        );
    }

    let without = undo_down(pool, 500..=i64::MAX).await;
    assert!(without.is_empty(), "{shape}: no undo file for {without:?}");
    let after = schema(pool).await;
    let left: Vec<_> = after.symmetric_difference(&at_499).collect();
    assert!(left.is_empty(), "{shape}, down to 499: {left:#?}");

    let without = undo_down(pool, 476..=499).await;
    assert_eq!(without, [497], "{shape}: migrations without an undo file");
    let after = schema(pool).await;
    // 497 has no undo file, so its one function keeps 497's text; 486's undo
    // keeps its log table and the rows in it.
    let left: Vec<_> = after
        .symmetric_difference(&at_475)
        .filter(|l| {
            !l.starts_with("function|epigraph_claim_is_compound(")
                && !(at_499.contains(*l) && l.contains("public_restatement_log"))
        })
        .collect();
    assert!(left.is_empty(), "{shape}, down to 475: {left:#?}");
}
