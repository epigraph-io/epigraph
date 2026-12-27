//! Migrations 416, 438 and 500 (`relation_registry`, backlog 0bd0d926): the SQL mirror of
//! `epigraph_core::relation_registry::REGISTRY`.
//!
//! * The table holds exactly the Rust registry, field for field.
//! * Every endpoint type it names is an `entity_types.type_name`.
//! * Its `moves_belief` agrees with the two SQL belief paths: 386's
//!   recompute-queue predicate and the factor mapping (`edge_to_factor_type`);
//!   a relation registered as belief-neutral mints no factor, and every
//!   relationship 386 moves belief over is a registered mover.
//! * Its CHECKs refuse a belief-moving verb and an enforced relation with an
//!   unconstrained end.
//! * The application role reads it and writes none of it.

use epigraph_core::relation_registry::{RelationSpec, REGISTRY};
use sqlx::PgPool;

type Row = (
    String,
    Option<Vec<String>>,
    Option<Vec<String>>,
    bool,
    Option<String>,
    bool,
    bool,
);

fn rust_row(s: &RelationSpec) -> Row {
    let types = |t: Option<&[&str]>| t.map(|t| t.iter().map(|s| (*s).to_string()).collect());
    (
        s.name.to_string(),
        types(s.domain.types()),
        types(s.range.types()),
        s.moves_belief,
        s.prov_term.map(str::to_string),
        s.verb_event,
        s.enforced_on_write,
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_table_is_the_rust_registry(pool: PgPool) {
    let sql: Vec<Row> = sqlx::query_as(
        "SELECT relationship, domain_types, range_types, moves_belief, prov_term, \
                verb_event, enforced_on_write \
           FROM public.relation_registry ORDER BY relationship COLLATE \"C\"",
    )
    .fetch_all(&pool)
    .await
    .expect("read relation_registry");
    let rust: Vec<Row> = REGISTRY.iter().map(rust_row).collect();
    assert_eq!(sql, rust, "the migrated rows differ from REGISTRY");
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_named_endpoint_type_is_an_entity_type(pool: PgPool) {
    let unknown: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.relationship, t.type_name \
           FROM public.relation_registry r \
           CROSS JOIN LATERAL unnest(coalesce(r.domain_types, '{}') \
                                     || coalesce(r.range_types, '{}')) AS t(type_name) \
          WHERE NOT EXISTS (SELECT 1 FROM public.entity_types e \
                             WHERE e.type_name = t.type_name)",
    )
    .fetch_all(&pool)
    .await
    .expect("join entity_types");
    assert!(unknown.is_empty(), "types not in entity_types: {unknown:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn moves_belief_agrees_with_the_sql_belief_paths(pool: PgPool) {
    for spec in REGISTRY {
        let (queued, factors): (bool, i64) = sqlx::query_as(
            "SELECT public.epigraph_relationship_moves_belief($1), \
                    (SELECT count(*) FROM public.edge_to_factor_type($1::varchar))",
        )
        .bind(spec.name)
        .fetch_one(&pool)
        .await
        .expect("call the belief predicates");
        assert_eq!(
            queued, spec.moves_belief,
            "{}: epigraph_relationship_moves_belief disagrees with the registry",
            spec.name
        );
        if !spec.moves_belief {
            assert_eq!(
                factors, 0,
                "{} is belief-neutral but mints a factor",
                spec.name
            );
        }
    }
}

/// The reverse direction: every relationship 386's predicate names as moving
/// belief is a registered belief mover, so a mover the registry omits fails
/// here rather than passing the forward check unseen.
#[sqlx::test(migrations = "../../migrations")]
async fn every_sql_belief_mover_is_a_registered_mover(pool: PgPool) {
    let named: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT m[1] \
           FROM regexp_matches( \
                    pg_get_functiondef( \
                        'public.epigraph_relationship_moves_belief(text)'::regprocedure), \
                    '''([a-z_]+)''', 'g') AS m \
          ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("read 386's predicate body");
    let mut movers = Vec::new();
    for name in &named {
        let moves: bool =
            sqlx::query_scalar("SELECT public.epigraph_relationship_moves_belief($1)")
                .bind(name)
                .fetch_one(&pool)
                .await
                .expect("call the predicate");
        if moves {
            movers.push(name.as_str());
        }
    }
    assert!(movers.contains(&"supports"), "extraction found {named:?}");
    let unregistered: Vec<&str> = movers
        .into_iter()
        .filter(|m| !REGISTRY.iter().any(|s| s.name == *m && s.moves_belief))
        .collect();
    assert!(
        unregistered.is_empty(),
        "386 moves belief over relations the registry does not register as movers: {unregistered:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_checks_refuse_a_belief_moving_verb_and_an_untyped_enforced_relation(pool: PgPool) {
    let verb = sqlx::query(
        "INSERT INTO public.relation_registry VALUES \
         ('x_verb', NULL, NULL, true, NULL, true, false)",
    )
    .execute(&pool)
    .await
    .expect_err("a verb that moves belief");
    assert!(
        verb.to_string()
            .contains("relation_registry_verb_is_belief_neutral"),
        "{verb}"
    );
    let untyped = sqlx::query(
        "INSERT INTO public.relation_registry VALUES \
         ('x_enforced', ARRAY['claim'], NULL, false, NULL, true, true)",
    )
    .execute(&pool)
    .await
    .expect_err("an enforced relation with an unconstrained end");
    assert!(
        untyped
            .to_string()
            .contains("relation_registry_enforced_is_typed"),
        "{untyped}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_reads_and_writes_nothing(pool: PgPool) {
    let (select, insert, update, delete, truncate): (bool, bool, bool, bool, bool) =
        sqlx::query_as(
            "SELECT has_table_privilege('epigraph_app', 'public.relation_registry', 'SELECT'), \
                    has_table_privilege('epigraph_app', 'public.relation_registry', 'INSERT'), \
                    has_table_privilege('epigraph_app', 'public.relation_registry', 'UPDATE'), \
                    has_table_privilege('epigraph_app', 'public.relation_registry', 'DELETE'), \
                    has_table_privilege('epigraph_app', 'public.relation_registry', 'TRUNCATE')",
        )
        .fetch_one(&pool)
        .await
        .expect("read the app role's privileges");
    assert!(select, "the application role cannot read the registry");
    assert!(
        !(insert || update || delete || truncate),
        "the application role can write the registry: \
         insert={insert} update={update} delete={delete} truncate={truncate}"
    );
    let public: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('public', 'public.relation_registry', 'SELECT')",
    )
    .fetch_one(&pool)
    .await
    .expect("read PUBLIC's privileges");
    assert!(!public, "PUBLIC can read the registry");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn registry_exists(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT to_regclass('public.relation_registry') IS NOT NULL")
        .fetch_one(pool)
        .await
        .expect("to_regclass")
}

/// `docs/runbooks/416-undo.sql` drops the table, twice without error, and
/// 416 then re-applies; 438 and 500, which add rows to it, re-apply on top.
#[sqlx::test(migrations = "../../migrations")]
async fn the_416_undo_drops_the_table_and_416_re_applies(pool: PgPool) {
    assert!(registry_exists(&pool).await, "CALIBRATION: 416 is applied");
    let undo = repo_file("docs/runbooks/416-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert!(
            !registry_exists(&pool).await,
            "the {run} run leaves the table"
        );
    }
    sqlx::raw_sql(&repo_file("migrations/416_relation_registry.sql"))
        .execute(&pool)
        .await
        .expect("416 re-applies after its undo");
    sqlx::raw_sql(&repo_file("docs/runbooks/438-undo.sql"))
        .execute(&pool)
        .await
        .expect("438's undo");
    // One transaction, as the migration runner gives it (`SET LOCAL`).
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(&repo_file("migrations/438_corroborated_source_guard.sql"))
        .execute(&mut *tx)
        .await
        .expect("438 re-applies on 416");
    tx.commit().await.expect("commit");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(&repo_file(
        "migrations/500_relation_registry_agent_links.sql",
    ))
    .execute(&mut *tx)
    .await
    .expect("500 re-applies on 438");
    tx.commit().await.expect("commit");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.relation_registry")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(usize::try_from(rows).unwrap(), REGISTRY.len());
}
