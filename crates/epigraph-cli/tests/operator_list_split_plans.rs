//! `epigraph-operator list-split-plans` (backlog 159c1462), driven through the
//! real binary on a REAL `NOSUPERUSER` maintenance login against a
//! `#[sqlx::test]` database migrated 001 -> head.
//!
//! One whole plan and one plan for each way a plan can be split. Pinned: every
//! split plan is listed with its counts and its foreign tenancies, a whole
//! plan is not (nor one whose only difference is a shared operation atom or a
//! closed edge), a retired plan only on request, and nothing is written.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

/// Stdout of a run that must succeed.
fn list(args: &[&str], dsn: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_epigraph-operator"))
        .arg("list-split-plans")
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

async fn maintenance_login(pool: &PgPool) -> String {
    let url = fixture::database_url_for(pool).await;
    let role = format!("splitplans_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    format!("{scheme}://{role}:probe-only@{host}")
}

async fn workflow(pool: &PgPool, name: &str, visibility: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, visibility) \
         VALUES (gen_random_uuid(), $1, 0, 'goal of ' || $1, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(owner)
    .bind(visibility)
    .fetch_one(pool)
    .await
    .expect("seed workflow")
}

/// A claim of `level` under `(visibility, owner)`, executed by `workflow`; the
/// edge takes whatever tenancy the triggers give it. Returns the edge.
async fn step(
    pool: &PgPool,
    author: Uuid,
    workflow: Uuid,
    level: i32,
    visibility: &str,
    owner: Uuid,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, 'step ' || $1::text, decode(repeat(replace($1::text, '-', ''), 2), 'hex'), \
                 0.7, $2, true, $3, $4, jsonb_build_object('level', $5::int))",
    )
    .bind(id)
    .bind(author)
    .bind(visibility)
    .bind(owner)
    .bind(level)
    .execute(pool)
    .await
    .expect("seed step claim");
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes') RETURNING id",
    )
    .bind(workflow)
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("seed executes edge")
}

async fn exec(pool: &PgPool, sql: &str, id: Uuid) {
    let done = sqlx::query(sql)
        .bind(id)
        .execute(pool)
        .await
        .expect("fixture");
    assert_eq!(done.rows_affected(), 1, "{sql}");
}

/// The rows the verb reads, as text.
async fn image(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT to_jsonb(w)::text FROM workflows w \
         UNION ALL SELECT to_jsonb(e)::text FROM edges e \
         UNION ALL SELECT to_jsonb(c)::text FROM claims c \
         UNION ALL SELECT to_jsonb(s)::text FROM security_events s ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("image")
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_way_a_plan_is_split_is_listed_and_nothing_is_written(pool: PgPool) {
    let (author, own) = fixture::seed_agent_with_group(&pool, "splitplans-author").await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "splitplans-other").await;

    // Whole: a private and a public plan. The public one also executes a
    // foreign operation atom, and once executed a foreign step.
    let whole = workflow(&pool, "whole-private", "group", own).await;
    step(&pool, author, whole, 1, "group", own).await;
    step(&pool, author, whole, 2, "group", own).await;
    let whole_public = workflow(&pool, "whole-public", "public", own).await;
    step(&pool, author, whole_public, 2, "public", own).await;
    step(&pool, author, whole_public, 3, "public", other).await;
    let closed = step(&pool, author, whole_public, 2, "public", other).await;
    exec(
        &pool,
        "UPDATE edges SET valid_to = now() - interval '1 minute' WHERE id = $1",
        closed,
    )
    .await;

    // The reported shape: the row in one group, a step in another.
    let two_groups = workflow(&pool, "split-two-groups", "group", own).await;
    step(&pool, author, two_groups, 1, "group", own).await;
    step(&pool, author, two_groups, 2, "group", other).await;
    // A public step under a private row.
    let wider = workflow(&pool, "split-wider", "group", own).await;
    step(&pool, author, wider, 2, "public", own).await;
    // All public, two owners.
    let owners = workflow(&pool, "split-owners", "public", own).await;
    step(&pool, author, owners, 2, "public", other).await;
    step(&pool, author, owners, 2, "public", own).await;
    // Only the edge differs.
    let edge_only = workflow(&pool, "split-edge", "public", own).await;
    let e = step(&pool, author, edge_only, 2, "public", own).await;
    exec(
        &pool,
        "UPDATE edges SET owner_group_id = '00000000-0000-0000-0000-000000000000' WHERE id = $1",
        e,
    )
    .await;
    let retired = workflow(&pool, "split-retired", "group", own).await;
    step(&pool, author, retired, 2, "public", own).await;
    exec(
        &pool,
        "UPDATE workflows SET retired_at = now() WHERE id = $1",
        retired,
    )
    .await;

    let dsn = maintenance_login(&pool).await;
    let before = image(&pool).await;
    let world = Uuid::nil();
    let line = |kind: &str, id: Uuid, name: &str, row: &str, counts: &str, foreign: String| {
        format!("{kind} {id} \"{name}\" gen=0 row={row}:{own} {counts} foreign=[{foreign}]")
    };
    let two = line(
        "READERS",
        two_groups,
        "split-two-groups",
        "group",
        "claims=2 claims_apart=1 claims_wider=0 edges_apart=0",
        format!("group:{other}"),
    );
    let wide = line(
        "READERS",
        wider,
        "split-wider",
        "group",
        "claims=1 claims_apart=1 claims_wider=1 edges_apart=0",
        format!("public:{own}"),
    );
    let edge = line(
        "OWNERS",
        edge_only,
        "split-edge",
        "public",
        "claims=1 claims_apart=0 claims_wider=0 edges_apart=1",
        format!("public:{world}"),
    );
    let owned = line(
        "OWNERS",
        owners,
        "split-owners",
        "public",
        "claims=2 claims_apart=1 claims_wider=0 edges_apart=0",
        format!("public:{other}"),
    );
    let old = line(
        "READERS",
        retired,
        "split-retired",
        "group",
        "claims=1 claims_apart=1 claims_wider=1 edges_apart=0",
        format!("public:{own}"),
    );

    let live = list(&[], &dsn);
    assert_eq!(
        live.lines().collect::<Vec<_>>(),
        [
            two.as_str(),
            &wide,
            &edge,
            &owned,
            "SPLIT-PLANS 4 (read-only; nothing was changed)"
        ]
    );
    let all = list(&["--include-retired"], &dsn);
    assert!(all.lines().any(|l| l == old), "missing {old}\n{all}");
    assert!(all.contains("SPLIT-PLANS 5 "), "{all}");

    assert_eq!(image(&pool).await, before, "the listing writes nothing");
}
