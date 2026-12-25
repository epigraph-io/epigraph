//! `WorkflowRepository::step_texts_for_hierarchical` answers a step only
//! through an `executes` edge the viewer reads (backlog b71d217b).
//!
//! Run on a stamped connection of the application role, with row security in
//! force, and of the harness role, where the in-query predicate alone decides.

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode, WorkflowRepository};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, scoped_pool, seed_agent_with_group, seed_public_claim};

#[sqlx::test(migrations = "../../migrations")]
async fn step_texts_follow_the_executes_edges_the_viewer_reads(pool: PgPool) {
    let (reader, _) = seed_agent_with_group(&pool, "steps-reader").await;
    let (member, group) = seed_agent_with_group(&pool, "steps-member").await;
    let workflow = Uuid::new_v4();
    WorkflowRepository::insert_root(
        &pool,
        workflow,
        "step-texts-edge-scope",
        0,
        "step texts edge scope",
        None,
        serde_json::json!({}),
        epigraph_core::TenancyDecl::inherited(),
    )
    .await
    .expect("workflow");
    for (index, text) in ["open step", "group step"].into_iter().enumerate() {
        let step = seed_public_claim(&pool, member, text).await;
        sqlx::query("UPDATE claims SET properties = '{\"level\": 2}' WHERE id = $1")
            .bind(step)
            .execute(&pool)
            .await
            .expect("level");
        let edge: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes', \
                     jsonb_build_object('plan_index', $3::int)) RETURNING id",
        )
        .bind(workflow)
        .bind(step)
        .bind(i32::try_from(index).expect("index"))
        .fetch_one(&pool)
        .await
        .expect("executes edge");
        // Both edges are set explicitly, so neither depends on the workflow's
        // own tenancy.
        sqlx::query(
            "UPDATE edges SET co_owner_group_id = NULL, \
                    visibility = CASE WHEN $2 THEN 'group' ELSE 'public' END, \
                    owner_group_id = $3 \
              WHERE id = $1",
        )
        .bind(edge)
        .bind(text == "group step")
        .bind(group)
        .execute(&pool)
        .await
        .expect("edge tenancy");
    }

    let url = database_url_for(&pool).await;
    let app =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role pool");
    for (label, scoped) in [
        ("app role", app),
        ("predicate only", scoped_pool(&pool).await),
    ] {
        for (agent, want) in [
            (member, vec!["open step", "group step"]),
            (reader, vec!["open step"]),
        ] {
            let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
            let mut read = scoped.read_as(&viewer).await.expect("stamped read");
            let got =
                WorkflowRepository::step_texts_for_hierarchical(&mut read, &viewer, &[workflow])
                    .await
                    .expect("step texts")
                    .remove(&workflow)
                    .unwrap_or_default();
            assert_eq!(got, want, "{label}");
        }
    }
}
