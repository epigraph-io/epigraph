//! Every edge INSERT of the edge repository follows the relation registry
//! (backlog 0bd0d926): a relation enforced on write refuses a wrong-typed edge
//! with nothing written, through every insert primitive, signed or not; a
//! registered relation that is not enforced is written.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::edge::EdgeRepository;
use epigraph_db::repos::edge_signature::EdgeSigningKey;
use epigraph_db::DbError;
use sqlx::PgPool;
use uuid::Uuid;

async fn edges_of(pool: &PgPool, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE relationship = $1")
        .bind(relationship)
        .fetch_one(pool)
        .await
        .expect("count edges")
}

async fn seed_activity(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO activities (activity_type, started_at) VALUES ('registry-test', now()) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed activity")
}

/// `source -relationship-> target` through each insert primitive that takes
/// both endpoint types, by name.
async fn through_the_typed_primitives(
    pool: &PgPool,
    key: Option<EdgeSigningKey<'_>>,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
) -> Vec<(&'static str, Result<(), DbError>)> {
    let mut conn = pool.acquire().await.expect("acquire");
    let create = EdgeRepository::create_signed_conn(
        &mut conn,
        key,
        source,
        source_type,
        target,
        target_type,
        relationship,
        None,
        None,
        None,
    )
    .await
    .map(drop);
    let if_not_exists = EdgeRepository::create_if_not_exists_signed_conn(
        &mut conn,
        key,
        source,
        source_type,
        target,
        target_type,
        relationship,
        None,
        None,
        None,
    )
    .await
    .map(drop);
    let including_retracted = EdgeRepository::create_if_absent_including_retracted_signed_conn(
        &mut conn,
        key,
        source,
        source_type,
        target,
        target_type,
        relationship,
        None,
        None,
        None,
    )
    .await
    .map(drop);
    vec![
        ("create", create),
        ("create_if_not_exists", if_not_exists),
        ("create_if_absent_including_retracted", including_retracted),
    ]
}

/// `a -relationship- b` between two claims through each symmetric primitive.
async fn through_the_symmetric_primitives(
    pool: &PgPool,
    key: Option<EdgeSigningKey<'_>>,
    a: Uuid,
    b: Uuid,
    relationship: &str,
) -> Vec<(&'static str, Result<(), DbError>)> {
    let mut conn = pool.acquire().await.expect("acquire");
    let props = || serde_json::json!({});
    let any_state = EdgeRepository::create_symmetric_if_absent_signed_conn(
        &mut conn,
        key,
        a,
        b,
        relationship,
        props(),
    )
    .await
    .map(drop);
    let returning = EdgeRepository::create_symmetric_if_absent_returning_signed_conn(
        &mut conn,
        key,
        a,
        b,
        "claim",
        relationship,
        props(),
    )
    .await
    .map(drop);
    let oriented = EdgeRepository::create_symmetric_if_absent_oriented_signed_conn(
        &mut conn,
        key,
        a,
        b,
        relationship,
        props(),
    )
    .await
    .map(drop);
    let row = EdgeRepository::create_symmetric_if_absent_row_signed_conn(
        &mut conn,
        key,
        a,
        b,
        relationship,
        None,
        None,
        None,
    )
    .await
    .map(drop);
    vec![
        ("symmetric", any_state),
        ("symmetric_returning", returning),
        ("symmetric_oriented", oriented),
        ("symmetric_row", row),
    ]
}

/// `claim -used-> claim` is refused by name, and leaves no row, whichever
/// primitive writes it and whether or not the writer signs.
#[sqlx::test(migrations = "../../migrations")]
async fn an_enforced_relation_is_refused_by_every_insert_primitive(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "registry-writer").await;
    let a = fixture::seed_public_claim(&pool, agent, "registry: claim a").await;
    let b = fixture::seed_public_claim(&pool, agent, "registry: claim b").await;
    let signer = AgentSigner::from_bytes(&[0x25; 32]).expect("signer");
    let signed = EdgeSigningKey {
        signer: &signer,
        signer_id: agent,
    };

    let mut accepted = Vec::new();
    for (arm, key) in [("unsigned", None), ("signed", Some(signed))] {
        let mut got =
            through_the_typed_primitives(&pool, key, (a, "claim"), (b, "claim"), "used").await;
        got.extend(through_the_symmetric_primitives(&pool, key, a, b, "used").await);
        for (primitive, result) in got {
            match result {
                Err(DbError::InvalidData { reason })
                    if reason.contains("'used' takes a source of type activity or experiment") => {}
                other => accepted.push(format!("{arm} {primitive}: {other:?}")),
            }
        }
    }
    assert!(accepted.is_empty(), "not refused: {accepted:#?}");
    assert_eq!(edges_of(&pool, "used").await, 0, "a refusal wrote a row");
}

/// The same relation between the types it takes is written, signed or not.
#[sqlx::test(migrations = "../../migrations")]
async fn an_enforced_relation_is_written_between_its_own_types(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "registry-instrument").await;
    let signer = AgentSigner::from_bytes(&[0x26; 32]).expect("signer");
    let signed = EdgeSigningKey {
        signer: &signer,
        signer_id: agent,
    };
    for key in [None, Some(signed)] {
        let activity = seed_activity(&pool).await;
        let before = edges_of(&pool, "used").await;
        for (primitive, result) in through_the_typed_primitives(
            &pool,
            key,
            (activity, "activity"),
            (agent, "agent"),
            "used",
        )
        .await
        {
            result.unwrap_or_else(|e| panic!("{primitive}: {e}"));
        }
        // `create` writes; the two deduplicating forms return its row.
        assert_eq!(edges_of(&pool, "used").await, before + 1);
    }
}

/// Each relation migration 500 enforces is refused between other types, and
/// `MANUFACTURED_BY` is written between two agents.
#[sqlx::test(migrations = "../../migrations")]
async fn the_relations_of_500_take_only_their_own_types(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "registry-500-a").await;
    let (maker, _) = fixture::seed_agent_with_group(&pool, "registry-500-b").await;
    let claim = fixture::seed_public_claim(&pool, agent, "registry: 500 claim").await;
    for (source, target, relationship) in [
        ((agent, "agent"), (claim, "claim"), "OPERATED_BY"),
        ((claim, "claim"), (agent, "agent"), "MANUFACTURED_BY"),
        ((claim, "claim"), (agent, "agent"), "associated_with"),
        ((agent, "agent"), (claim, "claim"), "tests_hypothesis"),
    ] {
        for (primitive, result) in
            through_the_typed_primitives(&pool, None, source, target, relationship).await
        {
            assert!(
                matches!(&result, Err(DbError::InvalidData { reason })
                    if reason.contains(&format!("'{relationship}' takes a"))),
                "{relationship} {primitive}: {result:?}"
            );
        }
        assert_eq!(edges_of(&pool, relationship).await, 0, "{relationship}");
    }
    for (primitive, result) in through_the_typed_primitives(
        &pool,
        None,
        (agent, "agent"),
        (maker, "agent"),
        "MANUFACTURED_BY",
    )
    .await
    {
        result.unwrap_or_else(|e| panic!("{primitive}: {e}"));
    }
    assert_eq!(edges_of(&pool, "MANUFACTURED_BY").await, 1);
}

/// `generated` names its sources and is not enforced: a writer outside those
/// types still writes (it is reported in the log).
#[sqlx::test(migrations = "../../migrations")]
async fn a_relation_not_enforced_yet_is_written(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "registry-report").await;
    let claim = fixture::seed_public_claim(&pool, agent, "registry: report").await;
    let artifact: Uuid = sqlx::query_scalar(
        "INSERT INTO source_artifacts (agent_id, name) VALUES ($1, 'registry-test') RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed source artifact");
    for (primitive, result) in through_the_typed_primitives(
        &pool,
        None,
        (artifact, "source_artifact"),
        (claim, "claim"),
        "generated",
    )
    .await
    {
        result.unwrap_or_else(|e| panic!("{primitive}: {e}"));
    }
    assert_eq!(edges_of(&pool, "generated").await, 1);
}
