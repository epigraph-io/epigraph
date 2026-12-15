use super::*;

/// Helper: create a test claim in the test's own database and return
/// (claim_id, agent_id).
async fn setup_test_claim(pool: &sqlx::PgPool) -> (Uuid, Uuid) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'label-test', 'system', ARRAY['test'])
             RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();

    let claim_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id)
             VALUES ('label test claim', sha256('label-test'::bytea), 0.5, $1)
             RETURNING id",
    )
    .bind(agent_id)
    .fetch_one(pool)
    .await
    .unwrap();

    (claim_id, agent_id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_update_labels_add(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    let labels =
        ClaimRepository::update_labels(&pool, claim_id, &["foo".into(), "bar".into()], &[])
            .await
            .unwrap();
    assert!(labels.contains(&"foo".to_string()));
    assert!(labels.contains(&"bar".to_string()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_update_labels_remove(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    ClaimRepository::update_labels(&pool, claim_id, &["a".into(), "b".into(), "c".into()], &[])
        .await
        .unwrap();
    let labels = ClaimRepository::update_labels(&pool, claim_id, &[], &["b".into()])
        .await
        .unwrap();
    assert!(labels.contains(&"a".to_string()));
    assert!(!labels.contains(&"b".to_string()));
    assert!(labels.contains(&"c".to_string()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_update_labels_atomic_add_remove(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    ClaimRepository::update_labels(&pool, claim_id, &["x".into(), "y".into()], &[])
        .await
        .unwrap();
    let labels = ClaimRepository::update_labels(&pool, claim_id, &["z".into()], &["x".into()])
        .await
        .unwrap();
    assert!(!labels.contains(&"x".to_string()));
    assert!(labels.contains(&"y".to_string()));
    assert!(labels.contains(&"z".to_string()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_update_labels_idempotent_add(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    ClaimRepository::update_labels(&pool, claim_id, &["dup".into()], &[])
        .await
        .unwrap();
    let labels = ClaimRepository::update_labels(&pool, claim_id, &["dup".into()], &[])
        .await
        .unwrap();
    assert_eq!(labels.iter().filter(|l| l.as_str() == "dup").count(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_update_labels_idempotent_remove(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    // Remove a label that was never added — should not error
    let labels = ClaimRepository::update_labels(&pool, claim_id, &[], &["nonexistent".into()])
        .await
        .unwrap();
    assert!(labels.is_empty() || !labels.contains(&"nonexistent".to_string()));
}

// ── list_by_labels tests ──

#[sqlx::test(migrations = "../../migrations")]
async fn test_list_by_labels_happy_path(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    ClaimRepository::update_labels(&pool, claim_id, &["backlog".into(), "pending".into()], &[])
        .await
        .unwrap();

    let results = ClaimRepository::list_by_labels(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        crate::repos::claim::LabelQuery {
            labels: &["backlog".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        results.iter().any(|(c, _)| c.id.as_uuid() == claim_id),
        "should find claim by single label"
    );

    let results = ClaimRepository::list_by_labels(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        crate::repos::claim::LabelQuery {
            labels: &["backlog".into(), "pending".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        results.iter().any(|(c, _)| c.id.as_uuid() == claim_id),
        "should find claim by ALL labels"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_list_by_labels_no_match(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    ClaimRepository::update_labels(&pool, claim_id, &["backlog".into()], &[])
        .await
        .unwrap();

    let results = ClaimRepository::list_by_labels(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        crate::repos::claim::LabelQuery {
            labels: &["nonexistent-label".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        !results.iter().any(|(c, _)| c.id.as_uuid() == claim_id),
        "should not match unrelated label"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_list_by_labels_min_truth_filter(pool: sqlx::PgPool) {
    let (claim_id, _agent_id) = setup_test_claim(&pool).await;
    // Default truth_value from setup is 0.5
    ClaimRepository::update_labels(&pool, claim_id, &["truth-test".into()], &[])
        .await
        .unwrap();

    let results = ClaimRepository::list_by_labels(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        crate::repos::claim::LabelQuery {
            labels: &["truth-test".into()],
            min_truth: 0.4,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        results.iter().any(|(c, _)| c.id.as_uuid() == claim_id),
        "0.5 >= 0.4 should match"
    );

    let results = ClaimRepository::list_by_labels(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        crate::repos::claim::LabelQuery {
            labels: &["truth-test".into()],
            min_truth: 0.9,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        !results.iter().any(|(c, _)| c.id.as_uuid() == claim_id),
        "0.5 < 0.9 should not match"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_list_by_labels_respects_limit(pool: sqlx::PgPool) {
    let (_, agent_id) = setup_test_claim(&pool).await;
    // Create a second claim with the same label
    let _claim_id_2 = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, labels)
             VALUES ('limit test 2', sha256('limit-test-2'::bytea), 0.5, $1, ARRAY['limit-test'])
             RETURNING id",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let _claim_id_1 = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, labels)
             VALUES ('limit test 1', sha256('limit-test-1'::bytea), 0.5, $1, ARRAY['limit-test'])
             RETURNING id",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let results = ClaimRepository::list_by_labels(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        crate::repos::claim::LabelQuery {
            labels: &["limit-test".into()],
            limit: 1,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(results.len(), 1, "limit=1 should return exactly 1 result");
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_update_labels_not_found(pool: sqlx::PgPool) {
    let fake_id = Uuid::new_v4();
    let result = ClaimRepository::update_labels(&pool, fake_id, &["x".into()], &[]).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        DbError::NotFound { entity, id } => {
            assert_eq!(entity, "Claim");
            assert_eq!(id, fake_id);
        }
        other => panic!("Expected NotFound, got: {other:?}"),
    }
}

// The two unexpanded-shell-variable regression tests that used to live here
// moved to `crates/epigraph-db/tests/label_shell_variable_repo.rs`. Reason:
// this module's tests were `#[ignore]` (live-DB convention) then, so
// `cargo test -p epigraph-db` skipped the headline regression test for
// backlog f6310444. The new file uses `#[sqlx::test]` and runs in the gate.

/// Verify `pairwise_cosine_distance` enforces the `MAX_PAIRWISE_IDS` cap.
/// No DB required: the size guard fires before the query is issued.
#[tokio::test]
async fn pairwise_cosine_distance_rejects_oversized_input() {
    use sqlx::postgres::PgPoolOptions;
    // We need a (dummy) pool even though the guard fires before any query.
    // Use a non-existent URL — `connect_lazy` does not dial at construction time.
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://invalid-host/nodb")
        .unwrap();
    let too_many: Vec<Uuid> = (0..=ClaimRepository::MAX_PAIRWISE_IDS)
        .map(|_| Uuid::new_v4())
        .collect();
    let result = ClaimRepository::pairwise_cosine_distance(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        &too_many,
        0.5,
    )
    .await;
    assert!(
        result.is_err(),
        "should return Err when claim_ids exceeds MAX_PAIRWISE_IDS"
    );
    let err = result.unwrap_err();
    // An INPUT refusal (operator ruling R-55): the id list is over the
    // bound whatever the graph holds.
    assert!(
        matches!(
            err,
            DbError::Refused {
                kind: crate::RefusalKind::Input,
                ..
            }
        ),
        "{err:?}"
    );
    let err_msg = format!("{err:?}");
    assert!(
        err_msg.contains("MAX_PAIRWISE_IDS"),
        "error message should mention MAX_PAIRWISE_IDS; got: {err_msg}"
    );
}
