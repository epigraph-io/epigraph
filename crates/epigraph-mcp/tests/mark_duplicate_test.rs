#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
mod common;
use common::*;

#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_marks_dup_only(pool: PgPool) {
    let canonical = seed_claim(&pool, "canonical", 0.5).await;
    let dup = seed_claim(&pool, "duplicate", 0.5).await;
    let server = build_scoped_test_server(
        pool.clone(),
        fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(pool.clone()),
    );
    let (auth, admin_viewer) = common::granted_server_admin(&server, &pool).await;

    epigraph_mcp::tools::supersede::mark_duplicate(
        &server,
        &admin_viewer,
        epigraph_mcp::types::MarkDuplicateParams {
            claim_id: dup.to_string(),
            canonical_id: canonical.to_string(),
            reason: None,
        },
        Some(&auth),
    )
    .await
    .unwrap();

    let (sup, is_current): (Option<uuid::Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sup, Some(canonical));
    assert!(!is_current);

    let (canon_current,): (bool,) = sqlx::query_as("SELECT is_current FROM claims WHERE id = $1")
        .bind(canonical)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(canon_current);
}

/// `mark_duplicate` onto a canonical that is no longer current is refused and
/// writes nothing: the duplicate stays current with no `supersedes`.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_refuses_a_retired_canonical(pool: PgPool) {
    let canonical = seed_claim(&pool, "retired canonical", 0.5).await;
    let newer = seed_claim(&pool, "newer canonical", 0.5).await;
    let dup = seed_claim(&pool, "duplicate", 0.5).await;
    epigraph_db::ClaimRepository::mark_duplicate(
        &pool,
        epigraph_core::ClaimId::from_uuid(canonical),
        epigraph_core::ClaimId::from_uuid(newer),
    )
    .await
    .expect("calibration: retire the canonical by a mark of its own");
    let server = build_scoped_test_server(
        pool.clone(),
        fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(pool.clone()),
    );
    let (auth, admin_viewer) = common::granted_server_admin(&server, &pool).await;

    let err = epigraph_mcp::tools::supersede::mark_duplicate(
        &server,
        &admin_viewer,
        epigraph_mcp::types::MarkDuplicateParams {
            claim_id: dup.to_string(),
            canonical_id: canonical.to_string(),
            reason: None,
        },
        Some(&auth),
    )
    .await
    .expect_err("a mark onto a retired canonical is refused");
    assert!(err.message.contains("not current"), "{err:?}");

    let (sup, is_current): (Option<uuid::Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (sup, is_current),
        (None, true),
        "the duplicate is untouched"
    );
}

/// A mark the act refuses is the caller's error, not a server fault: the
/// refusal's own text, `conflict`, not retryable, and no correlation id to
/// quote to the operator. Both refusals of a retired duplicate answer so: one
/// retired with no `supersedes` (a deprecation) and one already marked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_mark_is_a_caller_error_that_is_not_retryable(pool: PgPool) {
    let canonical = seed_claim(&pool, "canonical", 0.5).await;
    let deprecated = seed_claim(&pool, "deprecated claim", 0.5).await;
    let marked = seed_claim(&pool, "already marked claim", 0.5).await;
    epigraph_db::ClaimRepository::deprecate_claim_if_current(
        &pool,
        epigraph_core::ClaimId::from_uuid(deprecated),
    )
    .await
    .expect("calibration: deprecate");
    epigraph_db::ClaimRepository::mark_duplicate(
        &pool,
        epigraph_core::ClaimId::from_uuid(marked),
        epigraph_core::ClaimId::from_uuid(canonical),
    )
    .await
    .expect("calibration: mark once");
    let server = build_scoped_test_server(
        pool.clone(),
        fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(pool.clone()),
    );
    let (auth, admin_viewer) = common::granted_server_admin(&server, &pool).await;

    for (dup, text) in [
        (deprecated, "is already retired"),
        (marked, "already superseded"),
    ] {
        let before = retirement_row(&pool, dup).await;
        assert!(!before.1, "calibration: {dup} is retired");
        let err = epigraph_mcp::tools::supersede::mark_duplicate(
            &server,
            &admin_viewer,
            epigraph_mcp::types::MarkDuplicateParams {
                claim_id: dup.to_string(),
                canonical_id: canonical.to_string(),
                reason: None,
            },
            Some(&auth),
        )
        .await
        .expect_err("a mark of a retired claim is refused");
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
        assert!(err.message.contains(text), "{err:?}");
        assert!(!err.message.contains("correlation id"), "{err:?}");
        assert_eq!(
            err.data,
            Some(serde_json::json!({ "kind": "conflict", "code": null, "retryable": false })),
        );
        assert_eq!(retirement_row(&pool, dup).await, before, "{text}");
    }
}

/// `(supersedes, is_current, retired_kind, retired_into)` of a claim.
async fn retirement_row(
    pool: &PgPool,
    id: uuid::Uuid,
) -> (Option<uuid::Uuid>, bool, Option<String>, Option<uuid::Uuid>) {
    sqlx::query_as(
        "SELECT supersedes, is_current, retired_kind, retired_into FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}
