//! Batch H-b review (authority-attack, low): `set_source_reliability` reported
//! `status: set` over zero changed rows, and checked no ownership.
//!
//! Measured on config A through the real binary: `OK` with nothing stored for a
//! group-private foreign perspective and for a random uuid. The tool now runs on
//! a stamped transaction, reads the perspective through the caller's viewer,
//! requires its owner (or the owner's operator, or `claims:admin`) over HTTP,
//! and refuses a write that changed no row.
//!
//! The ownership and not-found decisions are Rust-side, so this superuser
//! harness observes them; the RLS half (a row the stamp cannot write) is the
//! e2e's (`scripts/e2e/probe-batch-h.sh review_http`). The tool's signature
//! gained the request's viewer and `auth`, so the revert is measured there too,
//! with the previous tip's binary.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use std::collections::HashMap;

use common::{build_scoped_test_server, seed_caller};
use epigraph_mcp::tools;
use epigraph_mcp::types::SetSourceReliabilityParams;
use sqlx::PgPool;
use uuid::Uuid;

fn params(id: Uuid) -> SetSourceReliabilityParams {
    SetSourceReliabilityParams {
        perspective_id: id.to_string(),
        source_reliability: HashMap::from([("western_clinical".to_string(), 0.4)]),
    }
}

async fn stored(pool: &PgPool, id: Uuid) -> Option<serde_json::Value> {
    sqlx::query_scalar("SELECT properties->'source_reliability' FROM perspectives WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .expect("read perspective")
        .flatten()
}

async fn perspective_owned_by(pool: &PgPool, owner: Uuid, name: &str) -> Uuid {
    epigraph_db::PerspectiveRepository::create(
        pool,
        name,
        None,
        Some(owner),
        Some("analytical"),
        &[],
        Some("ai_generated"),
        Some(0.5),
    )
    .await
    .expect("seed perspective")
    .id
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_missing_perspective_is_not_found_rather_than_set(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (_caller, token, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let err = tools::perspectives::set_source_reliability(
        &server,
        &viewer,
        params(Uuid::new_v4()),
        Some(&token),
    )
    .await
    .expect_err("a random uuid must not report success");
    assert!(err.message.contains("not found"), "{}", err.message);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_foreign_perspective_is_refused_over_http_and_the_owner_writes(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (owner, owner_token, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let (_stranger, stranger_token, stranger_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let id = perspective_owned_by(&pool, owner, "the owner's lens").await;

    let err = tools::perspectives::set_source_reliability(
        &server,
        &stranger_viewer,
        params(id),
        Some(&stranger_token),
    )
    .await
    .expect_err("a stranger must not set another agent's lens");
    assert!(err.message.contains("is owned by agent"), "{}", err.message);
    assert_eq!(stored(&pool, id).await, None, "nothing written");

    tools::perspectives::set_source_reliability(
        &server,
        &owner_viewer,
        params(id),
        Some(&owner_token),
    )
    .await
    .expect("the owner sets its own lens");
    assert_eq!(
        stored(&pool, id).await,
        Some(serde_json::json!({"western_clinical": 0.4}))
    );
}

/// A principal-less context (the `--allow-unauthenticated-writes` listener's,
/// `client_id` nil, no `owner_id`) does not own an OWNERLESS perspective
/// (backlog 8d878778 review).
///
/// The tool sends an ownerless perspective to the ownership gate as the nil
/// uuid. The removed `owner_id`/`client_id` arm compared
/// `owner_id.unwrap_or(client_id)`, which is nil on that context, to that
/// target and granted authorship, so any caller of such a listener could set
/// the reliability of every ownerless lens it could see. The listener's signer
/// is neither the lens's owner nor holds `claims:admin` (the context's armed
/// scopes exclude the admin-only ones), so it is refused.
///
/// Load-bearing when it was written: with the removed arm re-inserted, this
/// returned `Ok` and stored the map.
///
/// Since main's #1213 (backlog 1646c653) a principal-less listener cannot
/// write at all: `write_identity` refuses the context before the ownership
/// gate runs, so the nil-principal ownership arm is no longer reachable
/// through this context. The test now pins that earlier refusal and that
/// nothing is written; the removed arm itself has no remaining caller here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_less_listener_does_not_own_an_ownerless_perspective(pool: PgPool) {
    use epigraph_mcp::auth::unauthenticated_context;

    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (signer, _token, viewer) = seed_caller(&pool, &["claims:write"]).await;
    // Since backlog 1646c653 the listener's context takes only its principal
    // (the write opt-in is gone).
    let ctx = unauthenticated_context(Some(signer));
    assert!(!ctx.has_scope("claims:admin"), "fixture: no admin arm");
    assert_eq!(
        ctx.owner_id.unwrap_or(ctx.client_id),
        Uuid::nil(),
        "fixture: the context whose legacy principal is the nil uuid"
    );
    let id = epigraph_db::PerspectiveRepository::create(
        &pool,
        "an ownerless lens",
        None,
        None,
        Some("analytical"),
        &[],
        Some("ai_generated"),
        Some(0.5),
    )
    .await
    .expect("seed ownerless perspective")
    .id;

    let err = tools::perspectives::set_source_reliability(&server, &viewer, params(id), Some(&ctx))
        .await
        .expect_err("a principal-less listener must not set an ownerless lens");
    assert!(
        err.message.contains(
            "serves callers with no authenticated principal, and such a caller cannot write"
        ),
        "the principal-less write refusal (#1213), before any ownership check: {}",
        err.message
    );
    assert_eq!(stored(&pool, id).await, None, "nothing written");
}
