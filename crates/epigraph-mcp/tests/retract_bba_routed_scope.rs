//! MCP `retract_bba` (ruling R-79) through the server's REAL tool-call path:
//! a streamable-HTTP listener behind the production bearer middleware, a
//! signed token, `initialize`, then `tools/call`. The tool tests in
//! `retract_bba_app_role.rs` call the tool function directly, past
//! `call_tool`'s scope gate and the read-only check, so this file is what
//! pins that a token without `evidence:write` cannot retract over MCP (the
//! HTTP twin pins its own 403 in `epigraph-api/tests/bba_retract_route.rs`).
//!
//! A `claims:read` + `claims:write` token is refused naming `evidence:write`,
//! with nothing written (the row stays live, no audit row); the same principal
//! with `evidence:write` retracts the same row through the same path (the
//! calibration: the refusal is the scope, not a malformed call).
//!
//! Fails with the `retract_bba` row of `SCOPE_MAP` at `claims:write` (backlog
//! c2dbcf27): the first call then retracts the row. `unretract_bba`
//! (ruling R-103) is pinned the same way after the retraction.

use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/routed_listener.rs"]
mod routed;

use routed::{call, listener, token};

/// `(retracted?, retract audit rows)` of one BBA, on the harness pool.
async fn state(pool: &PgPool, id: Uuid) -> (bool, i64) {
    sqlx::query_as(
        "SELECT (SELECT retracted_at IS NOT NULL FROM mass_functions WHERE id = $1), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type = 'mass_functions.retract' \
                    AND details->>'mass_function_id' = $1::text)",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("state")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_token_without_evidence_write_cannot_retract_a_bba_through_dispatch(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "r79-routed-owner").await;
    // A public claim owned by the owner's own group, so the owner's BBA on it
    // is the owner's to retract.
    let claim = Uuid::new_v4();
    let hash: Vec<u8> = claim.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'r79 routed claim', $2, 0.5, $3, true, 'public', $4)",
    )
    .bind(claim)
    .bind(&hash)
    .bind(owner)
    .bind(group)
    .execute(&pool)
    .await
    .expect("seed the owner's public claim");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("r79-routed-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let bba: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(owner)
    .fetch_one(&pool)
    .await
    .expect("seed the owner's BBA");
    let args = serde_json::json!({"mass_function_id": bba, "reason": "routed retraction"});

    let url = listener(&pool).await;
    let refused = call(
        &url,
        &token(owner, &["claims:read", "claims:write"]),
        "retract_bba",
        args.clone(),
    )
    .await;
    let error = refused
        .get("error")
        .unwrap_or_else(|| panic!("a token without evidence:write must be refused: {refused}"));
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("requires scope 'evidence:write'"),
        "the scope gate's refusal: {refused}"
    );
    assert_eq!(
        state(&pool, bba).await,
        (false, 0),
        "a refused call retracts nothing and writes no audit row"
    );

    let admitted = call(
        &url,
        &token(owner, &["claims:read", "claims:write", "evidence:write"]),
        "retract_bba",
        args,
    )
    .await;
    let text = admitted["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("CALIBRATION: an evidence:write token is served: {admitted}"));
    let body: serde_json::Value = serde_json::from_str(text).expect("the tool's JSON reply");
    assert_eq!(body["status"], "retracted", "CALIBRATION: {body}");
    assert_eq!(state(&pool, bba).await, (true, 1));

    // `unretract_bba` (ruling R-103) through the same gate: a claims:write
    // token is refused naming evidence:write and the row stays retracted;
    // evidence:write un-retracts it.
    let args = serde_json::json!({"mass_function_id": bba, "reason": "routed un-retraction"});
    let refused = call(
        &url,
        &token(owner, &["claims:read", "claims:write"]),
        "unretract_bba",
        args.clone(),
    )
    .await;
    let error = refused
        .get("error")
        .unwrap_or_else(|| panic!("a token without evidence:write must be refused: {refused}"));
    assert!(
        error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("requires scope 'evidence:write'"),
        "the scope gate's refusal: {refused}"
    );
    assert_eq!(state(&pool, bba).await, (true, 1), "still retracted");
    let admitted = call(
        &url,
        &token(owner, &["claims:read", "claims:write", "evidence:write"]),
        "unretract_bba",
        args,
    )
    .await;
    let text = admitted["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("CALIBRATION: an evidence:write token is served: {admitted}"));
    let body: serde_json::Value = serde_json::from_str(text).expect("the tool's JSON reply");
    assert_eq!(body["status"], "unretracted", "CALIBRATION: {body}");
    assert!(!state(&pool, bba).await.0, "un-retracted");
}
