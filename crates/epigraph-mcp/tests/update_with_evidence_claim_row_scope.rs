//! `update_with_evidence` over HTTP: `evidence:write` stores the evidence, its
//! BBA and the recombined belief. The claim row itself (its labels, its
//! `truth_value`) is written only with `claims:write` as well, the scope of
//! `PATCH /api/v1/claims/:id` and `.../labels` (backlog c2dbcf27). Stdio
//! carries no token and writes all of it.

use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/routed_listener.rs"]
mod routed;

mod common;
use common::*;

use routed::{call, listener, token};

async fn public_claim(pool: &PgPool, owner: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("routed evidence target {id}"))
    .bind(&hash)
    .bind(owner)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Stored {
    truth_value: f64,
    labels: Vec<String>,
    pignistic_prob: Option<f64>,
    evidence: i64,
    bbas: i64,
}

async fn stored(pool: &PgPool, claim: Uuid) -> Stored {
    sqlx::query_as(
        "SELECT truth_value, labels, pignistic_prob, \
                (SELECT count(*) FROM evidence WHERE claim_id = c.id) AS evidence, \
                (SELECT count(*) FROM mass_functions WHERE claim_id = c.id) AS bbas \
         FROM claims c WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the stored state")
}

fn args(claim: Uuid, data: &str, labels: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "claim_id": claim, "evidence_data": data, "evidence_type": "empirical",
        "supports": true, "strength": 0.9, "labels": labels
    })
}

fn reply(answer: &serde_json::Value) -> serde_json::Value {
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the call must be served: {answer}"));
    serde_json::from_str(text).unwrap_or_else(|e| panic!("the JSON reply ({e}): {answer}"))
}

fn names_the_scope(served: &serde_json::Value) -> bool {
    served["warning"]
        .as_str()
        .is_some_and(|w| w.contains("truth_value was not written: that needs scope claims:write"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn labels_without_claims_write_are_refused_before_any_write(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-evidence-owner").await;
    let claim = public_claim(&pool, owner, group).await;
    let before = stored(&pool, claim).await;
    let url = listener(&pool).await;
    let evidence_only = token(owner, &["claims:read", "evidence:write"]);
    let labelled = args(claim, "with labels", &["probe-label"]);
    // The scope is asked before the rest of the request is looked at, the write
    // identity included: a call that is also malformed gets the scope answer.
    let mut malformed = labelled.clone();
    malformed["evidence_type"] = "no-such-evidence-type".into();

    for arguments in [labelled, malformed.clone()] {
        let refused = call(&url, &evidence_only, "update_with_evidence", arguments).await;
        let message = refused["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("requires scope 'claims:write' to add labels"),
            "{refused}"
        );
        assert_eq!(stored(&pool, claim).await, before, "nothing written");
    }

    malformed["labels"] = serde_json::json!([]);
    let refused = call(&url, &evidence_only, "update_with_evidence", malformed).await;
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("no-such-evidence-type"),
        "CALIBRATION: past the check, the malformed part is what is refused: {refused}"
    );
}

/// The listener's writes run as the application role: row security makes
/// another agent's evidence its own, and leaves the claim row to its owner,
/// even with `claims:write`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_of_another_agent_keeps_its_row(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-evidence-owner").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "routed-evidence-other").await;
    let claim = public_claim(&pool, owner, group).await;
    let before = stored(&pool, claim).await;
    let url = listener(&pool).await;

    let served = reply(
        &call(
            &url,
            &token(other, &["claims:read", "claims:write", "evidence:write"]),
            "update_with_evidence",
            args(claim, "from another agent", &[]),
        )
        .await,
    );
    let after = stored(&pool, claim).await;
    assert_eq!(served["evidence_owner"], "writer", "{served}");
    assert_eq!(served["truth_written"], false, "{served}");
    assert_eq!(after.truth_value, before.truth_value, "{served}");
    assert_eq!(after.evidence, before.evidence + 1, "{served}");
}

/// Evidence the claim already holds is refused by name, with the scope or
/// without, and changes nothing; new evidence sent with `claims:write` brings
/// `truth_value` level with the belief cache.
#[sqlx::test(migrations = "../../migrations")]
async fn repeated_evidence_is_refused_by_name_and_new_evidence_writes_truth(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-evidence-owner").await;
    let claim = public_claim(&pool, owner, group).await;
    let url = listener(&pool).await;
    let evidence_only = token(owner, &["claims:read", "evidence:write"]);
    let both = token(owner, &["claims:read", "claims:write", "evidence:write"]);

    let first = reply(
        &call(
            &url,
            &evidence_only,
            "update_with_evidence",
            args(claim, "sent twice", &[]),
        )
        .await,
    );
    assert!(
        first["warning"]
            .as_str()
            .is_some_and(|w| w.contains("Sending this evidence again is refused as a repeat")),
        "{first}"
    );
    let held = stored(&pool, claim).await;
    for bearer in [&evidence_only, &both] {
        let again = call(
            &url,
            bearer,
            "update_with_evidence",
            args(claim, "sent twice", &[]),
        )
        .await;
        assert_eq!(again["error"]["code"], -32602, "{again}");
        assert_eq!(
            again["error"]["data"]["error"], "duplicate_evidence",
            "{again}"
        );
        let message = again["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("already holds this evidence; nothing was written"),
            "{again}"
        );
        assert_eq!(stored(&pool, claim).await, held, "{again}");
    }

    let served = reply(
        &call(
            &url,
            &both,
            "update_with_evidence",
            args(claim, "sent once", &[]),
        )
        .await,
    );
    let after = stored(&pool, claim).await;
    assert_eq!(served["truth_written"], true, "{served}");
    assert_eq!(Some(after.truth_value), after.pignistic_prob, "{served}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn evidence_write_alone_stores_the_evidence_and_leaves_the_claim_row(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-evidence-owner").await;
    let claim = public_claim(&pool, owner, group).await;
    let before = stored(&pool, claim).await;
    let url = listener(&pool).await;

    let served = reply(
        &call(
            &url,
            &token(owner, &["claims:read", "evidence:write"]),
            "update_with_evidence",
            args(claim, "without labels", &[]),
        )
        .await,
    );
    let after = stored(&pool, claim).await;
    assert_eq!(after.evidence, before.evidence + 1, "{served}");
    assert!(after.bbas > before.bbas, "{served}");
    assert_eq!(served["cache_written"], true, "{served}");
    assert_eq!(before.pignistic_prob, None, "CALIBRATION: no cache yet");
    let cached = after.pignistic_prob.expect("the belief cache is written");
    assert!(
        cached > before.truth_value,
        "the cache holds the recombined belief: {cached}, {served}"
    );
    assert_eq!(after.truth_value, before.truth_value, "{served}");
    assert_eq!(after.labels, before.labels, "{served}");
    assert_eq!(served["truth_written"], false, "{served}");
    assert_eq!(served["truth_after"], served["truth_before"], "{served}");
    assert_eq!(served["evidence_owner"], "claim_owner", "{served}");
    assert!(names_the_scope(&served), "{served}");
}

/// The same on a compound claim, one with `decomposes_to` parts: the evidence
/// and its BBA are stored on the compound and its row's belief cache takes the
/// recombined belief, while its `truth_value` and `labels` are not written, and
/// nothing of a part is. With `claims:write` its `truth_value` is written too.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_write_alone_writes_a_compounds_belief_cache_not_its_truth(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-evidence-owner").await;
    let compound = public_claim(&pool, owner, group).await;
    let mut parts = Vec::new();
    for _ in 0..2 {
        let part = public_claim(&pool, owner, group).await;
        insert_claim_edge(&pool, compound, part, "decomposes_to").await;
        parts.push((part, stored(&pool, part).await));
    }
    let before = stored(&pool, compound).await;
    let url = listener(&pool).await;

    let served = reply(
        &call(
            &url,
            &token(owner, &["claims:read", "evidence:write"]),
            "update_with_evidence",
            args(compound, "about the whole compound", &[]),
        )
        .await,
    );
    let after = stored(&pool, compound).await;
    assert_eq!(after.evidence, before.evidence + 1, "{served}");
    assert!(after.bbas > before.bbas, "{served}");
    assert_eq!(served["cache_written"], true, "{served}");
    assert_eq!(before.pignistic_prob, None, "CALIBRATION: no cache yet");
    let cached = after.pignistic_prob.expect("the belief cache is written");
    assert!(
        cached > before.truth_value,
        "the cache holds the recombined belief: {cached}, {served}"
    );
    assert_eq!(after.truth_value, before.truth_value, "{served}");
    assert_eq!(after.labels, before.labels, "{served}");
    assert_eq!(served["truth_written"], false, "{served}");
    assert_eq!(served["truth_after"], served["truth_before"], "{served}");
    assert!(names_the_scope(&served), "{served}");

    let both = reply(
        &call(
            &url,
            &token(owner, &["claims:read", "claims:write", "evidence:write"]),
            "update_with_evidence",
            args(compound, "more about the whole compound", &[]),
        )
        .await,
    );
    let written = stored(&pool, compound).await;
    assert_eq!(both["truth_written"], true, "CALIBRATION: {both}");
    assert!(
        written.truth_value > before.truth_value,
        "CALIBRATION: with claims:write the same compound's truth_value is written: {both}"
    );
    assert!(!names_the_scope(&both), "{both}");
    for (part, was) in parts {
        assert_eq!(stored(&pool, part).await, was, "a part is not written");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn both_scopes_write_the_claim_row_too(pool: PgPool) {
    let (owner, group) = fixture::seed_agent_with_group(&pool, "routed-evidence-owner").await;
    let claim = public_claim(&pool, owner, group).await;
    let before = stored(&pool, claim).await;
    let url = listener(&pool).await;

    let served = reply(
        &call(
            &url,
            &token(owner, &["claims:read", "claims:write", "evidence:write"]),
            "update_with_evidence",
            args(claim, "with both scopes", &["probe-label"]),
        )
        .await,
    );
    let after = stored(&pool, claim).await;
    assert_eq!(served["truth_written"], true, "{served}");
    assert!(after.truth_value > before.truth_value, "{served}");
    assert_eq!(after.labels, ["probe-label"], "{served}");
    assert!(!names_the_scope(&served), "{served}");
}

/// No token (stdio): labels and truth_value are written, as before.
#[sqlx::test(migrations = "../../migrations")]
async fn stdio_writes_the_claim_row_without_a_scope(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let claim = seed_claim_with_labels(&pool, "stdio evidence target", &[]).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    own_by_stdio_agent(&pool, &server, claim).await;
    let before = stored(&pool, claim).await;

    let params = serde_json::from_value(args(claim, "over stdio", &["probe-label"]))
        .expect("the tool's parameters");
    let result = epigraph_mcp::tools::claims::update_with_evidence(&server, &viewer, params, None)
        .await
        .expect("stdio is served");
    let after = stored(&pool, claim).await;
    assert_ne!(after.truth_value, before.truth_value, "{result:?}");
    assert_eq!(after.labels, ["probe-label"], "{result:?}");
}
