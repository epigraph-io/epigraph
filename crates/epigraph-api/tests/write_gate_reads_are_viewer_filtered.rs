#![cfg(feature = "db")]
//! The HTTP write paths' authorization reads go through the CALLER's viewer
//! (`F-write-authz-reads-unfiltered`, backlog 30c29c52).
//!
//! `POST /claims/:id/supersede` and `DELETE /workflows/:id` each decided whether
//! to act with an UNFILTERED read (`SELECT agent_id FROM claims WHERE id = $1`,
//! or an existence probe on `labels`) while the handler held a `Viewer`. A
//! `claims:admin` principal could therefore mutate a claim it cannot read: the
//! gate asked only whose the claim was, or whether it existed. The reads now run
//! through the caller's viewer, so an invisible claim is 404, exactly like a
//! missing one, and nothing is written.
//!
//! `PATCH /claims/:id` HAD the same unfiltered owner read. For the ADMIN caller
//! of the first test it was not a live defect (MEASURED: with the read left
//! unfiltered that arm still passes, because the handler re-fetches the patched
//! claim through the viewer on the SAME transaction before COMMIT, so an
//! invisible claim 404s there and the whole patch rolls back). For a caller
//! WITHOUT `claims:admin` it was an existence oracle: the unfiltered read found
//! the claim and the ownership gate answered 403, where a missing claim answers
//! 404 (backlog 4073bbb6). The read now runs through the caller's viewer, and
//! `patch_does_not_tell_a_non_admin_that_an_unreadable_claim_exists` pins it.
//!
//! # Why this discriminates even though the test database connects as a superuser
//!
//! A superuser bypasses RLS, so the database would admit every one of these
//! writes. The filter this pins is the viewer's IN-QUERY predicate
//! (`{VISIBILITY:c}`, spliced by `ClaimRepository::get_by_id`), which applies
//! whatever the connection's role. The unfiltered read had no predicate at all,
//! and on this database it let the mutation through. MEASURED: with
//! `versioning.rs`'s change reverted the test fails on the supersede arm (201
//! Created), and with `workflows.rs`'s change alone reverted it fails on the
//! deprecate arm (200 OK).
//!
//! `PATCH /claims/:id/labels` is the sibling that held no `Viewer` at all. Its
//! owner read now runs through the caller's viewer too (batch H6), so it has
//! its own arm. This file only discriminates the 404 half. Whether the write
//! lands under a non-bypassing role is measured by
//! `scripts/e2e/probe-http-labels.sh` on config A: this database connects as a
//! superuser, and `epigraph_bypass()` keys on `session_user`.
//!
//! Each arm is calibrated by the same call on a PUBLIC claim, which must
//! succeed. Without that, a 404 could come from a broken fixture rather than
//! from the filter.
mod common;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

/// A team group the caller is not a member of, and a claim owned by it with
/// `visibility = 'group'`.
async fn seed_private_claim(pool: &PgPool, content: &str, labels: &[&str]) -> Uuid {
    let owner_agent = Uuid::new_v4();
    let claim = common::seed_claim_with_agent(pool, content, owner_agent).await;
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind) \
         VALUES ('write-gate read test', 'did:test:wgr:' || gen_random_uuid(), \
                 decode(repeat('ab', 32), 'hex'), 'team') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed group");
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "UPDATE claims SET visibility = 'group', owner_group_id = $2, labels = $3 WHERE id = $1",
    )
    .bind(claim)
    .bind(group)
    .bind(&labels)
    .execute(pool)
    .await
    .expect("privatize the claim");
    claim
}

async fn seed_public_claim(pool: &PgPool, content: &str, labels: &[&str]) -> Uuid {
    let claim = common::seed_claim_with_agent(pool, content, Uuid::new_v4()).await;
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query("UPDATE claims SET labels = $2 WHERE id = $1")
        .bind(claim)
        .bind(&labels)
        .execute(pool)
        .await
        .expect("label the claim");
    claim
}

/// (is_current, truth_value, has the `wgr` property, superseded-by count)
async fn state_of(pool: &PgPool, id: Uuid) -> (bool, f64, bool, i64) {
    sqlx::query_as(
        "SELECT COALESCE(c.is_current, true), c.truth_value, \
                COALESCE(c.properties ? 'wgr', false), \
                (SELECT count(*) FROM claims s WHERE s.supersedes = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read claim state")
}

async fn labels_of(pool: &PgPool, id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read claim labels")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_principal_cannot_act_on_a_claim_it_cannot_read() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let (addr, _shutdown) = common::spawn_app(&url).await;
    // An ADMIN caller: the ownership gate would admit it for any claim, so only
    // the read's filter can refuse it.
    let (token, client) = common::test_bearer_token_with_seeded_client(
        &pool,
        &["claims:read", "claims:write", "claims:admin"],
    )
    .await;
    // The token's agent. `claims:admin` is no arm of `DELETE /workflows/:id`
    // (deprecation is a retirement: a live admin of the claim's owner group,
    // ownership P1), so the deprecate arm's PUBLIC calibration is owned by
    // this agent's personal group, which it administers.
    let caller: Uuid = sqlx::query_scalar("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(&pool)
        .await
        .expect("the seeded client's agent");
    let caller_group = common::personal_group_of(&pool, caller).await;
    let http = reqwest::Client::new();

    for (visibility, expect_ok) in [("public", true), ("private", false)] {
        let seed = |content: &'static str, labels: &'static [&'static str]| {
            let pool = pool.clone();
            async move {
                if expect_ok {
                    seed_public_claim(&pool, content, labels).await
                } else {
                    seed_private_claim(&pool, content, labels).await
                }
            }
        };

        // ── supersede ──
        let c = seed("wgr supersede target", &[]).await;
        let before = state_of(&pool, c).await;
        let resp = http
            .post(format!("http://{addr}/api/v1/claims/{c}/supersede"))
            .bearer_auth(&token)
            .json(&serde_json::json!({"content": format!("wgr replacement {c}"), "truth_value": 0.7, "reason": "wgr"}))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let after = state_of(&pool, c).await;
        if expect_ok {
            assert!(
                status == 200 || status == 201,
                "calibration ({visibility}): supersede must succeed, got {status}"
            );
            assert_eq!(after.3, 1, "calibration: one replacement must supersede it");
        } else {
            assert_eq!(
                status, 404,
                "supersede of a claim the caller cannot read must be 404, got {status}"
            );
            assert_eq!(after, before, "a refused supersede must write nothing");
        }

        // ── PATCH ──
        let c = seed("wgr patch target", &[]).await;
        let before = state_of(&pool, c).await;
        let resp = http
            .patch(format!("http://{addr}/api/v1/claims/{c}"))
            .bearer_auth(&token)
            .json(&serde_json::json!({"properties": {"wgr": true}}))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let after = state_of(&pool, c).await;
        if expect_ok {
            assert_eq!(
                status, 200,
                "calibration ({visibility}): PATCH must succeed"
            );
            assert!(after.2, "calibration: the property must land");
        } else {
            assert_eq!(
                status, 404,
                "PATCH of a claim the caller cannot read must be 404, got {status}"
            );
            assert_eq!(after, before, "a refused PATCH must write nothing");
        }

        // ── PATCH /labels ──
        let c = seed("wgr labels target", &[]).await;
        let labels_before = labels_of(&pool, c).await;
        let resp = http
            .patch(format!("http://{addr}/api/v1/claims/{c}/labels"))
            .bearer_auth(&token)
            .json(&serde_json::json!({"add": ["wgr-label"]}))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let labels_after = labels_of(&pool, c).await;
        if expect_ok {
            assert_eq!(
                status, 200,
                "calibration ({visibility}): PATCH /labels must succeed"
            );
            assert!(
                labels_after.contains(&"wgr-label".to_string()),
                "calibration: the label must land, got {labels_after:?}"
            );
        } else {
            assert_eq!(
                status, 404,
                "relabelling a claim the caller cannot read must be 404, got {status}"
            );
            assert_eq!(
                labels_after, labels_before,
                "a refused relabel must write nothing"
            );
        }

        // ── deprecate_workflow ──
        let c = seed("wgr workflow target", &["workflow"]).await;
        if expect_ok {
            sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
                .bind(c)
                .bind(caller_group)
                .execute(&pool)
                .await
                .expect("own the calibration workflow in the caller's group");
        }
        let before = state_of(&pool, c).await;
        let resp = http
            .delete(format!("http://{addr}/api/v1/workflows/{c}?reason=wgr"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let after = state_of(&pool, c).await;
        if expect_ok {
            assert_eq!(
                status, 200,
                "calibration ({visibility}): deprecate must succeed"
            );
            assert!(
                !after.0,
                "calibration: the workflow claim must be deprecated"
            );
        } else {
            assert_eq!(
                status, 404,
                "deprecating a workflow the caller cannot read must be 404, got {status}"
            );
            assert_eq!(after, before, "a refused deprecate must write nothing");
        }
    }
}

/// The 403-versus-404 half of `PATCH /claims/:id` (backlog 4073bbb6), which the
/// admin caller above cannot see: `require_owner_or_admin` never refuses it.
///
/// A caller with `claims:write` only, who authored neither claim:
/// * a PUBLIC claim it can read is 403 (calibration: the claim is found, and
///   the ownership gate is what refuses);
/// * a claim it CANNOT read is 404, exactly like an id that does not exist.
///
/// MEASURED: with the handler's read reverted to the unfiltered
/// `SELECT agent_id FROM claims WHERE id = $1` the private arm answers 403.
#[tokio::test(flavor = "multi_thread")]
async fn patch_does_not_tell_a_non_admin_that_an_unreadable_claim_exists() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let (token, _) =
        common::test_bearer_token_with_seeded_client(&pool, &["claims:read", "claims:write"]).await;
    let http = reqwest::Client::new();
    let patch = |id: Uuid| {
        let http = http.clone();
        let token = token.clone();
        async move {
            http.patch(format!("http://{addr}/api/v1/claims/{id}"))
                .bearer_auth(&token)
                .json(&serde_json::json!({"properties": {"wgr": true}}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    let public = seed_public_claim(&pool, "wgr non-admin patch, public", &[]).await;
    assert_eq!(
        patch(public).await,
        403,
        "calibration: a readable claim the caller does not own is refused by ownership"
    );

    let private = seed_private_claim(&pool, "wgr non-admin patch, private", &[]).await;
    let before = state_of(&pool, private).await;
    let missing = patch(Uuid::new_v4()).await;
    assert_eq!(
        missing, 404,
        "calibration: an id that does not exist is 404"
    );
    assert_eq!(
        patch(private).await,
        missing,
        "a claim the caller cannot read must answer exactly as a missing one"
    );
    assert_eq!(
        state_of(&pool, private).await,
        before,
        "a refused PATCH must write nothing"
    );
}
