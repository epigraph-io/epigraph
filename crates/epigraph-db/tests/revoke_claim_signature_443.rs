//! Migration 498's `epigraph_revoke_claim_signature` (backlog 02962931), the
//! arms the HTTP suite (`epigraph-api/tests/revoke_signature_app_role.rs`)
//! cannot reach: a session with no principal, the concurrent interleavings, and
//! the undo. The elevated session is `revoke_claim_signature_elevated.rs`'s.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

const CALL: &str = "SELECT public.epigraph_revoke_claim_signature($1, gen_random_uuid(), $2, \
                    'drifted', $3, $4) ->> 'status'";

/// A public signed claim of another agent, and a revoker with a live grant.
async fn seed(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let (author, _) = fixture::seed_agent_with_group(pool, "author").await;
    let (revoker, _) = fixture::seed_agent_with_group(pool, "revoker").await;
    let claim = fixture::seed_public_claim(pool, author, "a signed claim").await;
    sqlx::query(
        "UPDATE claims SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2 \
          WHERE id = $1",
    )
    .bind(claim)
    .bind(author)
    .execute(pool)
    .await
    .expect("sign the claim");
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $1::text, 'revoker client', 'human', ARRAY['claims:revoke-signature'], \
                 ARRAY['claims:revoke-signature'], 'active', $2)",
    )
    .bind(client)
    .bind(revoker)
    .execute(pool)
    .await
    .expect("seed the client");
    (revoker, client, claim)
}

/// `(claim is signed, audit rows)`.
async fn outcome(pool: &PgPool, claim: Uuid) -> (bool, i64) {
    sqlx::query_as(
        "SELECT signature IS NOT NULL, \
                (SELECT count(*) FROM claim_signature_revocations r WHERE r.claim_id = c.id) \
           FROM claims c WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("outcome")
}

/// Revoke as `principal` on the application role; the status or the refusal.
async fn revoke(pool: PgPool, principal: Option<Uuid>, client: Uuid, claim: Uuid) -> String {
    revoke_with(pool, principal, client, claim, None, None).await
}

async fn revoke_with(
    pool: PgPool,
    principal: Option<Uuid>,
    client: Uuid,
    claim: Uuid,
    superseded_by: Option<Uuid>,
    expected_prefix: Option<Vec<u8>>,
) -> String {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL ROLE epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("the application role");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(principal.map(|p| p.to_string()).unwrap_or_default())
        .execute(&mut *tx)
        .await
        .expect("stamp");
    match sqlx::query_scalar::<_, String>(CALL)
        .bind(client)
        .bind(claim)
        .bind(superseded_by)
        .bind(expected_prefix)
        .fetch_one(&mut *tx)
        .await
    {
        Ok(status) => {
            tx.commit().await.expect("commit");
            status
        }
        Err(e) => {
            let db = e.as_database_error().expect("a database refusal");
            format!(
                "{} {}",
                db.code().unwrap_or_default(),
                db.message().split(':').next().unwrap_or_default()
            )
        }
    }
}

/// Wait until `n` revocations wait on a lock. Read on the pool: inside an open
/// transaction the activity view is cached at first read.
async fn await_waiters(pool: &PgPool, n: i64) {
    let mut waiting = 0_i64;
    for _ in 0..200 {
        waiting = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND query LIKE '%epigraph_revoke_claim_signature%'",
        )
        .fetch_one(pool)
        .await
        .expect("waiters");
        if waiting == n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("CALIBRATION: {waiting} revocations wait on a lock, not {n}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_session_with_no_principal_is_refused(pool: PgPool) {
    let (_, client, claim) = seed(&pool).await;
    assert_eq!(
        revoke(pool.clone(), None, client, claim).await,
        "42501 SGR01"
    );
    assert_eq!(outcome(&pool, claim).await, (true, 0), "nothing written");
}

/// The row lock is taken before the signature is judged, so the loser of a
/// race finds the claim unsigned instead of auditing the same signature twice.
#[sqlx::test(migrations = "../../migrations")]
async fn two_concurrent_revocations_write_one_audit_row(pool: PgPool) {
    let (revoker, client, claim) = seed(&pool).await;
    // Hold the claim's row so both callers are waiting before either decides.
    let mut hold = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(claim)
        .execute(&mut *hold)
        .await
        .expect("hold the row");
    let calls: Vec<_> = (0..2)
        .map(|_| tokio::spawn(revoke(pool.clone(), Some(revoker), client, claim)))
        .collect();
    await_waiters(&pool, 2).await;
    hold.commit().await.expect("release");

    let mut statuses = Vec::new();
    for call in calls {
        statuses.push(call.await.expect("join"));
    }
    statuses.sort();
    assert_eq!(statuses, ["not_signed", "revoked"]);
    assert_eq!(outcome(&pool, claim).await, (false, 1));
}

/// Two revocations that each name the other's claim as `superseded_by` both
/// land: a revocation's lock does not block the other's foreign-key check.
/// Under `FOR UPDATE` this interleaving is a deadlock.
#[sqlx::test(migrations = "../../migrations")]
async fn crossed_revocations_do_not_deadlock(pool: PgPool) {
    let (revoker, client, a) = seed(&pool).await;
    let (_, _, b) = seed(&pool).await;
    // Holding the audit table stops each call after it has locked its own
    // claim and before its insert checks the other's.
    let mut hold = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE claim_signature_revocations IN SHARE MODE")
        .execute(&mut *hold)
        .await
        .expect("hold the audit table");
    let calls: Vec<_> = [(a, b), (b, a)]
        .into_iter()
        .map(|(claim, by)| {
            tokio::spawn(revoke_with(
                pool.clone(),
                Some(revoker),
                client,
                claim,
                Some(by),
                None,
            ))
        })
        .collect();
    await_waiters(&pool, 2).await;
    hold.commit().await.expect("release");
    for call in calls {
        assert_eq!(call.await.expect("join"), "revoked");
    }
    for claim in [a, b] {
        assert_eq!(outcome(&pool, claim).await, (false, 1));
    }
}

/// A re-sign that commits while a revocation waits is judged as the row now
/// stands: a caller that named the old signature revokes nothing, and one that
/// named none revokes, and audits, the NEW signature.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revocation_racing_a_re_sign_judges_the_new_signature(pool: PgPool) {
    for (prefix, status) in [
        (Some(vec![0xab_u8, 0xab]), "prefix_mismatch"),
        (None, "revoked"),
    ] {
        let (revoker, client, claim) = seed(&pool).await;
        let mut re_sign = pool.begin().await.expect("begin");
        sqlx::query("UPDATE claims SET signature = decode(repeat('cd', 64), 'hex') WHERE id = $1")
            .bind(claim)
            .execute(&mut *re_sign)
            .await
            .expect("re-sign");
        let call = tokio::spawn(revoke_with(
            pool.clone(),
            Some(revoker),
            client,
            claim,
            None,
            prefix,
        ));
        await_waiters(&pool, 1).await;
        re_sign.commit().await.expect("commit the re-sign");
        assert_eq!(call.await.expect("join"), status);

        let audited: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT previous_signature FROM claim_signature_revocations WHERE claim_id = $1",
        )
        .bind(claim)
        .fetch_all(&pool)
        .await
        .expect("audit rows");
        if status == "revoked" {
            assert_eq!(audited, [vec![0xcd_u8; 64]], "the new signature is audited");
            assert_eq!(outcome(&pool, claim).await, (false, 1));
        } else {
            assert_eq!(outcome(&pool, claim).await, (true, 0), "nothing written");
        }
    }
}

/// The undo, run twice, drops the function and keeps the records; 498
/// re-applies.
#[sqlx::test(migrations = "../../migrations")]
async fn the_443_undo_drops_only_the_function(pool: PgPool) {
    let (revoker, client, claim) = seed(&pool).await;
    assert_eq!(
        revoke(pool.clone(), Some(revoker), client, claim).await,
        "revoked"
    );
    for _ in 0..2 {
        sqlx::raw_sql(include_str!("../../../docs/runbooks/498-undo.sql"))
            .execute(&pool)
            .await
            .expect("the undo");
    }
    let gone = revoke(pool.clone(), Some(revoker), client, claim).await;
    assert!(gone.starts_with("42883"), "the function is gone: {gone}");
    assert_eq!(outcome(&pool, claim).await, (false, 1), "the record stays");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(include_str!(
        "../../../migrations/498_revoke_claim_signature.sql"
    ))
    .execute(&mut *tx)
    .await
    .expect("498 re-applies");
    tx.commit().await.expect("commit");
    assert_eq!(
        revoke(pool.clone(), Some(revoker), client, claim).await,
        "not_signed"
    );
}
