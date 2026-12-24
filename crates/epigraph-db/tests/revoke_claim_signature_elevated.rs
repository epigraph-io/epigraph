//! Migration 477's SGR01: the signature-revocation definer refuses an ELEVATED
//! session (backlog 02962931).
//!
//! The definer is owned by the maintenance role, so 126's elevated no-write
//! policies, which name the application role, do not apply inside it; without
//! its own `epigraph_is_elevated()` refusal an elevated session would write
//! through it. `ScopedPool::begin_as` already refuses an elevated viewer a
//! transaction, so this is pinned BELOW it, on the real elevation machinery
//! (the fixtures are `bba_retract_elevated.rs`'s): a session-mode checkout
//! stamped from the elevated viewer and switched to `epigraph_app`.
//!
//! Pinned: a person with a live grant, elevated, is refused with nothing
//! written; the same person unelevated revokes (the calibration: the refusal
//! is the elevation, not the caller or the claim).
//!
//! Verified to fail with the definer's `epigraph_is_elevated()` refusal
//! removed (the elevated call revokes).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{ScopedPool, ScopedPoolOptions, SessionGucMode, Viewer};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

/// Run `f` as `epigraph_app` with the principal stamped and no elevation.
async fn as_app<F, Fut, T>(pool: &PgPool, principal: Option<Uuid>, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    let principal = principal.map(|p| p.to_string()).unwrap_or_default();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.elevation_id', '', false), \
                    set_config('epigraph.family_id', '', false)",
        )
        .bind(&principal)
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let (mut conn, out) = f(conn).await;
        sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
            .execute(&mut *conn)
            .await
            .expect("unstamp");
        (conn, out)
    })
    .await
}

struct Holder {
    person: Uuid,
    client: Uuid,
    cred: Vec<u8>,
    family: Uuid,
}

/// A custodian with a passkey and a refresh family.
async fn holder(pool: &PgPool, label: &str, n: u8) -> Holder {
    let (person, _) = fixture::seed_human_operator(pool, label).await;
    let client: Uuid = sqlx::query_scalar(
        "SELECT id FROM oauth_clients WHERE agent_id = $1 AND client_type = 'human'",
    )
    .bind(person)
    .fetch_one(pool)
    .await
    .expect("the human's client");
    fixture::make_custodian(pool, person).await;
    let e: Uuid = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let e = sqlx::query_scalar(
            "SELECT public.epigraph_create_passkey_enrollment($1, 'revoke signature elevated', 'key')",
        )
        .bind(person)
        .fetch_one(&mut *conn)
        .await
        .expect("enroll");
        (conn, e)
    })
    .await;
    let mut cred = vec![0xC4_u8; 16];
    cred[0] = n;
    let c = cred.clone();
    as_app(pool, None, |mut conn| async move {
        sqlx::query(
            "SELECT public.epigraph_set_passkey_enrollment_challenge($1, '{\"rs\": 1}'::jsonb)",
        )
        .bind(e)
        .execute(&mut *conn)
        .await
        .expect("enrollment challenge");
        sqlx::query(
            "SELECT public.epigraph_complete_passkey_enrollment($1, $2, \
                    '{\"cred\": 1}'::jsonb, '00000000-0000-0000-0000-000000000000'::uuid, \
                    'none', true, false)",
        )
        .bind(e)
        .bind(c)
        .execute(&mut *conn)
        .await
        .expect("complete the enrollment");
        (conn, ())
    })
    .await;
    let hash: Vec<u8> = [
        Uuid::new_v4().as_bytes().to_vec(),
        Uuid::new_v4().as_bytes().to_vec(),
    ]
    .concat();
    let family: Uuid = sqlx::query_scalar(
        "INSERT INTO refresh_tokens (token_hash, client_id, scopes, expires_at) \
         VALUES ($1, $2, ARRAY['claims:read'], now() + interval '1 day') RETURNING id",
    )
    .bind(&hash)
    .bind(client)
    .fetch_one(pool)
    .await
    .expect("a refresh token");
    Holder {
        person,
        client,
        cred,
        family,
    }
}

/// A confirmed grant-mode session for `h`; its id.
async fn session(pool: &PgPool, h: &Holder) -> Uuid {
    let (client, fam) = (h.client, h.family);
    let ticket: Uuid = as_app(pool, Some(h.person), |mut conn| async move {
        let t = sqlx::query_scalar(
            "SELECT public.epigraph_create_elevation_ticket($1, $2, 'grant', \
                    'revoke signature elevated', sha256('a revoke signature secret'::bytea))",
        )
        .bind(client)
        .bind(fam)
        .fetch_one(&mut *conn)
        .await
        .expect("a ticket");
        (conn, t)
    })
    .await;
    let cred = h.cred.clone();
    as_app(pool, None, |mut conn| async move {
        sqlx::query(
            "SELECT public.epigraph_set_elevation_ticket_challenge($1, '{\"st\": 1}'::jsonb)",
        )
        .bind(ticket)
        .execute(&mut *conn)
        .await
        .expect("the ceremony's challenge");
        let (outcome, session): (String, Option<Uuid>) = sqlx::query_as(
            "SELECT outcome, session_id \
               FROM public.epigraph_confirm_elevation($1, $2, 0, false, '{\"ev\": 1}'::jsonb)",
        )
        .bind(ticket)
        .bind(cred)
        .fetch_one(&mut *conn)
        .await
        .expect("confirm");
        assert_eq!(outcome, "confirmed", "CALIBRATION: the ceremony confirms");
        (conn, session.expect("a session"))
    })
    .await
}

/// Declares the per-access recorder, standing in, with [`holder`]'s open
/// gate, for a build that records elevated accesses.
async fn scoped(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_with_access_recorder_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        ScopedPoolOptions {
            max_connections: 2,
            ..ScopedPoolOptions::default()
        },
        None,
    )
    .await
    .expect("ScopedPool")
}

/// P elevated (a live session on its family) and P unelevated, both resolved
/// on an application-role pool.
async fn viewers(pool: &PgPool, p: &Holder, live: Uuid) -> (Viewer, Viewer) {
    let s = &ScopedPool::connect_with_access_recorder_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        ScopedPoolOptions::default(),
        Some("epigraph_app"),
    )
    .await
    .expect("application-role ScopedPool");
    let elevated = Viewer::resolve_elevated(s, p.person, Some(live), p.family)
        .await
        .expect("resolve_elevated");
    assert!(elevated.is_elevated(), "CALIBRATION: P resolves elevated");
    let plain = Viewer::resolve_elevated(s, p.person, None, p.family)
        .await
        .expect("resolve");
    assert!(
        !plain.is_elevated(),
        "CALIBRATION: no claim resolves scoped"
    );
    (elevated, plain)
}

/// A session-mode checkout stamped from `v`, switched to `epigraph_app`, with
/// its state asserted.
async fn app_conn<'a>(s: &'a ScopedPool, v: &Viewer) -> epigraph_db::ScopedConn<'a> {
    let mut conn = s.acquire_as(v).await.expect("acquire_as");
    conn.execute("SET SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("as epigraph_app");
    let (role, elevated): (String, bool) =
        sqlx::query_as("SELECT current_user::text, public.epigraph_is_elevated()")
            .fetch_one(&mut *conn)
            .await
            .expect("connection state");
    assert_eq!(role, "epigraph_app", "CALIBRATION: the application role");
    assert_eq!(
        elevated,
        v.is_elevated(),
        "CALIBRATION: the database agrees the connection is (not) elevated"
    );
    conn
}

async fn release(mut conn: epigraph_db::ScopedConn<'_>) {
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset");
}

/// Call the definer on a connection stamped from `v`.
async fn revoke(s: &ScopedPool, v: &Viewer, client: Uuid, claim: Uuid) -> sqlx::Result<String> {
    let mut conn = app_conn(s, v).await;
    let out = sqlx::query_scalar(
        "SELECT public.epigraph_revoke_claim_signature($1, gen_random_uuid(), $2, \
                'elevated', NULL, NULL) ->> 'status'",
    )
    .bind(client)
    .bind(claim)
    .fetch_one(&mut *conn)
    .await;
    release(conn).await;
    out
}

/// `(claim is signed, audit rows, security events)`.
async fn outcome(pool: &PgPool, claim: Uuid) -> (bool, i64, i64) {
    sqlx::query_as(
        "SELECT signature IS NOT NULL, \
                (SELECT count(*) FROM claim_signature_revocations r WHERE r.claim_id = c.id), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type = 'claims.revoke_signature' \
                    AND details->>'claim_id' = c.id::text) \
           FROM claims c WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("outcome")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_elevated_grant_holder_revokes_no_signature(pool: PgPool) {
    let p = holder(&pool, "revoke-signature-elevated-p", 23).await;
    sqlx::query(
        "UPDATE oauth_clients \
            SET granted_scopes = array_append(granted_scopes, 'claims:revoke-signature') \
          WHERE id = $1",
    )
    .bind(p.client)
    .execute(&pool)
    .await
    .expect("grant the scope");
    let claim = fixture::seed_public_claim(&pool, p.person, "a signed claim").await;
    sqlx::query(
        "UPDATE claims SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2 \
          WHERE id = $1",
    )
    .bind(claim)
    .bind(p.person)
    .execute(&pool)
    .await
    .expect("sign the claim");

    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let e = revoke(&s, &elevated, p.client, claim)
        .await
        .expect_err("an elevated session revokes nothing");
    let d = e.as_database_error().expect("a database error");
    assert_eq!(d.code().as_deref(), Some("42501"), "{e}");
    assert!(d.message().starts_with("SGR01"), "refused as elevated: {e}");
    assert_eq!(outcome(&pool, claim).await, (true, 0, 0), "nothing written");

    let landed = revoke(&s, &plain, p.client, claim).await;
    assert_eq!(landed.expect("CALIBRATION: unelevated"), "revoked");
    assert_eq!(outcome(&pool, claim).await, (false, 1, 1));
}
