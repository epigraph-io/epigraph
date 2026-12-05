//! Migration 387 (backlog 904b99cb, e4dda9cb): an anchored enrollment holds
//! its new credential PENDING, refuses every other credential on the same
//! enrollment, and admits the pending one only through the admit definer,
//! from the pending columns.
//!
//! * `a_pending_credential_is_set_once_and_freezes_the_enrollment`: the
//!   pending write needs a stored registration challenge and an act
//!   enrollment; a second credential, a restarted registration, a cleared
//!   anchor state are refused (ELV03); an anchor state needs a pending
//!   credential (ELV04); an enrollment is born with none of it (ELV03).
//! * `a_pending_enrollment_admits_only_its_credential_through_the_admit`:
//!   124's completion is refused on it (ELV03) whatever it names, a direct
//!   insert of another credential is refused (ELV03), the pending one is
//!   refused before an anchor ceremony (ELV04); the admit records the
//!   pending columns, consumes the enrollment, records the anchor's use and
//!   counter, and writes one `platform.passkey_anchor_confirmed` row with
//!   the evidence and the anchor state the CALLER verified against (not the
//!   stored one, which a later anchor challenge replaces); nothing is
//!   admitted twice.
//! * `the_admit_needs_a_live_anchor_whose_counter_advances`: a counter that
//!   did not advance is refused by RETURNING NULL with one committed
//!   `platform.passkey_counter_regressed` row each (nothing admitted, the
//!   credential still pending, then admitted once the counter advances);
//!   ELV04 for a revoked anchor.
//! * `the_reader_serves_a_live_pending_credential_only`: on the application
//!   role, with the anchor's counter.
//! * `the_387_definers_are_owned_and_granted`.
//! * `the_387_undo_returns_the_catalog_below_387`: the undo runbook, twice.
//!
//! Driven through the real definers (124's enrollment, 125's ticket, 130's
//! act) with synthetic credentials and evidence, as
//! `passkey_anchor_standing.rs` does: what is held here is the database's
//! half; the signatures are the API's (`epigraph-passkey` and the API's
//! `elevation_ceremony.rs`).

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

fn assert_code<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, code: &str, what: &str) {
    assert_eq!(
        r.as_ref().err().and_then(sqlstate).as_deref(),
        Some(code),
        "{what}: expected SQLSTATE {code}, got {r:?}"
    );
}

/// Run `f` as `epigraph_app` with the session GUCs stamped as given, cleared
/// afterwards.
async fn as_app<F, Fut, T>(pool: &PgPool, principal: Option<Uuid>, elv: &str, fam: &str, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    let principal = principal.map(|p| p.to_string()).unwrap_or_default();
    let (elv, fam) = (elv.to_string(), fam.to_string());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false), \
                    set_config('epigraph.elevation_id', $2, false), \
                    set_config('epigraph.family_id', $3, false), \
                    set_config('epigraph.access_recorder', 'on', false)",
        )
        .bind(&principal)
        .bind(&elv)
        .bind(&fam)
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let (mut conn, out) = f(conn).await;
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.elevation_id', '', false), \
                    set_config('epigraph.family_id', '', false), \
                    set_config('epigraph.access_recorder', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("unstamp");
        (conn, out)
    })
    .await
}

/// One statement on the UNSTAMPED application role (the enrollment page's
/// connection), binding `args` in order; rows affected.
async fn app(pool: &PgPool, sql: &str, args: Vec<Arg>) -> Result<u64, sqlx::Error> {
    let sql = sql.to_string();
    as_app(pool, None, "", "", |mut conn| async move {
        let r = bind_all(sqlx::query(&sql), args)
            .execute(&mut *conn)
            .await
            .map(|d| d.rows_affected());
        (conn, r)
    })
    .await
}

/// One statement on a MAINTENANCE session.
async fn maint(pool: &PgPool, sql: &str, args: Vec<Arg>) -> Result<u64, sqlx::Error> {
    let sql = sql.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = bind_all(sqlx::query(&sql), args)
            .execute(&mut *conn)
            .await
            .map(|d| d.rows_affected());
        (conn, r)
    })
    .await
}

#[derive(Clone)]
enum Arg {
    Id(Uuid),
    Bytes(Vec<u8>),
    Int(i64),
}

fn bind_all<'q>(
    mut q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    args: Vec<Arg>,
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for a in args {
        q = match a {
            Arg::Id(u) => q.bind(u),
            Arg::Bytes(b) => q.bind(b),
            Arg::Int(i) => q.bind(i),
        };
    }
    q
}

fn credential(n: u8) -> Vec<u8> {
    let mut id = vec![0x5A_u8; 16];
    id[0] = n;
    id
}

async fn human(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (person, _) = fixture::seed_human_operator(pool, label).await;
    let client: Uuid = sqlx::query_scalar(
        "SELECT id FROM oauth_clients WHERE agent_id = $1 AND client_type = 'human'",
    )
    .bind(person)
    .fetch_one(pool)
    .await
    .expect("the human's client");
    (person, client)
}

/// A started registration challenge on `enrollment` (the app's definer).
async fn challenged(pool: &PgPool, enrollment: Uuid) {
    app(
        pool,
        "SELECT public.epigraph_set_passkey_enrollment_challenge($1, '{\"rs\": 1}'::jsonb)",
        vec![Arg::Id(enrollment)],
    )
    .await
    .expect("the registration challenge");
}

/// Complete `enrollment` through 124's completion as credential `n`, `format`,
/// device-bound.
async fn complete(
    pool: &PgPool,
    enrollment: Uuid,
    n: u8,
    format: &str,
) -> Result<Uuid, sqlx::Error> {
    complete_as(pool, enrollment, n, format, false).await
}

/// [`complete`], with the backup-eligible flag `backup_eligible`.
async fn complete_as(
    pool: &PgPool,
    enrollment: Uuid,
    n: u8,
    format: &str,
    backup_eligible: bool,
) -> Result<Uuid, sqlx::Error> {
    let format = format.to_string();
    as_app(pool, None, "", "", |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT public.epigraph_complete_passkey_enrollment($1, $2, \
                    jsonb_build_object('cred', $3::int), \
                    '00000000-0000-0000-0000-000000000000'::uuid, $4, true, $5)",
        )
        .bind(enrollment)
        .bind(credential(n))
        .bind(i32::from(n))
        .bind(&format)
        .bind(backup_eligible)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
}

/// Hold credential `n` (`none`, backup-eligible) pending on `enrollment`.
async fn set_pending(pool: &PgPool, enrollment: Uuid, n: u8) -> Result<u64, sqlx::Error> {
    app(
        pool,
        "SELECT public.epigraph_set_passkey_enrollment_pending($1, $2, \
                jsonb_build_object('cred', $3::int), \
                '00000000-0000-0000-0000-000000000000'::uuid, 'none', true)",
        vec![
            Arg::Id(enrollment),
            Arg::Bytes(credential(n)),
            Arg::Int(i64::from(n)),
        ],
    )
    .await
}

async fn set_anchor_state(pool: &PgPool, enrollment: Uuid) -> Result<u64, sqlx::Error> {
    app(
        pool,
        "SELECT public.epigraph_set_enrollment_anchor_challenge($1, '{\"v\": 1, \"nonce\": \"n\"}'::jsonb)",
        vec![Arg::Id(enrollment)],
    )
    .await
}

async fn admit(pool: &PgPool, enrollment: Uuid, counter: i64) -> Result<Option<Uuid>, sqlx::Error> {
    admit_verified_against(pool, enrollment, counter, "n").await
}

/// The admit, by an API that verified the anchor's assertion against the
/// anchor state whose nonce is `nonce`.
async fn admit_verified_against(
    pool: &PgPool,
    enrollment: Uuid,
    counter: i64,
    nonce: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let nonce = nonce.to_string();
    as_app(pool, None, "", "", |mut conn| async move {
        let r = sqlx::query_scalar(
            "SELECT public.epigraph_admit_pending_passkey_enrollment($1, $2, \
                    '{\"v\": 1, \"challenge\": \"c\", \"response\": {}}'::jsonb, \
                    jsonb_build_object('v', 1, 'nonce', $3::text))",
        )
        .bind(enrollment)
        .bind(counter)
        .bind(nonce)
        .fetch_one(&mut *conn)
        .await;
        (conn, r)
    })
    .await
}

/// A maintenance enrollment of `person` (no act).
async fn maintenance_enrollment(pool: &PgPool, person: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let e = sqlx::query_scalar(
            "SELECT public.epigraph_create_passkey_enrollment($1, 'pending test', 'key')",
        )
        .bind(person)
        .fetch_one(&mut *conn)
        .await
        .expect("enroll");
        (conn, e)
    })
    .await
}

async fn family(pool: &PgPool, client: Uuid) -> Uuid {
    let hash: Vec<u8> = [
        Uuid::new_v4().as_bytes().to_vec(),
        Uuid::new_v4().as_bytes().to_vec(),
    ]
    .concat();
    sqlx::query_scalar(
        "INSERT INTO refresh_tokens (token_hash, client_id, scopes, expires_at) \
         VALUES ($1, $2, ARRAY['claims:read'], now() + interval '1 day') RETURNING id",
    )
    .bind(&hash)
    .bind(client)
    .fetch_one(pool)
    .await
    .expect("a refresh token")
}

/// A custodian with an attested first passkey (credential 1) and a LIVE
/// elevation session.
struct Elevated {
    person: Uuid,
    passkey: Uuid,
    family: Uuid,
    session: Uuid,
}

async fn elevated_custodian(pool: &PgPool, label: &str) -> Elevated {
    let (person, client) = human(pool, label).await;
    fixture::make_custodian(pool, person).await;
    let first = maintenance_enrollment(pool, person).await;
    challenged(pool, first).await;
    let passkey = complete(pool, first, 1, "packed")
        .await
        .expect("the first passkey");
    let family = family(pool, client).await;
    let ticket: Uuid = as_app(pool, Some(person), "", "", |mut conn| async move {
        let t: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_create_elevation_ticket($1, $2, 'connector', 'pending test', \
                                                           NULL)",
        )
        .bind(client)
        .bind(family)
        .fetch_one(&mut *conn)
        .await
        .expect("a ticket");
        sqlx::query(
            "SELECT public.epigraph_set_elevation_ticket_challenge($1, '{\"st\": 1}'::jsonb)",
        )
        .bind(t)
        .execute(&mut *conn)
        .await
        .expect("the ticket's challenge");
        (conn, t)
    })
    .await;
    let session: Uuid = as_app(pool, None, "", "", |mut conn| async move {
        let (outcome, session): (String, Option<Uuid>) = sqlx::query_as(
            "SELECT outcome, session_id FROM public.epigraph_confirm_elevation($1, $2, 0, \
                    false, '{\"ev\": 1}'::jsonb)",
        )
        .bind(ticket)
        .bind(credential(1))
        .fetch_one(&mut *conn)
        .await
        .expect("confirm the elevation");
        assert_eq!(outcome, "confirmed", "CALIBRATION: the elevation confirms");
        (conn, session.expect("a session"))
    })
    .await;
    Elevated {
        person,
        passkey,
        family,
        session,
    }
}

/// [`act_enrollment_unchallenged`], with a registration challenge stored.
async fn act_enrollment(pool: &PgPool, e: &Elevated, counter: i64) -> Uuid {
    let enrollment = act_enrollment_unchallenged(pool, e, counter).await;
    challenged(pool, enrollment).await;
    enrollment
}

/// A `passkey.register` act of `e`, confirmed by its first passkey with
/// signature counter `counter`, and the enrollment opened on it
/// (`passkey-enroll --act`).
async fn act_enrollment_unchallenged(pool: &PgPool, e: &Elevated, counter: i64) -> Uuid {
    let args = format!(
        "{{\"person\": \"{}\", \"label\": \"key 2\", \"reason\": \"a second key\"}}",
        e.person
    );
    let (elv, fam) = (e.session.to_string(), e.family.to_string());
    let act: Uuid = as_app(pool, Some(e.person), &elv, &fam, |mut conn| async move {
        let r = sqlx::query_scalar::<_, Uuid>(
            "SELECT public.epigraph_propose_admin_act('passkey.register', $1::jsonb, \
                    'pending test: why', 'jti')",
        )
        .bind(&args)
        .fetch_one(&mut *conn)
        .await
        .expect("propose");
        (conn, r)
    })
    .await;
    let outcome: String = as_app(pool, None, "", "", |mut conn| async move {
        sqlx::query("SELECT public.epigraph_set_admin_act_challenge($1, '{\"act\": 1}'::jsonb)")
            .bind(act)
            .execute(&mut *conn)
            .await
            .expect("the act's challenge");
        let o = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_confirm_admin_act($1, $2, $3, false, \
                    '{\"ev\": 1}'::jsonb)",
        )
        .bind(act)
        .bind(credential(1))
        .bind(counter)
        .fetch_one(&mut *conn)
        .await
        .expect("confirm the act");
        (conn, o)
    })
    .await;
    assert_eq!(
        outcome, "confirmed",
        "CALIBRATION: the register act confirms"
    );
    let person = e.person;
    let enrollment: Uuid = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let en = sqlx::query_scalar(
            "SELECT public.epigraph_create_passkey_enrollment($1, 'a second key', 'key 2', $2)",
        )
        .bind(person)
        .bind(act)
        .fetch_one(&mut *conn)
        .await
        .expect("the act's enrollment");
        (conn, en)
    })
    .await;
    enrollment
}

async fn passkeys_of(pool: &PgPool, person: Uuid) -> Vec<Vec<u8>> {
    sqlx::query_scalar(
        "SELECT credential_id FROM person_authenticators WHERE person_agent_id = $1 \
          ORDER BY created_at, id",
    )
    .bind(person)
    .fetch_all(pool)
    .await
    .expect("passkeys")
}

/// The pending write: once, over a stored registration challenge, on an act
/// enrollment; after it the enrollment's registration is frozen.
/// Mutations: (c)'s column freeze removed -> the second credential and the
/// restarted challenge during the anchor ceremony are stored; the `confirmed_act`
/// test removed -> the CHECK refuses instead (23514, not ELV03); the birth
/// guard's trigger dropped -> the maintenance insert with a pending
/// credential succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pending_credential_is_set_once_and_freezes_the_enrollment(pool: PgPool) {
    let e = elevated_custodian(&pool, "pending once").await;

    // Not on a maintenance enrollment (no act, no anchor).
    let (q, _) = human(&pool, "no act").await;
    let m = maintenance_enrollment(&pool, q).await;
    challenged(&pool, m).await;
    assert_code(
        &set_pending(&pool, m, 9).await,
        "ELV03",
        "a maintenance enrollment",
    );

    // Not before a registration challenge.
    let unstarted = act_enrollment_unchallenged(&pool, &e, 0).await;
    assert_code(
        &set_pending(&pool, unstarted, 8).await,
        "ELV03",
        "no registration challenge",
    );

    let en = act_enrollment(&pool, &e, 0).await;
    assert_code(
        &set_anchor_state(&pool, en).await,
        "ELV04",
        "an anchor ceremony with nothing pending",
    );
    set_pending(&pool, en, 2)
        .await
        .expect("CALIBRATION: the first credential is held pending");
    assert_code(
        &set_pending(&pool, en, 3).await,
        "ELV03",
        "a second credential",
    );
    assert_code(
        &set_pending(&pool, en, 2).await,
        "ELV03",
        "the same credential again",
    );
    assert_code(
        &app(
            &pool,
            "SELECT public.epigraph_set_passkey_enrollment_challenge($1, '{\"rs\": 2}'::jsonb)",
            vec![Arg::Id(en)],
        )
        .await,
        "ELV03",
        "a restarted registration",
    );
    set_anchor_state(&pool, en)
        .await
        .expect("CALIBRATION: the anchor ceremony starts");
    set_anchor_state(&pool, en)
        .await
        .expect("and restarts (a new nonce overwrites)");
    // Once the anchor ceremony started, only the freeze refuses these (the
    // anchor state stays set through them).
    assert_code(
        &set_pending(&pool, en, 3).await,
        "ELV03",
        "a second credential during the anchor ceremony",
    );
    assert_code(
        &app(
            &pool,
            "SELECT public.epigraph_set_passkey_enrollment_challenge($1, '{\"rs\": 3}'::jsonb)",
            vec![Arg::Id(en)],
        )
        .await,
        "ELV03",
        "a restarted registration during the anchor ceremony",
    );
    assert_code(
        &maint(
            &pool,
            "UPDATE passkey_enrollments SET anchor_challenge_state = NULL WHERE id = $1",
            vec![Arg::Id(en)],
        )
        .await,
        "ELV03",
        "a cleared anchor state",
    );
    let pending: (Vec<u8>, String) = sqlx::query_as(
        "SELECT pending_credential_id, pending_attestation_format FROM passkey_enrollments \
          WHERE id = $1",
    )
    .bind(en)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pending, (credential(2), "none".to_string()), "unchanged");

    // Born with none of it.
    assert_code(
        &maint(
            &pool,
            "INSERT INTO passkey_enrollments (person_agent_id, reason, expires_at, \
                    anchor_challenge_state) \
             VALUES ($1, 'planted', now() + interval '10 minutes', '{}'::jsonb)",
            vec![Arg::Id(q)],
        )
        .await,
        "ELV03",
        "an enrollment opened with an anchor state",
    );
}

/// Only the pending credential lands, and only through the admit.
/// Mutations: (e)'s pending refusal removed -> 124's completion records
/// exactly the pending credential without the admission; (d)'s tuple check
/// removed -> the direct insert of another credential succeeds; (d)'s
/// anchor-state check removed -> the pending one inserts before any anchor
/// ceremony; (h) recording the STORED anchor state in place of its caller's
/// -> the event's nonce is the stored `n`, not the verified one. (h) takes
/// no credential from its caller, so inserting another is not expressible.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pending_enrollment_admits_only_its_credential_through_the_admit(pool: PgPool) {
    let e = elevated_custodian(&pool, "pending admit").await;
    let en = act_enrollment(&pool, &e, 0).await;
    set_pending(&pool, en, 2).await.expect("pending");

    assert_code(
        &complete(&pool, en, 3, "none").await,
        "ELV03",
        "124's completion, another",
    );
    assert_code(
        &complete(&pool, en, 2, "none").await,
        "ELV03",
        "124's completion, the same",
    );
    let plant = |n: u8| {
        let pool = pool.clone();
        async move {
            maint(
                &pool,
                "INSERT INTO person_authenticators (person_agent_id, credential_id, passkey, \
                        aaguid, attestation_format, user_verified, backup_eligible, \
                        enrollment_id) \
                 VALUES ($1, $2, jsonb_build_object('cred', $3::int), \
                         '00000000-0000-0000-0000-000000000000'::uuid, 'none', true, true, $4)",
                vec![
                    Arg::Id(e.person),
                    Arg::Bytes(credential(n)),
                    Arg::Int(i64::from(n)),
                    Arg::Id(en),
                ],
            )
            .await
        }
    };
    assert_code(
        &plant(3).await,
        "ELV03",
        "a direct insert of another credential",
    );
    assert_code(
        &plant(2).await,
        "ELV04",
        "the pending one before an anchor ceremony",
    );
    assert_code(
        &admit(&pool, en, 0).await,
        "ELV04",
        "an admit before an anchor ceremony",
    );
    assert_eq!(passkeys_of(&pool, e.person).await, vec![credential(1)]);

    set_anchor_state(&pool, en)
        .await
        .expect("the anchor ceremony");
    // The pending tuple exactly, after the anchor ceremony started: (d)
    // admits that shape, so only (e) refuses it. The admission is the one
    // way in.
    assert_code(
        &complete_as(&pool, en, 2, "none", true).await,
        "ELV03",
        "124's completion of exactly the pending credential",
    );
    // The API verified the anchor's assertion against nonce `verified`; a
    // new anchor challenge has since replaced the stored state (nonce `n`).
    let admitted = admit_verified_against(&pool, en, 0, "verified")
        .await
        .expect("the admit")
        .expect("CALIBRATION: the pending credential is admitted");
    let row: (Vec<u8>, String, bool, Option<Uuid>, Option<String>) = sqlx::query_as(
        "SELECT k.credential_id, k.attestation_format, k.backup_eligible, \
                k.anchor_authenticator_id, k.label \
           FROM person_authenticators k WHERE k.id = $1",
    )
    .bind(admitted)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            credential(2),
            "none".to_string(),
            true,
            Some(e.passkey),
            Some("key 2".to_string())
        ),
        "the pending columns, its anchor recorded (285), the enrollment's label"
    );
    let consumed: Option<Uuid> =
        sqlx::query_scalar("SELECT authenticator_id FROM passkey_enrollments WHERE id = $1")
            .bind(en)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(consumed, Some(admitted), "consumed by it");
    let anchor_used: bool = sqlx::query_scalar(
        "SELECT last_used_at IS NOT NULL FROM person_authenticators WHERE id = $1",
    )
    .bind(e.passkey)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(anchor_used, "the anchor's use is recorded");
    let events: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'platform.passkey_anchor_confirmed' AND details->>'enrollment_id' = $1",
    )
    .bind(en.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["authenticator_id"], admitted.to_string());
    assert_eq!(events[0]["anchor_authenticator_id"], e.passkey.to_string());
    assert_eq!(events[0]["credential_id"], hex(&credential(2)));
    assert_eq!(
        events[0]["evidence"]["challenge"], "c",
        "the evidence is kept"
    );
    assert_eq!(
        events[0]["anchor_challenge_state"]["nonce"], "verified",
        "the nonce the assertion was verified against, not the stored one: {:?}",
        events[0]
    );

    assert_code(&admit(&pool, en, 0).await, "ELV04", "admitted once");
    assert_eq!(
        passkeys_of(&pool, e.person).await,
        vec![credential(1), credential(2)]
    );
}

/// The admit refuses a counter that did not advance past the anchor's
/// stored one, and AUDITS it: it returns NULL (a RAISE would roll the audit
/// row back) with one `platform.passkey_counter_regressed` row per refusal,
/// committed, the anchor's counter unchanged and the credential still
/// pending (CALIBRATION: admitted once the counter advances). It refuses a
/// revoked anchor (ELV04).
/// Mutations: the counter test removed -> the replayed counter is admitted;
/// the refusal RAISED (as before) -> an error and no audit row;
/// the revoked test removed -> 200's act-confirmer guard still refuses it,
/// but as its own ELV04 (same code: the message differs; the revoke
/// assertion holds either way, so this half pins the outcome, not the line).
#[sqlx::test(migrations = "../../migrations")]
async fn the_admit_needs_a_live_anchor_whose_counter_advances(pool: PgPool) {
    let e = elevated_custodian(&pool, "pending counter").await;
    let en = act_enrollment(&pool, &e, 5).await;
    set_pending(&pool, en, 2).await.expect("pending");
    set_anchor_state(&pool, en)
        .await
        .expect("the anchor ceremony");
    assert_eq!(
        admit(&pool, en, 5).await.expect("refused, not raised"),
        None,
        "a counter that did not advance"
    );
    assert_eq!(
        admit(&pool, en, 0).await.expect("refused, not raised"),
        None,
        "a counter of 0 over a stored 5"
    );
    let count: i64 =
        sqlx::query_scalar("SELECT sign_count FROM person_authenticators WHERE id = $1")
            .bind(e.passkey)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 5, "nothing changed");
    assert_eq!(passkeys_of(&pool, e.person).await, vec![credential(1)]);
    let audited: Vec<(Uuid, bool, serde_json::Value)> = sqlx::query_as(
        "SELECT agent_id, success, details FROM security_events \
          WHERE event_type = 'platform.passkey_counter_regressed' \
            AND details->>'enrollment_id' = $1 \
          ORDER BY (details->>'asserted_counter')::bigint DESC",
    )
    .bind(en.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audited.len(),
        2,
        "one committed audit row per refusal: {audited:?}"
    );
    let (agent, success, details) = &audited[0];
    assert_eq!((*agent, *success), (e.person, false));
    assert_eq!(details["authenticator_id"], e.passkey.to_string());
    assert_eq!(details["stored_counter"], 5);
    assert_eq!(details["asserted_counter"], 5);
    let still_pending: bool = sqlx::query_scalar(
        "SELECT pending_at IS NOT NULL AND consumed_at IS NULL \
           FROM passkey_enrollments WHERE id = $1",
    )
    .bind(en)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(still_pending, "the credential stays pending");
    admit(&pool, en, 6)
        .await
        .expect("the admit")
        .expect("CALIBRATION: an advancing counter admits it");

    let en2 = act_enrollment(&pool, &e, 7).await;
    set_pending(&pool, en2, 3).await.expect("pending");
    set_anchor_state(&pool, en2)
        .await
        .expect("the anchor ceremony");
    maint(
        &pool,
        "SELECT public.epigraph_revoke_passkey($1, 'lost')",
        vec![Arg::Id(e.passkey)],
    )
    .await
    .expect("revoke the anchor");
    assert_code(&admit(&pool, en2, 8).await, "ELV04", "a revoked anchor");
    assert_eq!(
        passkeys_of(&pool, e.person).await,
        vec![credential(1), credential(2)]
    );
}

/// `(credential_id, attestation_format, anchor_challenge_state,
/// anchor_sign_count)` of the reader's row.
type PendingRow = (Vec<u8>, String, Option<serde_json::Value>, Option<i64>);

/// The reader answers the application role one row while the enrollment is
/// live and holds a pending credential, with the anchor's counter; none
/// before, and none once consumed.
/// Mutation: the reader's `pending_at IS NOT NULL` removed -> a row of NULLs
/// before the pending write (decode error / Some).
#[sqlx::test(migrations = "../../migrations")]
async fn the_reader_serves_a_live_pending_credential_only(pool: PgPool) {
    let e = elevated_custodian(&pool, "pending reader").await;
    let en = act_enrollment(&pool, &e, 4).await;
    let read = |en: Uuid| {
        let pool = pool.clone();
        async move {
            as_app(&pool, None, "", "", |mut conn| async move {
                let r: Option<PendingRow> = sqlx::query_as(
                    "SELECT credential_id, attestation_format, anchor_challenge_state, \
                                anchor_sign_count FROM public.epigraph_enrollment_pending($1)",
                )
                .bind(en)
                .fetch_optional(&mut *conn)
                .await
                .expect("the reader");
                (conn, r)
            })
            .await
        }
    };
    assert_eq!(read(en).await, None, "nothing pending");
    set_pending(&pool, en, 2).await.expect("pending");
    assert_eq!(
        read(en).await,
        Some((credential(2), "none".to_string(), None, Some(4)))
    );
    set_anchor_state(&pool, en).await.unwrap();
    admit(&pool, en, 5)
        .await
        .expect("the admit")
        .expect("admitted");
    assert_eq!(read(en).await, None, "consumed");
    assert_eq!(read(Uuid::new_v4()).await, None, "unknown");
}

/// Every 387 function is a SECURITY DEFINER owned by `epigraph_maintenance`
/// with PUBLIC's EXECUTE revoked; the reader and the three writers are
/// granted to `epigraph_app`, the trigger functions are not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_387_definers_are_owned_and_granted(pool: PgPool) {
    for (signature, app_may) in [
        ("public.epigraph_enrollment_pending(uuid)", true),
        (
            "public.epigraph_set_passkey_enrollment_pending(uuid, bytea, jsonb, uuid, text, boolean)",
            true,
        ),
        ("public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb)", true),
        (
            "public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, jsonb, jsonb)",
            true,
        ),
        ("public.epigraph_passkey_enrollments_guard_insert_pending()", false),
        ("public.epigraph_person_authenticators_guard_insert_pending()", false),
    ] {
        let (definer, owner, app, public): (bool, String, bool, bool) = sqlx::query_as(
            "SELECT p.prosecdef, p.proowner::regrole::text, \
                    has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                    COALESCE(p.proacl::text, '') ~ '(^|[{,])=X' \
               FROM pg_proc p WHERE p.oid = $1::text::regprocedure",
        )
        .bind(signature)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("{signature}: {e}"));
        assert!(definer, "{signature} is a SECURITY DEFINER");
        assert_eq!(owner, "epigraph_maintenance", "{signature}");
        assert_eq!(app, app_may, "{signature}: epigraph_app EXECUTE");
        assert!(!public, "{signature}: PUBLIC may not call it");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `public` catalog by name (`passkey_anchor_standing.rs`' probe), plus
/// `passkey_enrollments`' columns.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname || ' ' || t.tgenabled::text \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col passkey_enrollments.' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.passkey_enrollments'::regclass \
            AND a.attnum > 0 AND NOT a.attisdropped",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// `docs/runbooks/387-undo.sql`, run twice, returns the `public` catalog
/// (relations, functions by definition, owner and ACL, triggers, constraints,
/// and `passkey_enrollments`' columns) to exactly the one below 387, 124's
/// two re-stated bodies included.
#[sqlx::test(migrations = false)]
async fn the_387_undo_returns_the_catalog_below_387(pool: PgPool) {
    migrate(&pool, &up_to(386)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(387)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    for name in [
        "col passkey_enrollments.pending_credential_id",
        "col passkey_enrollments.anchor_challenge_state",
        "con passkey_enrollments.passkey_enrollments_pending_shape",
        "fn epigraph_passkey_enrollments_guard_update(",
        "fn epigraph_complete_passkey_enrollment(",
        "fn epigraph_admit_pending_passkey_enrollment(",
        "trg person_authenticators.person_authenticators_guard_insert_pending",
        "trg passkey_enrollments.passkey_enrollments_guard_insert_pending",
    ] {
        assert!(
            added.iter().any(|e| e.starts_with(name)),
            "CALIBRATION: 387 adds or re-states {name}: {added:?}"
        );
    }
    let undo = repo_file("docs/runbooks/387-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 387"
        );
    }
}
