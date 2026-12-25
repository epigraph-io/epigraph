//! What migration 126's elevated arms DO (elevation plan EL-7): an elevated
//! session reads another person's private rows in every armed class and
//! writes nothing, while the same principal unelevated reads none of them and
//! writes as before. `elevation_arms_census.rs` pins which policies exist;
//! this file pins what they admit and refuse.
//!
//! THE WORLD. P is a custodian (a registered human holding an `elevates`
//! role, with a passkey and a refresh family) with a confirmed session seeded
//! through migration 125's definers. B is another person with its own
//! personal group and B-private rows: a claim, its evidence and reasoning
//! trace (T-OWN, T-DER via 070's inheritance), an edge between two B-private
//! claims (T-EDGE), a recall event (T-OWN-PRIV), its group and membership
//! (T-GROUP) and a security event (T-AUDIT).
//!
//! EVERY READ AND WRITE runs as `epigraph_app` on a SESSION-MODE (autocommit)
//! connection from `ScopedPool::acquire_as`, stamped from the viewer: the
//! path EL-6 left to these policies (its Rust refusal covers `begin_as`, and
//! transaction-mode elevated reads are `BEGIN READ ONLY`). Each connection
//! asserts its own state first (`current_user`, `epigraph_is_elevated()`), and
//! every refused write is paired with the identical write succeeding for the
//! same principal unelevated, so no refusal passes because the write was
//! malformed.
//!
//! Each test names the mutation it was run against ("Verified to fail").

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{ScopedPool, ScopedPoolOptions, SessionGucMode, Viewer};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

// =====================================================================
// fixtures (the minimal subset of elevated_viewer.rs's)
// =====================================================================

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
    group: Uuid,
    client: Uuid,
    cred: Vec<u8>,
    family: Uuid,
}

async fn holder(pool: &PgPool, label: &str, n: u8) -> Holder {
    let (person, group) = fixture::seed_human_operator(pool, label).await;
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
            "SELECT public.epigraph_create_passkey_enrollment($1, 'elevated arms test', 'key')",
        )
        .bind(person)
        .fetch_one(&mut *conn)
        .await
        .expect("enroll");
        (conn, e)
    })
    .await;
    let mut cred = vec![0xA5_u8; 16];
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
        group,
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
                    'elevated arms test', sha256('an elevated arms secret'::bytea))",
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

/// Declares the per-access recorder (`epigraph_db::ACCESS_RECORDER_GUC`),
/// standing in, with [`holder`]'s open gate, for a build that records elevated
/// accesses (review cp3: COR-1).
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

/// P elevated (a live session on its family) and P unelevated (no claim),
/// both RESOLVED on an application-role pool (`session_user` = `epigraph_app`):
/// 125 answers "not live" to the superuser login of [`scoped`].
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
/// its state asserted: the application role, elevated exactly as `v` is.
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

/// B's private rows, one or more per class: `(table, id column, id)`.
async fn seed_b_world(pool: &PgPool, b: Uuid, b_group: Uuid) -> Vec<(&'static str, String, Uuid)> {
    let claim = fixture::seed_group_claim(pool, b, b_group, "B's private claim").await;
    let other = fixture::seed_group_claim(pool, b, b_group, "B's other private claim").await;
    let evidence = fixture::seed_evidence(pool, claim, "observation").await;
    let trace = fixture::seed_reasoning_trace(pool, claim, "deductive").await;
    let edge = fixture::seed_edge(pool, claim, other).await;
    let recall: Uuid = sqlx::query_scalar(
        "INSERT INTO recall_events (agent_id, tool, query_text, params, returned_claim_ids, \
                                    owner_group_id, visibility) \
         VALUES ($1, 'recall', 'B private query', '{}'::jsonb, ARRAY[]::uuid[], $2, 'group') \
         RETURNING id",
    )
    .bind(b)
    .bind(b_group)
    .fetch_one(pool)
    .await
    .expect("B's recall event");
    let event: Uuid = sqlx::query_scalar(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('test.elevated_arms', $1, true, '{}'::jsonb) RETURNING id",
    )
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("B's security event");
    vec![
        ("claims", "id".into(), claim),
        ("evidence", "id".into(), evidence),
        ("reasoning_traces", "id".into(), trace),
        ("edges", "id".into(), edge),
        ("recall_events", "id".into(), recall),
        ("groups", "id".into(), b_group),
        ("group_memberships", "agent_id".into(), b),
        ("security_events", "id".into(), event),
    ]
}

async fn count_row(conn: &mut sqlx::PgConnection, table: &str, col: &str, id: Uuid) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM public.{table} WHERE {col} = $1"
    ))
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("read {table}: {e}"))
}

// =====================================================================
// Reads
// =====================================================================

/// P elevated reads B's private row in every class (T-OWN, T-DER, T-EDGE,
/// T-OWN-PRIV, T-GROUP, T-AUDIT); P unelevated reads none of them, except
/// B's security event, which 083's standing instance-admin arm still shows a
/// custodian until the admin-scope arming switch (plan EL-10).
///
/// Verified to fail with 126's `evidence_elevated_read` USING (false) (the
/// evidence row is not read elevated) and with `claims_elevated_read` USING
/// (true) (P unelevated reads B's claim).
#[sqlx::test(migrations = "../../migrations")]
async fn an_elevated_session_reads_a_foreign_private_row_in_every_class(pool: PgPool) {
    let p = holder(&pool, "arms-read-p", 11).await;
    let (b, b_group) = fixture::seed_agent_with_group(&pool, "arms-read-b").await;
    let rows = seed_b_world(&pool, b, b_group).await;
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &plain).await;
    let mut unelevated = Vec::new();
    for (t, col, id) in &rows {
        unelevated.push((*t, count_row(&mut conn, t, col, *id).await));
    }
    release(conn).await;

    let mut conn = app_conn(&s, &elevated).await;
    let mut seen = Vec::new();
    for (t, col, id) in &rows {
        seen.push((*t, count_row(&mut conn, t, col, *id).await));
    }
    release(conn).await;

    for (t, n) in &unelevated {
        // `security_events` keeps 083's STANDING read arm for an instance
        // admin, which 123 answers from the custodian role P holds: P reads
        // B's security event unelevated while the admin-scope switch is
        // UNARMED (this test's state). Armed, 129 turns that arm into an
        // elevated one: `arming_turns_the_standing_admin_read_arms_into_elevated_ones`.
        let want = i64::from(*t == "security_events");
        assert_eq!(
            *n, want,
            "P unelevated reads {want} B-private row(s) of {t}"
        );
    }
    for (t, n) in &seen {
        assert!(*n >= 1, "P elevated reads B's private row of {t}");
    }
}

/// The arm admits EVERY row of EVERY table that carries one: on an elevated
/// application connection each armed table counts exactly what the
/// unfiltered harness counts. Non-vacuous where the B world put a private
/// row (the unelevated count is lower there).
///
/// Verified to fail with 126's `reasoning_traces_elevated_read` dropped (the
/// elevated count of reasoning_traces falls short).
#[sqlx::test(migrations = "../../migrations")]
async fn the_elevated_read_arm_admits_every_row_of_every_armed_table(pool: PgPool) {
    let p = holder(&pool, "arms-all-p", 12).await;
    let (b, b_group) = fixture::seed_agent_with_group(&pool, "arms-all-b").await;
    seed_b_world(&pool, b, b_group).await;
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let armed: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
            AND p.polname = c.relname || '_elevated_read' ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("armed tables");
    // 25: 126's arms less the two on harvester tables (`harvester_claim_provenance`,
    // `harvester_fragments`) that migration 354 drops with their tables.
    assert!(
        armed.len() >= 25,
        "CALIBRATION: 126's arms ({})",
        armed.len()
    );

    let mut total = Vec::new();
    for t in &armed {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM public.{t}"))
            .fetch_one(&pool)
            .await
            .expect("harness count");
        total.push(n);
    }
    let mut conn = app_conn(&s, &elevated).await;
    let mut as_elevated = Vec::new();
    for t in &armed {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM public.{t}"))
            .fetch_one(&mut *conn)
            .await
            .expect("elevated count");
        as_elevated.push(n);
    }
    release(conn).await;
    let mut conn = app_conn(&s, &plain).await;
    let mut as_plain = Vec::new();
    for t in &armed {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM public.{t}"))
            .fetch_one(&mut *conn)
            .await
            .expect("unelevated count");
        as_plain.push(n);
    }
    release(conn).await;

    let mut narrowed = 0;
    for (i, t) in armed.iter().enumerate() {
        assert_eq!(
            as_elevated[i], total[i],
            "{t}: an elevated session reads every row ({} of {})",
            as_elevated[i], total[i]
        );
        if as_plain[i] < total[i] {
            narrowed += 1;
        }
    }
    assert!(
        narrowed >= 7,
        "CALIBRATION: the unelevated session is narrowed on the seeded tables ({narrowed})"
    );
}

// =====================================================================
// Writes
// =====================================================================

/// The SQLSTATE a statement failed with, or the rows it affected.
async fn outcome(
    conn: &mut sqlx::PgConnection,
    sql: &str,
    p: Uuid,
    g: Uuid,
) -> Result<u64, String> {
    sqlx::query(sql)
        .bind(p)
        .bind(g)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| {
            e.as_database_error()
                .and_then(|d| d.code())
                .map_or_else(|| e.to_string(), |c| c.to_string())
        })
}

/// Writes in each refused class, as `(what, SQL)` over `$1` = P, `$2` = P's
/// personal group. Each is a write P's own scoped viewer may make.
const WRITES: &[(&str, &str)] = &[
    (
        "INSERT claims (T-OWN)",
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ('P writes', sha256(gen_random_uuid()::text::bytea), 0.5, $1, true, 'group', $2)",
    ),
    (
        "UPDATE claims (T-OWN)",
        "UPDATE claims SET truth_value = 0.6 WHERE agent_id = $1 AND owner_group_id = $2 \
           AND content = 'P own claim'",
    ),
    (
        "DELETE claims (T-OWN)",
        "DELETE FROM claims WHERE agent_id = $1 AND owner_group_id = $2 \
           AND content = 'P claim to delete'",
    ),
    (
        "INSERT recall_events (T-OWN-PRIV)",
        "INSERT INTO recall_events (agent_id, tool, query_text, params, returned_claim_ids, \
                                    owner_group_id, visibility) \
         VALUES ($1, 'recall', 'P query', '{}'::jsonb, ARRAY[]::uuid[], $2, 'group')",
    ),
    (
        "UPDATE agents (T-AGENT)",
        "UPDATE agents SET display_name = 'P renamed' WHERE id = $1 AND $2 IS NOT NULL",
    ),
    (
        "UPDATE group_memberships (T-GROUP)",
        "UPDATE group_memberships SET epoch = epoch WHERE agent_id = $1 AND group_id = $2",
    ),
    (
        "INSERT communities (T-DROP)",
        "INSERT INTO communities (name, owner_group_id, visibility) \
         VALUES ('P community ' || $1::text, $2, 'group')",
    ),
];

/// On a session-mode (autocommit) application connection, an elevated
/// session's INSERT fails its WITH CHECK (42501), and its UPDATE and DELETE
/// see no row (0 affected), in every refused class, while the same principal
/// unelevated makes each write. The T-AUDIT trail stays writable elevated.
/// After the session ENDS, the same connection (still carrying the ended
/// session's id) writes again: the database, not the stamp, decides.
///
/// Verified to fail with each of 126's `claims_elevated_no_insert`,
/// `claims_elevated_no_delete`, `recall_events_elevated_no_insert`,
/// `agents_elevated_no_update`, `group_memberships_elevated_no_update` and
/// `communities_elevated_no_insert` dropped (that write is accepted
/// elevated), and with `security_events` given an insert refusal (the audit
/// append is refused).
#[sqlx::test(migrations = "../../migrations")]
async fn an_elevated_session_writes_nothing_until_it_ends(pool: PgPool) {
    let p = holder(&pool, "arms-write-p", 13).await;
    fixture::seed_group_claim(&pool, p.person, p.group, "P own claim").await;
    fixture::seed_group_claim(&pool, p.person, p.group, "P claim to delete").await;
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    // Elevated: every write refused.
    let mut conn = app_conn(&s, &elevated).await;
    let mut refused = Vec::new();
    for (what, sql) in WRITES {
        refused.push((*what, outcome(&mut conn, sql, p.person, p.group).await));
    }
    let audit = outcome(
        &mut conn,
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('test.elevated_audit', $1, true, jsonb_build_object('g', $2::text))",
        p.person,
        p.group,
    )
    .await;
    release(conn).await;
    for (what, got) in &refused {
        if what.starts_with("INSERT") {
            assert_eq!(
                got.as_ref().err().map(String::as_str),
                Some("42501"),
                "{what}: an elevated INSERT fails its WITH CHECK, got {got:?}"
            );
        } else {
            assert_eq!(got, &Ok(0), "{what}: an elevated UPDATE/DELETE sees no row");
        }
    }
    assert_eq!(audit, Ok(1), "the audit trail stays writable elevated");

    // Unelevated, the same principal: every write lands (the calibration).
    let mut conn = app_conn(&s, &plain).await;
    for (what, sql) in WRITES {
        let got = outcome(&mut conn, sql, p.person, p.group).await;
        assert!(
            matches!(got, Ok(n) if n >= 1),
            "CALIBRATION: P unelevated makes the write {what}: {got:?}"
        );
    }
    release(conn).await;

    // The session ends; the elevated stamp no longer elevates anything.
    let ended: bool = as_app(&pool, Some(p.person), |mut conn| async move {
        let e = sqlx::query_scalar("SELECT public.epigraph_end_elevation($1, 'ended')")
            .bind(live)
            .fetch_one(&mut *conn)
            .await
            .expect("end");
        (conn, e)
    })
    .await;
    assert!(ended, "CALIBRATION: the session ended");
    let mut conn = s.acquire_as(&elevated).await.expect("acquire_as");
    conn.execute("SET SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("as epigraph_app");
    let (stamped, is_elevated): (String, bool) = sqlx::query_as(
        "SELECT current_setting('epigraph.elevation_id', true), public.epigraph_is_elevated()",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("state");
    assert_eq!(
        stamped,
        live.to_string(),
        "the ended session is still stamped"
    );
    assert!(!is_elevated, "an ended session elevates nothing");
    let got = outcome(&mut conn, WRITES[0].1, p.person, p.group).await;
    release(conn).await;
    assert_eq!(got, Ok(1), "P writes again once the session has ended");
}

/// Migration 168 section 7 (ruling R-3): the claim owner's
/// challenge-resolution definer is owned by the maintenance role, which 126's
/// `challenges_elevated_no_update` (a policy on `epigraph_app`) does not name,
/// so it refuses an ELEVATED session itself (CR05, 42501): an elevated
/// session writes no challenge by this path either. The same principal
/// unelevated sets the status (the calibration: the refusal is the elevation,
/// not a malformed call).
///
/// Verified to fail with the definer's `epigraph_is_elevated()` refusal
/// removed (the elevated call lands).
#[sqlx::test(migrations = "../../migrations")]
async fn an_elevated_claim_owner_sets_no_challenge_status(pool: PgPool) {
    let p = holder(&pool, "arms-resolve-p", 14).await;
    let (outsider, outsider_group) =
        fixture::seed_agent_with_group(&pool, "arms-resolve-outsider").await;
    let claim = Uuid::new_v4();
    let hash: Vec<u8> = claim.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'P public claim', $2, 0.5, $3, true, 'public', $4)",
    )
    .bind(claim)
    .bind(&hash)
    .bind(p.person)
    .bind(p.group)
    .execute(&pool)
    .await
    .expect("P's public claim");
    // The real attach path: the outsider's own stamped application session
    // (ScopedPool::acquire_as + epigraph_app), so 168's attach rule makes the
    // row the outsider's, exactly as a production challenge lands.
    let s = scoped(&pool).await;
    let outsider_viewer = Viewer::resolve(&pool, outsider)
        .await
        .expect("resolve the outsider");
    let mut conn = app_conn(&s, &outsider_viewer).await;
    let theirs = epigraph_db::ChallengeRepository::create(
        &mut *conn,
        claim,
        Some(outsider),
        "factual_error",
        "an outsider objects",
    )
    .await;
    release(conn).await;
    let theirs = theirs.expect("the outsider's challenge lands");
    let (owner, owned): (Uuid, bool) =
        sqlx::query_as("SELECT owner_group_id, writer_owned FROM challenges WHERE id = $1")
            .bind(theirs)
            .fetch_one(&pool)
            .await
            .expect("read the challenge's tenancy");
    assert_eq!(
        (owner, owned),
        (outsider_group, true),
        "CALIBRATION: 168's attach rule made the row the outsider's"
    );
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &elevated).await;
    let refused = epigraph_db::ChallengeRepository::resolve_as_claim_owner(
        &mut *conn, theirs, "accepted", None,
    )
    .await;
    release(conn).await;
    let e = refused.expect_err("an elevated session sets no challenge status");
    assert_eq!(
        e.unclassified_database_error()
            .and_then(|d| d.code())
            .as_deref(),
        Some("42501"),
        "refused as elevated: {e}"
    );
    let state: String = sqlx::query_scalar("SELECT state::text FROM challenges WHERE id = $1")
        .bind(theirs)
        .fetch_one(&pool)
        .await
        .expect("state");
    assert_eq!(state, "pending", "nothing was written elevated");

    let mut conn = app_conn(&s, &plain).await;
    let landed = epigraph_db::ChallengeRepository::resolve_as_claim_owner(
        &mut *conn, theirs, "accepted", None,
    )
    .await;
    release(conn).await;
    landed.expect("CALIBRATION: P unelevated sets the status");
    let (state, by): (String, Option<Uuid>) =
        sqlx::query_as("SELECT state::text, resolved_by FROM challenges WHERE id = $1")
            .bind(theirs)
            .fetch_one(&pool)
            .await
            .expect("resolution");
    assert_eq!((state.as_str(), by), ("accepted", Some(p.person)));
}

/// Migration 181 (ruling R-56): the re-key mark definer
/// `epigraph_mark_group_reseal_required` is owned by the maintenance role, so
/// 126's `groups_elevated_no_update` (a policy on `epigraph_app`) is not
/// applied inside its frame, and before 181 that policy is what refused an
/// elevated session's direct `UPDATE groups SET reseal_required_at`. The
/// definer therefore refuses an ELEVATED session itself (`GRA03`, 42501),
/// as 168's challenge definer does (CR05): an elevated session writes no
/// re-key obligation by this path either. The same principal unelevated, an
/// admin of the group, marks it (the calibration: the refusal is the
/// elevation, not a malformed call).
///
/// Verified to fail with the definer's `epigraph_is_elevated()` refusal
/// removed (the elevated call lands).
#[sqlx::test(migrations = "../../migrations")]
async fn an_elevated_group_admin_marks_no_rekey_obligation(pool: PgPool) {
    let p = holder(&pool, "arms-reseal-p", 15).await;
    let group = Uuid::new_v4();
    let key: Vec<u8> = group.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'P team', 'did:key:arms-reseal-' || $1::text, $2, 'team', $3)",
    )
    .bind(group)
    .bind(&key)
    .bind(p.person)
    .execute(&pool)
    .await
    .expect("P's team group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(p.person)
    .execute(&pool)
    .await
    .expect("P administers it");
    let row = |pool: PgPool| async move {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT to_jsonb(g) FROM groups g WHERE g.id = $1",
        )
        .bind(group)
        .fetch_one(&pool)
        .await
        .expect("group row")
    };
    let before = row(pool.clone()).await;
    assert!(before["reseal_required_at"].is_null(), "fixture: unmarked");

    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;
    const MARK: &str = "SELECT public.epigraph_mark_group_reseal_required($1)";

    let mut conn = app_conn(&s, &elevated).await;
    let refused = sqlx::query(MARK).bind(group).execute(&mut *conn).await;
    release(conn).await;
    let e = refused.expect_err("an elevated session marks no re-key obligation");
    let db = e.as_database_error().expect("a database error");
    assert_eq!(db.code().as_deref(), Some("42501"), "{db}");
    assert!(db.message().starts_with("GRA03:"), "{}", db.message());
    assert_eq!(
        row(pool.clone()).await,
        before,
        "nothing was written elevated"
    );

    let mut conn = app_conn(&s, &plain).await;
    let landed = sqlx::query(MARK).bind(group).execute(&mut *conn).await;
    release(conn).await;
    landed.expect("CALIBRATION: P unelevated, a live admin, marks the group");
    assert!(row(pool.clone()).await["reseal_required_at"].is_string());
}

/// Migration 191's retire of a live operator link is maintenance-only, so an
/// ELEVATED session (always an application-role session: 125 answers "not
/// live" to a maintenance or superuser login) cannot reach it. On today's
/// grants the EXECUTE ACL refuses it first. So that the definer's OWN arms are
/// pinned too, the test then grants EXECUTE to the application role (the
/// "later grant" 191's header guards against): the ELEVATED call is refused
/// by the elevation arm (`OLR02:`, 42501, the GRA03 pattern) and the SAME
/// principal unelevated by the maintenance-only arm (`OLR01:`); after each
/// the link stays live with its writer row. The same call on a maintenance
/// session retires it (the calibration: the refusal is the session, not a
/// malformed call).
///
/// Verified to fail: 191's `epigraph_is_elevated()` refusal removed -> the
/// elevated call is refused with `OLR01:` instead of `OLR02:`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_elevated_session_retires_no_operator_link(pool: PgPool) {
    let p = holder(&pool, "arms-retire-p", 16).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "arms-retire-agent").await;
    let mut raw = pool.acquire().await.expect("acquire");
    let link = epigraph_db::AgentRepository::link_operator(&mut raw, agent, p.person)
        .await
        .expect("a live link to P");
    drop(raw);
    let state = |pool: PgPool| async move {
        sqlx::query_as::<_, (bool, i64)>(
            "SELECT (SELECT retired FROM operator_links WHERE agent_id = $1), \
                    (SELECT count(*) FROM group_memberships \
                      WHERE agent_id = $1 AND group_id = $2 AND revoked_at IS NULL)",
        )
        .bind(agent)
        .bind(link.operator_group_id)
        .fetch_one(&pool)
        .await
        .expect("link state")
    };
    assert_eq!(
        state(pool.clone()).await,
        (false, 1),
        "PREMISE: live, with its row"
    );
    const RETIRE: &str =
        "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'elevated', true)";

    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;
    async fn call(s: &ScopedPool, v: &Viewer, agent: Uuid) -> (Option<String>, String) {
        let mut conn = app_conn(s, v).await;
        let r = sqlx::query_scalar::<_, String>(RETIRE)
            .bind(agent)
            .fetch_one(&mut *conn)
            .await;
        release(conn).await;
        let e = r.expect_err("an application-role session retires no link");
        let db = e.as_database_error().expect("a database error");
        (db.code().map(|c| c.to_string()), db.message().to_string())
    }

    // Today's grants: the ACL refuses before the body runs.
    let (code, msg) = call(&s, &elevated, agent).await;
    assert_eq!(code.as_deref(), Some("42501"), "{msg}");
    assert!(msg.contains("permission denied for function"), "{msg}");
    assert_eq!(state(pool.clone()).await, (false, 1), "nothing was written");

    // A later grant to the application role still meets the definer's arms.
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION \
         public.epigraph_retire_operator_link(uuid, text, boolean) TO epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("grant EXECUTE to the application role");
    let (code, msg) = call(&s, &elevated, agent).await;
    assert_eq!(code.as_deref(), Some("42501"), "{msg}");
    assert!(
        msg.starts_with("OLR02:"),
        "the elevation arm refused: {msg}"
    );
    assert_eq!(state(pool.clone()).await, (false, 1), "nothing was written");
    let (code, msg) = call(&s, &plain, agent).await;
    assert_eq!(code.as_deref(), Some("42501"), "{msg}");
    assert!(
        msg.starts_with("OLR01:"),
        "the maintenance arm refused: {msg}"
    );
    assert_eq!(state(pool.clone()).await, (false, 1), "nothing was written");

    let outcome = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let o = sqlx::query_scalar::<_, String>(RETIRE)
            .bind(agent)
            .fetch_one(&mut *conn)
            .await
            .expect("CALIBRATION: a maintenance session retires it");
        (conn, o)
    })
    .await;
    assert_eq!(outcome, "retired");
    assert_eq!(state(pool.clone()).await, (true, 0));
}

// =====================================================================
// The standing admin read arms follow the admin-scope switch (migration 129)
// =====================================================================

/// Arm (`true`) or disarm the admin-scope switch (128) as the maintenance role.
async fn set_switch(pool: &PgPool, armed: bool) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT changed FROM public.epigraph_set_admin_scope_enforcement($1, $2)")
            .bind(armed)
            .bind("elevated arms test")
            .execute(&mut *conn)
            .await
            .expect("set the admin-scope switch");
        (conn, ())
    })
    .await;
}

/// What `conn` reads of the four standing-arm tables: B's security event, the
/// plan on the group P administers, its item and its entity audit row, and
/// the plan on a group P does NOT administer.
async fn standing_reads(
    conn: &mut sqlx::PgConnection,
    event: Uuid,
    plan: Uuid,
    audit: i64,
    foreign_plan: Uuid,
) -> [i64; 5] {
    let mut out = [0_i64; 5];
    out[0] = sqlx::query_scalar("SELECT count(*) FROM public.security_events WHERE id = $1")
        .bind(event)
        .fetch_one(&mut *conn)
        .await
        .expect("read security_events");
    out[1] = sqlx::query_scalar("SELECT count(*) FROM public.privatization_plans WHERE id = $1")
        .bind(plan)
        .fetch_one(&mut *conn)
        .await
        .expect("read privatization_plans");
    out[2] = sqlx::query_scalar(
        "SELECT count(*) FROM public.privatization_plan_items WHERE plan_id = $1",
    )
    .bind(plan)
    .fetch_one(&mut *conn)
    .await
    .expect("read privatization_plan_items");
    out[3] = sqlx::query_scalar("SELECT count(*) FROM public.privatization_audit WHERE id = $1")
        .bind(audit)
        .fetch_one(&mut *conn)
        .await
        .expect("read privatization_audit");
    out[4] = sqlx::query_scalar("SELECT count(*) FROM public.privatization_plans WHERE id = $1")
        .bind(foreign_plan)
        .fetch_one(&mut *conn)
        .await
        .expect("read the foreign plan");
    out
}

/// A mature group with three live admins (081's plurality and maturity
/// conditions), `extra_admin` among them when given, and a `restrict` plan on
/// it with one claim item and one entity audit row. `(plan, audit id)`.
async fn plan_on_a_group(pool: &PgPool, label: &str, extra_admin: Option<Uuid>) -> (Uuid, i64) {
    let (owner, group) = fixture::seed_agent_with_group(pool, label).await;
    let mut admins: Vec<Uuid> = Vec::new();
    for i in 0..2 {
        let (a, _) = fixture::seed_agent_with_group(pool, &format!("{label}-co-{i}")).await;
        admins.push(a);
    }
    admins.extend(extra_admin);
    for a in admins {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'admin')",
        )
        .bind(group)
        .bind(a)
        .execute(pool)
        .await
        .expect("a co-admin");
    }
    sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
        .bind(group)
        .execute(pool)
        .await
        .expect("mature the group");
    let claim = fixture::seed_group_claim(pool, owner, group, &format!("{label} claim")).await;
    let plan: Uuid = sqlx::query_scalar(
        "INSERT INTO privatization_plans (mode, target_group_id, selector, created_by) \
         VALUES ('restrict', $1, '{}'::jsonb, $2) RETURNING id",
    )
    .bind(group)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("a plan");
    sqlx::query(
        "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, via, \
             before_visibility, before_owner_group_id, before_had_embedding) \
         SELECT $1, 'claim', id, 0, 'seed', visibility, owner_group_id, false \
           FROM claims WHERE id = $2",
    )
    .bind(plan)
    .bind(claim)
    .execute(pool)
    .await
    .expect("a plan item");
    let audit: i64 = sqlx::query_scalar(
        "INSERT INTO privatization_audit (plan_id, actor_agent_id, action, kind, entity_id) \
         VALUES ($1, $2, 'plan.create', 'claim', $3) RETURNING id",
    )
    .bind(plan)
    .bind(owner)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("an entity audit row");
    (plan, audit)
}

/// Migration 129 (plan EL-10): the four STANDING instance-admin read arms
/// (`security_events_read`, `privatization_audit_read`,
/// `privatization_plans_read`, `privatization_plan_items_read`) follow the
/// admin-scope switch. UNARMED, custodian P reads B's security event and the
/// plan, item and entity audit row of a group P administers, unelevated, as
/// before. ARMED, P unelevated reads none of them, and P ELEVATED reads all
/// four (the plan and its item only through 129: 126 excludes both tables).
/// The group-admin conjunct stays: P elevated still reads no plan on a group
/// it does not administer. Disarming restores the unarmed reads (one row
/// change, no DDL).
///
/// Verified to fail with: `security_events_read`'s CASE never armed (P
/// unelevated reads B's event armed); `privatization_plans_read`'s THEN arm
/// made `false` (P elevated reads no plan, and so no item); the plans'
/// group-admin conjunct dropped (the foreign plan is read). An items-only
/// mutation of the THEN arm is EQUIVALENT here: the item's target group is
/// read through `privatization_plans_read` (087's "doubly stated" conjunct),
/// so the plans arm decides the item too.
#[sqlx::test(migrations = "../../migrations")]
async fn arming_turns_the_standing_admin_read_arms_into_elevated_ones(pool: PgPool) {
    let p = holder(&pool, "arms-armed-p", 21).await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "arms-armed-b").await;
    let event: Uuid = sqlx::query_scalar(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('test.standing_arm', $1, true, '{}'::jsonb) RETURNING id",
    )
    .bind(b)
    .fetch_one(&pool)
    .await
    .expect("B's security event");
    let (plan, audit) = plan_on_a_group(&pool, "arms-armed-g", Some(p.person)).await;
    let (foreign_plan, _) = plan_on_a_group(&pool, "arms-armed-h", None).await;
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &plain).await;
    let unarmed_plain = standing_reads(&mut conn, event, plan, audit, foreign_plan).await;
    release(conn).await;
    assert_eq!(
        unarmed_plain,
        [1, 1, 1, 1, 0],
        "CALIBRATION: unarmed, the standing arms show custodian P (unelevated) B's event and \
         the plan, item and audit row of the group P administers, and no other group's plan"
    );

    set_switch(&pool, true).await;
    let mut conn = app_conn(&s, &plain).await;
    let armed_plain = standing_reads(&mut conn, event, plan, audit, foreign_plan).await;
    release(conn).await;
    assert_eq!(
        armed_plain,
        [0, 0, 0, 0, 0],
        "armed, P unelevated reads nothing through the standing arms"
    );
    let mut conn = app_conn(&s, &elevated).await;
    let armed_elevated = standing_reads(&mut conn, event, plan, audit, foreign_plan).await;
    release(conn).await;
    assert_eq!(
        armed_elevated,
        [1, 1, 1, 1, 0],
        "armed, P elevated reads B's event and its own group's plan, item and audit row, and \
         still no plan on a group it does not administer"
    );

    set_switch(&pool, false).await;
    let mut conn = app_conn(&s, &plain).await;
    let disarmed_plain = standing_reads(&mut conn, event, plan, audit, foreign_plan).await;
    release(conn).await;
    assert_eq!(
        disarmed_plain, unarmed_plain,
        "disarmed, the standing arms answer as before"
    );
}

// =====================================================================
// Applied-cascade audit rows are read by custodians only (migration 169)
// =====================================================================

/// What `conn` reads of `ids`: `count(*)` per id, in order.
async fn read_events(conn: &mut sqlx::PgConnection, ids: &[Uuid]) -> Vec<i64> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(count_row(conn, "security_events", "id", *id).await);
    }
    out
}

/// Migration 169 (backlog 9d6f21c5 part 2): a `cascade.admin_applied` or
/// `cascade.belief_rederived` row is no longer read by the agent it names.
/// Rows written before the agent-less `*_ids` companion rows existed carry
/// the edge and claim ids the cascade touched (most of them other writers')
/// on the row itself, and they stay as written. So B, the triggering agent,
/// reads neither, while it still reads its own deferral and its own
/// non-cascade event (the calibration that its stamp works). A custodian
/// reads all four through the standing arm, ids intact, unarmed; armed, the
/// same custodian reads none of them unelevated and all of them elevated.
///
/// Verified to fail on the base (129's `security_events_read`): B reads its
/// applied and belief rows.
#[sqlx::test(migrations = "../../migrations")]
async fn applied_cascade_rows_are_read_by_custodians_not_by_their_trigger(pool: PgPool) {
    let p = holder(&pool, "cascade-read-p", 22).await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "cascade-read-b").await;
    let (other_edge, other_claim) = (Uuid::new_v4(), Uuid::new_v4());
    let mut ids = Vec::new();
    for (event_type, details) in [
        (
            "cascade.admin_applied",
            serde_json::json!({"cause": "supersede",
                               "touched": {"edges_retargeted": [other_edge]}}),
        ),
        (
            "cascade.belief_rederived",
            serde_json::json!({"cause": "supersede",
                               "belief": {"recomputed": [other_claim]}}),
        ),
        (
            "cascade.deferred",
            serde_json::json!({"cause": "supersede"}),
        ),
        ("test.cascade_read", serde_json::json!({})),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, $2, true, $3) RETURNING id",
        )
        .bind(event_type)
        .bind(b)
        .bind(details)
        .fetch_one(&pool)
        .await
        .expect("B's event");
        ids.push(id);
    }

    let b_reads = as_app(&pool, Some(b), |mut conn| {
        let ids = ids.clone();
        async move {
            let r = read_events(&mut conn, &ids).await;
            (conn, r)
        }
    })
    .await;
    assert_eq!(
        b_reads,
        [0, 0, 1, 1],
        "B reads its deferral and its own event (calibration), and neither its \
         `cascade.admin_applied` nor its `cascade.belief_rederived` row"
    );

    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &plain).await;
    let unarmed = read_events(&mut conn, &ids).await;
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT details::text FROM public.security_events WHERE id = ANY($1) \
          ORDER BY event_type",
    )
    .bind(&ids[..2])
    .fetch_all(&mut *conn)
    .await
    .expect("the custodian reads the rows");
    release(conn).await;
    assert_eq!(
        unarmed,
        [1, 1, 1, 1],
        "unarmed, custodian P reads all four through the standing arm"
    );
    assert!(
        kept.len() == 2
            && kept[0].contains(&other_edge.to_string())
            && kept[1].contains(&other_claim.to_string()),
        "the legacy rows keep their id lists (no redaction): {kept:?}"
    );

    set_switch(&pool, true).await;
    let mut conn = app_conn(&s, &plain).await;
    let armed_plain = read_events(&mut conn, &ids).await;
    release(conn).await;
    assert_eq!(
        armed_plain,
        [0, 0, 0, 0],
        "armed, P unelevated reads none of B's rows"
    );
    let mut conn = app_conn(&s, &elevated).await;
    let armed_elevated = read_events(&mut conn, &ids).await;
    release(conn).await;
    assert_eq!(
        armed_elevated,
        [1, 1, 1, 1],
        "armed, P elevated reads all four"
    );
}

/// Migration 445 (backlog ab53f23d): no custodian's application session reads
/// the record of the themes a privatization seal touched: unarmed, armed, or
/// ELEVATED. Elevated is the arm that needs its own test: 126's
/// `security_events_elevated_read` is a permissive policy beside
/// `security_events_read`, so a narrowing written into the latter alone would
/// leave it open. The other unattributed event is the calibration that each
/// session's admin arm answers.
///
/// Verified to fail without 445 (P reads the record unarmed), and with 445's
/// read policy replaced by the same conjunct inside `security_events_read`
/// (P elevated reads it).
#[sqlx::test(migrations = "../../migrations")]
async fn no_custodian_session_reads_a_seals_touched_theme_record(pool: PgPool) {
    let p = holder(&pool, "seal-record-p", 23).await;
    let mut ids = Vec::new();
    for event_type in [
        epigraph_db::repos::privatization::SEAL_THEMES_TOUCHED_EVENT,
        "test.seal_record_control",
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, '{}'::jsonb) RETURNING id",
        )
        .bind(event_type)
        .fetch_one(&pool)
        .await
        .expect("an unattributed event");
        ids.push(id);
    }
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &plain).await;
    let unarmed = read_events(&mut conn, &ids).await;
    release(conn).await;
    assert_eq!(
        unarmed,
        [0, 1],
        "unarmed, P reads the control event and not the seal's record"
    );

    set_switch(&pool, true).await;
    let mut conn = app_conn(&s, &elevated).await;
    let armed_elevated = read_events(&mut conn, &ids).await;
    release(conn).await;
    assert_eq!(
        armed_elevated,
        [0, 1],
        "armed, P elevated reads the control event and not the seal's record"
    );
}

/// Migration 499 (backlog wave M1222-245): no custodian's application session,
/// elevated or not, reads the two rows that keep the claims a widening act's
/// repair names. It reads the same record of another cause, and the counts.
///
/// Verified to fail without 499.
#[sqlx::test(migrations = "../../migrations")]
async fn no_custodian_session_reads_the_claims_a_widening_repair_names(pool: PgPool) {
    use epigraph_db::repos::admin_cascade::{EVENT_APPLIED, EVENT_BELIEF_IDS, EVENT_CONTINUED};
    let p = holder(&pool, "widening-record-p", 23).await;
    let mut ids = Vec::new();
    for (event_type, details) in [
        (EVENT_CONTINUED, serde_json::json!({ "cause": "widening" })),
        (EVENT_BELIEF_IDS, serde_json::json!({ "cause": "widening" })),
        (EVENT_BELIEF_IDS, serde_json::json!({ "cause": "dedup" })),
        (EVENT_BELIEF_IDS, serde_json::json!({})),
        (EVENT_APPLIED, serde_json::json!({ "cause": "widening" })),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2) RETURNING id",
        )
        .bind(event_type)
        .bind(details)
        .fetch_one(&pool)
        .await
        .expect("an unattributed event");
        ids.push(id);
    }
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &plain).await;
    let unarmed = read_events(&mut conn, &ids).await;
    release(conn).await;
    set_switch(&pool, true).await;
    let mut conn = app_conn(&s, &elevated).await;
    let armed_elevated = read_events(&mut conn, &ids).await;
    release(conn).await;
    assert_eq!(
        (unarmed, armed_elevated),
        (vec![0, 0, 1, 1, 1], vec![0, 0, 1, 1, 1])
    );
}

// =====================================================================
// ADM02 follows the admin-scope switch (plan EL-10)
// =====================================================================

async fn adm02(conn: &mut sqlx::PgConnection, client: Uuid, person: Uuid, armed: bool) -> bool {
    epigraph_db::SecurityEventRepository::admin_grant_is_live(conn, client, person, armed)
        .await
        .expect("ADM02")
}

/// `SecurityEventRepository::admin_grant_is_live` (ADM02, the audited admin
/// paths' re-check), on the application role: UNARMED it answers the client
/// record's standing `claims:admin` grant, as before (true with the grant,
/// false once it is withdrawn). ARMED the grant counts for nothing: it answers
/// whether the CONNECTION is elevated, false on P's plain connection whatever
/// the client record says, true on P's elevated one.
///
/// Verified to fail with the armed branch still reading `granted_scopes` (the
/// plain connection answers true armed), and with the armed branch answering
/// a constant `false` (the elevated connection answers false).
#[sqlx::test(migrations = "../../migrations")]
async fn adm02_answers_the_grant_unarmed_and_the_elevation_armed(pool: PgPool) {
    let p = holder(&pool, "arms-adm02-p", 31).await;
    sqlx::query(
        "UPDATE oauth_clients SET granted_scopes = array_append(granted_scopes, 'claims:admin') \
          WHERE id = $1",
    )
    .bind(p.client)
    .execute(&pool)
    .await
    .expect("grant claims:admin");
    let s = scoped(&pool).await;
    let live = session(&pool, &p).await;
    let (elevated, plain) = viewers(&pool, &p, live).await;

    let mut conn = app_conn(&s, &plain).await;
    assert!(
        adm02(&mut conn, p.client, p.person, false).await,
        "unarmed: the standing grant"
    );
    assert!(
        !adm02(&mut conn, p.client, p.person, true).await,
        "armed: a standing grant on a plain connection is nothing"
    );
    release(conn).await;
    let mut conn = app_conn(&s, &elevated).await;
    assert!(
        adm02(&mut conn, p.client, p.person, true).await,
        "armed: the elevated connection"
    );
    release(conn).await;

    sqlx::query(
        "UPDATE oauth_clients SET granted_scopes = array_remove(granted_scopes, 'claims:admin') \
          WHERE id = $1",
    )
    .bind(p.client)
    .execute(&pool)
    .await
    .expect("withdraw claims:admin");
    let mut conn = app_conn(&s, &plain).await;
    assert!(
        !adm02(&mut conn, p.client, p.person, false).await,
        "CALIBRATION: unarmed, a withdrawn grant is refused"
    );
    release(conn).await;
}
