//! Migration 446: `claims.retired_into` names a claim that exists, and the
//! typed retirement record stays in step with the claim's currency (backlog
//! de65d02f, partial).
//!
//! * The foreign key: deferred, validated, no referential action.
//! * `SR04`: a claim that is current after a statement carries no record.
//! * A reopen that leaves the record behind has it cleared, and every reopen
//!   of a claim with a record is audited by the database alone.
//! * `SR02`: a non-privileged session does not change the record of a claim
//!   that was already retired, except to point a revision at its successor in
//!   the transaction that retired it, and does not reopen a retraction.
//! * The migration does not block reads of `claims`.
//!
//! The acts that write and clear the record are covered by
//! `retirement_record_writers.rs`, which must stay green on 446. The
//! application arms run as `epigraph_app` under `SET SESSION AUTHORIZATION`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::ClaimId;
use epigraph_db::ClaimRepository;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use std::collections::BTreeSet;
use uuid::Uuid;

/// `(retired_kind, retired_into, retired_by, retired_at IS NOT NULL, is_current)`.
type Record = (Option<String>, Option<Uuid>, Option<Uuid>, bool, bool);

async fn record(pool: &PgPool, claim: Uuid) -> Record {
    sqlx::query_as(
        "SELECT retired_kind, retired_into, retired_by, retired_at IS NOT NULL, is_current \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim's record")
}

const REOPEN: &str = "UPDATE claims SET is_current = true WHERE id = $1";
const CLEARED: Record = (None, None, None, false, true);

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(
    r: Result<T, sqlx::Error>,
    sqlstate: &str,
    needle: &str,
    what: &str,
) {
    match r {
        Err(sqlx::Error::Database(d)) => assert!(
            d.code().as_deref() == Some(sqlstate)
                && (d.message().contains(needle) || d.constraint() == Some(needle)),
            "{what}: expected {sqlstate} {needle}, got {:?} {}",
            d.code(),
            d.message()
        ),
        other => panic!("{what}: expected {sqlstate} {needle}, got {other:?}"),
    }
}

/// Run `f` on an `epigraph_app` connection stamped as `principal`, with
/// `group` readable and writable, then unstamp.
async fn as_app<F, Fut, T>(pool: &PgPool, principal: Uuid, group: Uuid, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    const STAMP: &str = "SELECT set_config('epigraph.principal_id', $1, false), \
                                set_config('epigraph.group_ids', $2, false), \
                                set_config('epigraph.writable_group_ids', $2, false)";
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(STAMP)
            .bind(principal.to_string())
            .bind(group.to_string())
            .execute(&mut *conn)
            .await
            .expect("stamp");
        let (mut conn, out) = f(conn).await;
        sqlx::query(STAMP)
            .bind("")
            .bind("")
            .execute(&mut *conn)
            .await
            .expect("unstamp");
        (conn, out)
    })
    .await
}

/// Retire `claim` with a record, in one statement on `conn`.
async fn retire(
    conn: &mut PgConnection,
    claim: Uuid,
    kind: &str,
    into: Option<Uuid>,
    by: Uuid,
) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL, \
                retired_kind = $2, retired_into = $3, retired_at = now(), retired_by = $4 \
          WHERE id = $1",
    )
    .bind(claim)
    .bind(kind)
    .bind(into)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected())
}

/// `sql` with `$1 = claim`, and how many rows it changed.
async fn run(conn: &mut PgConnection, sql: &str, claim: Uuid) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(sql)
        .bind(claim)
        .execute(conn)
        .await?
        .rows_affected())
}

/// The prior records of `claim`'s `claim.reopen.transitional` audit rows, each
/// with the row's `agent_id`.
async fn reopen_audits(pool: &PgPool, claim: Uuid) -> Vec<(Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT agent_id, details -> 'prior' FROM security_events \
          WHERE event_type = 'claim.reopen.transitional' AND details ->> 'claim_id' = $1::text",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

/// The foreign key is validated, deferred and has no referential action, and
/// the index is valid and partial on the pointer.
#[sqlx::test(migrations = "../../migrations")]
async fn the_pointer_has_a_deferred_validated_key_and_a_partial_index(pool: PgPool) {
    let fk: (bool, bool, bool, String, String) = sqlx::query_as(
        "SELECT convalidated, condeferrable, condeferred, confdeltype::text, confupdtype::text \
           FROM pg_constraint \
          WHERE conrelid = 'claims'::regclass AND conname = 'claims_retired_into_fkey'",
    )
    .fetch_one(&pool)
    .await
    .expect("the foreign key");
    assert_eq!(fk, (true, true, true, "a".into(), "a".into()));
    let (valid, def): (bool, String) = sqlx::query_as(
        "SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i \
          WHERE i.indexrelid = 'claims_retired_into_idx'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("the index");
    assert!(valid);
    assert!(
        def.ends_with("USING btree (retired_into) WHERE (retired_into IS NOT NULL)"),
        "{def}"
    );
}

/// A pointer at a claim that does not exist is refused at COMMIT; one at a
/// claim inserted later in the same transaction is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pointer_names_a_claim_that_exists_at_commit(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-fk").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "rri-fk: x").await;

    let mut tx = pool.begin().await.expect("begin");
    retire(&mut tx, x, "identity", Some(Uuid::new_v4()), agent)
        .await
        .expect("the key is deferred: the statement itself is admitted");
    assert_refused(
        tx.commit().await,
        "23503",
        "claims_retired_into_fkey",
        "a pointer at no claim",
    );
    assert_eq!(record(&pool, x).await, CLEARED, "nothing was committed");

    let y = Uuid::new_v4();
    let mut tx = pool.begin().await.expect("begin");
    retire(&mut tx, x, "revision", Some(y), agent)
        .await
        .expect("retire x into a successor that does not exist yet");
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             owner_group_id, visibility, supersedes) \
         VALUES ($1, 'rri-fk: y', sha256('rri-fk: y'::bytea), 0.5, $2, $3, 'group', $4)",
    )
    .bind(y)
    .bind(agent)
    .bind(group)
    .bind(x)
    .execute(&mut *tx)
    .await
    .expect("insert the successor");
    tx.commit().await.expect("the successor exists at COMMIT");
    assert_eq!(record(&pool, x).await.1, Some(y));
}

/// A claim something was retired into is not deleted from under it, even by a
/// superuser; deleting both in one transaction is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_something_was_retired_into_is_not_deleted_alone(pool: PgPool) {
    const DELETE: &str = "DELETE FROM claims WHERE id = $1";
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-del").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "rri-del: x").await;
    let y = fixture::seed_group_claim(&pool, agent, group, "rri-del: y").await;
    let mut conn = pool.acquire().await.expect("acquire");
    retire(&mut conn, x, "retraction", Some(y), agent)
        .await
        .expect("x is retracted by y");

    assert_refused(
        run(&mut conn, DELETE, y).await,
        "23503",
        "claims_retired_into_fkey",
        "deleting the retracting claim alone",
    );
    assert_eq!(record(&pool, x).await.1, Some(y), "the pointer is intact");

    let mut tx = conn.begin().await.expect("begin");
    assert_eq!(run(&mut tx, DELETE, y).await.expect("delete y"), 1);
    assert_eq!(run(&mut tx, DELETE, x).await.expect("delete x"), 1);
    tx.commit().await.expect("both go in one transaction");
}

/// `SR04` on every session: no statement leaves a record on a current claim,
/// by INSERT or by UPDATE, whichever column it names. A privileged session's bare
/// reopen of a retraction is refused by 398's shape CHECK, as before.
#[sqlx::test(migrations = "../../migrations")]
async fn a_current_claim_carries_no_record(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-cur").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "rri-cur: x").await;
    let mut conn = pool.acquire().await.expect("acquire");
    for set in [
        "retired_kind = 'withdrawal'",
        "retired_into = agent_id",
        "retired_at = now()",
        "retired_by = agent_id",
    ] {
        assert_refused(
            run(
                &mut conn,
                &format!("UPDATE claims SET {set} WHERE id = $1"),
                x,
            )
            .await,
            "55000",
            "SR04: ",
            set,
        );
    }
    assert_refused(
        sqlx::query(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, \
                                 owner_group_id, visibility, retired_kind) \
             VALUES ('rri-cur: born recorded', sha256('rri-cur'::bytea), 0.5, $1, $2, 'group', \
                     'withdrawal')",
        )
        .bind(agent)
        .bind(group)
        .execute(&mut *conn)
        .await,
        "55000",
        "SR04: ",
        "an INSERT of a current claim with a record",
    );
    // Reopening while rewriting the record is not a reopen that left it.
    let y = fixture::seed_group_claim(&pool, agent, group, "rri-cur: y").await;
    retire(&mut conn, y, "withdrawal", None, agent)
        .await
        .expect("retire y");
    assert_refused(
        run(
            &mut conn,
            "UPDATE claims SET is_current = true, retired_kind = 'identity' WHERE id = $1",
            y,
        )
        .await,
        "55000",
        "SR04: ",
        "a reopen that re-types the record",
    );
    // A retraction: 398's CHECK, on a reopen that leaves the record too.
    retire(&mut conn, x, "retraction", Some(y), agent)
        .await
        .expect("retract x");
    assert_refused(
        run(
            &mut conn,
            "UPDATE claims SET is_current = true WHERE id = $1",
            x,
        )
        .await,
        "23514",
        "claims_retraction_record_shape",
        "a retraction is not taken back by a bare reopen",
    );
    drop(conn);

    let z = fixture::seed_group_claim(&pool, agent, group, "rri-cur: z").await;
    let r = as_app(&pool, agent, group, |mut conn| async move {
        let r = run(
            &mut conn,
            "UPDATE claims SET retired_kind = 'withdrawal' WHERE id = $1",
            z,
        )
        .await;
        (conn, r)
    })
    .await;
    assert_refused(r, "55000", "SR04: ", "the application role");
    assert_eq!(record(&pool, z).await, CLEARED);
}

/// Every reopen of a retired claim keeps the prior record in one audit row, on
/// the application and on a privileged session, whether the statement leaves
/// the record (it is cleared) or clears it itself, and so does the workflow
/// revival. A claim retired with no record has nothing to keep.
#[sqlx::test(migrations = "../../migrations")]
async fn every_reopen_clears_the_record_and_is_audited(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-reopen").await;
    let into = fixture::seed_group_claim(&pool, agent, group, "rri-reopen: into").await;
    let clearing = format!(
        "UPDATE claims SET is_current = true, {} WHERE id = $1",
        epigraph_db::repos::claim::RETIREMENT_RECORD_CLEAR_SQL
    );
    let mut conn = pool.acquire().await.expect("acquire");
    for (form, sql) in [("bare", REOPEN), ("clearing", clearing.as_str())] {
        for by_app in [true, false] {
            let what = format!("{form}, by the application: {by_app}");
            let c = fixture::seed_group_claim(&pool, agent, group, &what).await;
            retire(&mut conn, c, "identity", Some(into), agent)
                .await
                .expect("retire");
            let n = if by_app {
                as_app(&pool, agent, group, |mut conn| async move {
                    let n = run(&mut conn, sql, c).await;
                    (conn, n)
                })
                .await
            } else {
                run(&mut conn, sql, c).await
            };
            assert_eq!(n.unwrap_or_else(|e| panic!("{what}: {e}")), 1);
            assert_eq!(record(&pool, c).await, CLEARED, "{what}");
            let audits = reopen_audits(&pool, c).await;
            assert_eq!(audits.len(), 1, "{what}: one audit row: {audits:?}");
            let (by, prior) = &audits[0];
            assert_eq!(*by, by_app.then_some(agent), "{what}");
            assert_eq!(prior["retired_kind"], "identity");
            assert_eq!(prior["retired_into"], into.to_string());
            assert_eq!(prior["retired_by"], agent.to_string());
            assert!(prior["retired_at"].is_string(), "{prior}");
        }
    }

    let step = fixture::seed_group_claim(&pool, agent, group, "rri-reopen: step").await;
    let revived = as_app(&pool, agent, group, |mut conn| async move {
        ClaimRepository::retire_for_workflow_deprecation(&mut *conn, ClaimId::from_uuid(step))
            .await
            .expect("the deprecation retires the step");
        let r = ClaimRepository::revive_workflow_deprecation_retired(&mut *conn, step).await;
        (conn, r)
    })
    .await;
    assert!(revived.expect("the revival is not refused"));
    let audits = reopen_audits(&pool, step).await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0].1["retired_kind"], "withdrawal");

    let bare = fixture::seed_group_claim(&pool, agent, group, "rri-reopen: untyped").await;
    for sql in [
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
        REOPEN,
    ] {
        assert_eq!(run(&mut conn, sql, bare).await.expect("flip"), 1);
    }
    assert_eq!(reopen_audits(&pool, bare).await, vec![]);
}

/// A non-privileged session does not reopen a retraction, whether the
/// statement leaves the record or clears it (`SR02`). Other columns of the
/// retracted claim stay writable.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retraction_is_not_reopened_by_the_application(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-retract").await;
    let y = fixture::seed_group_claim(&pool, agent, group, "rri-retract: y").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "rri-retract: x").await;
    let clearing = format!(
        "UPDATE claims SET is_current = true, {} WHERE id = $1",
        epigraph_db::repos::claim::RETIREMENT_RECORD_CLEAR_SQL
    );
    let clearing = clearing.as_str();
    let (bare, cleared, other) = as_app(&pool, agent, group, |mut conn| async move {
        retire(&mut conn, x, "retraction", Some(y), agent)
            .await
            .expect("retract x");
        let bare = run(&mut conn, REOPEN, x).await;
        let cleared = run(&mut conn, clearing, x).await;
        let other = run(
            &mut conn,
            "UPDATE claims SET labels = ARRAY['rri'] WHERE id = $1",
            x,
        )
        .await;
        (conn, (bare, cleared, other))
    })
    .await;
    assert_refused(bare, "42501", "SR02: ", "a bare reopen");
    assert_refused(cleared, "42501", "SR02: ", "a clearing reopen");
    assert_eq!(other.expect("another column"), 1);
    assert_eq!(
        record(&pool, x).await,
        (Some("retraction".into()), Some(y), Some(agent), true, false)
    );
    assert_eq!(reopen_audits(&pool, x).await, vec![]);

    // A privileged act that clears the record does reopen it, and is audited.
    let mut conn = pool.acquire().await.expect("acquire");
    let n = run(&mut conn, clearing, x).await;
    assert_eq!(n.expect("a privileged clearing reopen"), 1);
    let audits = reopen_audits(&pool, x).await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0].1["retired_kind"], "retraction");
    assert_eq!(audits[0].1["retired_into"], y.to_string());
}

/// The audit row is the database's word: the application role cannot write one
/// by hand in any spelling, nor attach the audit function to a table of its
/// own, and a maintenance session cannot back-date one.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_reopen_writes_its_audit_row(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-forge").await;
    let row = |event: &str, by: &str, at: &str| {
        format!(
            "INSERT INTO security_events (event_type, agent_id, success, created_at) \
             VALUES (E'{event}', {by}, true, {at})"
        )
    };
    let own = format!("'{agent}'");
    let (forged, ordinary, attached) = as_app(&pool, agent, group, |mut conn| async move {
        let mut forged = Vec::new();
        for by in ["NULL", own.as_str()] {
            for event in [
                "claim.reopen.transitional",
                " Claim.Reopen.Transitional ",
                "claim.reopen.transitional\\t",
                "claim.reopen.transitional\\n",
            ] {
                forged.push(conn.execute(row(event, by, "now()").as_str()).await);
            }
        }
        let ordinary = conn.execute(row("rri.other", &own, "now()").as_str()).await;
        conn.execute("CREATE TEMP TABLE rri_claims (LIKE claims)")
            .await
            .expect("a table of its own");
        let attached = conn
            .execute(
                "CREATE TRIGGER t AFTER UPDATE ON rri_claims FOR EACH ROW \
                 EXECUTE FUNCTION public.epigraph_claims_reopen_audit()",
            )
            .await;
        conn.execute("DROP TABLE rri_claims").await.expect("drop");
        (conn, (forged, ordinary, attached))
    })
    .await;
    assert_eq!(forged.len(), 8);
    for r in forged {
        assert_refused(r, "42501", "row-level security", "a hand-written row");
    }
    ordinary.expect("CALIBRATION: another event type of its own lands");
    assert_refused(attached, "42501", "epigraph_claims_reopen_audit", "attach");

    let dated = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let past = conn
            .execute(
                row(
                    "claim.reopen.transitional",
                    "NULL",
                    "now() - interval '1 day'",
                )
                .as_str(),
            )
            .await;
        let now = conn
            .execute(row("claim.reopen.transitional", "NULL", "now()").as_str())
            .await;
        (conn, (past, now))
    })
    .await;
    assert_refused(dated.0, "42501", "row-level security", "a back-dated row");
    dated
        .1
        .expect("CALIBRATION: a maintenance row dated now lands");
}

/// Where the database records a `claims:admin` borrow's caller, the audit row
/// names it beside the session principal; where it records none, it says
/// nothing. The lookup is another migration's, so a stand-in is written here.
#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_names_a_recorded_borrow_caller(pool: PgPool) {
    let (server, group) = fixture::seed_agent_with_group(&pool, "rri-server").await;
    let (caller, _) = fixture::seed_agent_with_group(&pool, "rri-caller").await;
    let borrowed = fixture::seed_group_claim(&pool, server, group, "rri-borrow: x").await;
    let own = fixture::seed_group_claim(&pool, server, group, "rri-borrow: own").await;
    pool.execute(
        format!(
            "CREATE OR REPLACE FUNCTION public.epigraph_admin_borrow_caller(p_claim uuid) \
             RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER \
             SET search_path = pg_catalog, pg_temp AS \
             $$ SELECT '{caller}'::uuid WHERE p_claim = '{borrowed}'::uuid $$"
        )
        .as_str(),
    )
    .await
    .expect("a stand-in for the recorded caller");
    as_app(&pool, server, group, |mut conn| async move {
        for c in [borrowed, own] {
            retire(&mut conn, c, "withdrawal", None, server)
                .await
                .expect("retire");
            run(&mut conn, REOPEN, c).await.expect("reopen");
        }
        (conn, ())
    })
    .await;
    for (claim, expected) in [(borrowed, Some(caller.to_string())), (own, None)] {
        let rows: Vec<(Option<Uuid>, bool, Option<String>)> = sqlx::query_as(
            "SELECT agent_id, details ? 'borrow_caller', details ->> 'borrow_caller' \
               FROM security_events \
              WHERE event_type = 'claim.reopen.transitional' AND details ->> 'claim_id' = $1::text",
        )
        .bind(claim)
        .fetch_all(&pool)
        .await
        .expect("audit rows");
        assert_eq!(rows, vec![(Some(server), expected.is_some(), expected)]);
    }
}

/// `SR02`: a co-writer of the group cannot, in a later transaction, re-type,
/// re-point, re-stamp or clear the record of a retired claim, nor complete a
/// revision left without its pointer. Before 446 each of these landed, and
/// 398's guard named the co-writer as the retirer. Other columns of the
/// retired claim stay writable, and a privileged session may re-type it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_write_does_not_change_a_retired_claims_record(pool: PgPool) {
    let (retirer, group) = fixture::seed_agent_with_group(&pool, "rri-late").await;
    let (cowriter, _) = fixture::seed_agent_with_group(&pool, "rri-late-co").await;
    let into = fixture::seed_group_claim(&pool, retirer, group, "rri-late: into").await;
    let x = fixture::seed_group_claim(&pool, retirer, group, "rri-late: x").await;
    let open = fixture::seed_group_claim(&pool, retirer, group, "rri-late: open").await;
    let mut conn = pool.acquire().await.expect("acquire");
    retire(&mut conn, x, "identity", Some(into), retirer)
        .await
        .expect("retire x");
    retire(&mut conn, open, "revision", None, retirer)
        .await
        .expect("a revision with no pointer yet");
    let before = (record(&pool, x).await, record(&pool, open).await);

    let point = format!("UPDATE claims SET retired_into = '{into}' WHERE id = $1");
    let attempts: Vec<(Uuid, String)> = vec![
        (
            x,
            "UPDATE claims SET retired_kind = 'merge' WHERE id = $1".into(),
        ),
        (
            x,
            "UPDATE claims SET retired_into = NULL WHERE id = $1".into(),
        ),
        (
            x,
            "UPDATE claims SET retired_at = now() WHERE id = $1".into(),
        ),
        (
            x,
            "UPDATE claims SET retired_by = NULL WHERE id = $1".into(),
        ),
        (
            x,
            "UPDATE claims SET retired_kind = NULL, retired_into = NULL, retired_at = NULL, \
                               retired_by = NULL WHERE id = $1"
                .into(),
        ),
        (open, point),
    ];
    for who in [cowriter, retirer] {
        let attempts = attempts.clone();
        let results = as_app(&pool, who, group, |mut conn| async move {
            let mut out = Vec::new();
            for (claim, sql) in attempts {
                let r = run(&mut conn, &sql, claim).await;
                out.push((sql, r));
            }
            // CONTROL: the session does write the retired row.
            let touched = run(
                &mut conn,
                "UPDATE claims SET properties = properties || '{\"rri\": 1}' WHERE id = $1",
                x,
            )
            .await;
            out.push(("control".into(), touched));
            (conn, out)
        })
        .await;
        for (sql, r) in results {
            if sql == "control" {
                assert_eq!(r.expect("another column stays writable"), 1);
            } else {
                assert_refused(r, "42501", "SR02: ", &sql);
            }
        }
    }
    assert_eq!(
        (record(&pool, x).await, record(&pool, open).await),
        before,
        "both records are as the retirer left them"
    );

    run(
        &mut conn,
        "UPDATE claims SET retired_kind = 'merge' WHERE id = $1",
        x,
    )
    .await
    .expect("a privileged session re-types a retired claim");
    assert_eq!(record(&pool, x).await.0.as_deref(), Some("merge"));
}

/// The two-statement revision the acts write is admitted once, in its own
/// transaction, by the retirer: a second pointer, one on a withdrawal and one
/// by another principal are `SR02` even in that transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revision_is_pointed_once_in_its_own_transaction(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-rev").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "rri-rev: x").await;
    let y = fixture::seed_group_claim(&pool, agent, group, "rri-rev: y").await;
    let z = fixture::seed_group_claim(&pool, agent, group, "rri-rev: z").await;
    let w = fixture::seed_group_claim(&pool, agent, group, "rri-rev: w").await;
    let v = fixture::seed_group_claim(&pool, agent, group, "rri-rev: v").await;
    let (cowriter, _) = fixture::seed_agent_with_group(&pool, "rri-rev-co").await;
    let (again, other_kind, other_retirer) = as_app(&pool, agent, group, |mut conn| async move {
        let point = |into: Uuid| {
            format!("UPDATE claims SET retired_into = '{into}' WHERE id = $1 AND NOT is_current")
        };
        let mut tx = conn.begin().await.expect("begin");
        retire(&mut tx, x, "revision", None, agent)
            .await
            .expect("retire x as a revision");
        assert_eq!(run(&mut tx, &point(y), x).await.expect("point x at y"), 1);
        let again = {
            let mut sp = tx.begin().await.expect("savepoint");
            run(&mut sp, &point(z), x).await
        };
        // Only a revision is completed: a withdrawal has nothing to point at.
        retire(&mut tx, w, "withdrawal", None, agent)
            .await
            .expect("withdraw w");
        let other_kind = {
            let mut sp = tx.begin().await.expect("savepoint");
            run(&mut sp, &point(z), w).await
        };
        // Nor by another principal, though in the same transaction.
        let other_retirer = {
            let mut sp = tx.begin().await.expect("savepoint");
            retire(&mut sp, v, "revision", None, agent)
                .await
                .expect("retire v as a revision");
            sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
                .bind(cowriter.to_string())
                .execute(&mut *sp)
                .await
                .expect("re-stamp");
            run(&mut sp, &point(z), v).await
        };
        tx.commit().await.expect("commit");
        (conn, (again, other_kind, other_retirer))
    })
    .await;
    assert_refused(again, "42501", "SR02: ", "a second pointer");
    assert_refused(other_kind, "42501", "SR02: ", "a pointer on a withdrawal");
    assert_refused(other_retirer, "42501", "SR02: ", "a pointer by a co-writer");
    assert_eq!(
        record(&pool, x).await,
        (Some("revision".into()), Some(y), Some(agent), true, false)
    );
    assert_eq!(record(&pool, w).await.1, None);
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    conn.execute("RESET ALL").await.expect("RESET ALL");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every function, trigger and policy of `public`, and `claims`' constraints
/// and indexes.
async fn state(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) || ' ' \
                || COALESCE(p.proconfig::text, '-') || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || conname || ' ' || pg_get_constraintdef(oid) \
           FROM pg_constraint WHERE conrelid = 'claims'::regclass \
         UNION ALL \
         SELECT 'idx ' || pg_get_indexdef(indexrelid) \
           FROM pg_index WHERE indrelid = 'claims'::regclass \
         UNION ALL \
         SELECT 'pol ' || tablename || ' ' || policyname || ' ' || permissive || ' ' || cmd || ' ' \
                || COALESCE(qual, '-') || ' ' || COALESCE(with_check, '-') \
           FROM pg_policies WHERE schemaname = 'public'",
    )
    .fetch_all(pool)
    .await
    .expect("read the catalog");
    rows.into_iter().collect()
}

async fn apply_446(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(&repo_file("migrations/446_retirement_record_integrity.sql"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// 446 refuses over a pointer at no claim and changes nothing; its undo, run
/// twice, leaves the state below it; it re-applies; and 398's undo needs
/// 446's first.
#[sqlx::test(migrations = false)]
async fn it_refuses_a_dangling_pointer_and_its_undo_restores_the_state_below(pool: PgPool) {
    // The release below 446, whatever lands between.
    let below = MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 446)
        .max()
        .expect("a migration below 446");
    migrate_to(&pool, below).await;
    let before = state(&pool).await;

    let (agent, group) = fixture::seed_agent_with_group(&pool, "rri-undo").await;
    let x = fixture::seed_group_claim(&pool, agent, group, "rri-undo: x").await;
    let mut conn = pool.acquire().await.expect("acquire");
    retire(&mut conn, x, "identity", Some(Uuid::new_v4()), agent)
        .await
        .expect("below 446 a pointer at no claim lands");
    drop(conn);
    // A role that row security filters does not get to count.
    let mut tx = pool.begin().await.expect("begin");
    tx.execute("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("a filtered role");
    let blind = sqlx::raw_sql(&repo_file("migrations/446_retirement_record_integrity.sql"))
        .execute(&mut *tx)
        .await
        .map(drop);
    tx.rollback().await.expect("rollback");
    assert_refused(
        blind,
        "42501",
        "does not read every row of claims",
        "446 as a role that cannot see every claim",
    );
    assert_refused(
        apply_446(&pool).await,
        "55000",
        "446: 1 retired claim(s)",
        "446 over a dangling pointer",
    );
    assert_eq!(state(&pool).await, before, "nothing was changed");
    sqlx::query("UPDATE claims SET retired_kind = 'withdrawal', retired_into = NULL WHERE id = $1")
        .bind(x)
        .execute(&pool)
        .await
        .expect("the operator decides the row");

    // Another index or key under 446's names is refused; the operator's own early build
    // of the right one is kept.
    let mut conn = pool.acquire().await.expect("acquire");
    for (make, drop, needle) in [
        (
            "CREATE INDEX claims_retired_into_idx ON claims (retired_into)",
            "DROP INDEX claims_retired_into_idx",
            "claims_retired_into_idx",
        ),
        (
            "CREATE UNIQUE INDEX claims_retired_into_idx ON claims (retired_into) \
             WHERE retired_into IS NOT NULL",
            "DROP INDEX claims_retired_into_idx",
            "claims_retired_into_idx",
        ),
        (
            "ALTER TABLE claims ADD CONSTRAINT claims_retired_into_fkey \
             FOREIGN KEY (retired_into) REFERENCES claims (id) ON DELETE SET NULL \
             DEFERRABLE INITIALLY DEFERRED",
            "ALTER TABLE claims DROP CONSTRAINT claims_retired_into_fkey",
            "claims_retired_into_fkey",
        ),
        (
            "ALTER TABLE claims ADD CONSTRAINT claims_retired_into_fkey \
             FOREIGN KEY (retired_into) REFERENCES claims (id) \
             DEFERRABLE INITIALLY DEFERRED NOT VALID",
            "ALTER TABLE claims DROP CONSTRAINT claims_retired_into_fkey",
            "claims_retired_into_fkey",
        ),
    ] {
        conn.execute(make).await.expect(make);
        assert_refused(apply_446(&pool).await, "55000", needle, make);
        conn.execute(drop).await.expect(drop);
    }
    conn.execute(
        "CREATE INDEX CONCURRENTLY claims_retired_into_idx ON public.claims \
             USING btree (retired_into) WHERE retired_into IS NOT NULL",
    )
    .await
    .expect("the header's early build");
    drop(conn);

    migrate_to(&pool, 446).await;
    let through = state(&pool).await;
    let added: Vec<&String> = through.difference(&before).collect();
    assert_eq!(
        added.len(),
        8,
        "CALIBRATION: two functions, three triggers, a key, an index and a policy: {added:?}"
    );
    assert!(
        before.is_subset(&through),
        "446 changes nothing that existed"
    );

    apply_446(&pool).await.expect("446 over itself");
    assert_eq!(state(&pool).await, through, "446 over itself is a no-op");

    let undo_398 = repo_file("docs/runbooks/398-undo.sql");
    let mut conn = pool.acquire().await.expect("acquire");
    let early = sqlx::raw_sql(&undo_398).execute(&mut *conn).await;
    // The runbook's own BEGIN is left aborted on this connection.
    conn.execute("ROLLBACK").await.expect("rollback");
    drop(conn);
    assert_refused(early, "2BP01", "retired_", "398's undo before 446's");
    assert_eq!(state(&pool).await, through, "398's refused undo is a no-op");

    let undo = repo_file("docs/runbooks/446-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(state(&pool).await, before, "after the {run} run");
    }
    apply_446(&pool).await.expect("446 re-applies");
    assert_eq!(state(&pool).await, through, "446 re-applied");
    // With 446 undone first, 398's undo runs.
    for (sql, what) in [(&undo, "446's undo"), (&undo_398, "398's undo after it")] {
        sqlx::raw_sql(sql)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

/// 446 does not block reads of `claims`, first applied or re-applied: a read
/// beside it succeeds, an open read does not hold it up, and its strongest
/// lock on the table is SHARE ROW EXCLUSIVE.
#[sqlx::test(migrations = false)]
async fn it_does_not_block_reads(pool: PgPool) {
    const READ: &str = "SELECT count(*) FROM claims";
    let below = MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 446)
        .max()
        .expect("a migration below 446");
    migrate_to(&pool, below).await;
    let mut open = pool.begin().await.expect("begin");
    open.execute(READ).await.expect("an open read");
    for pass in ["first applied", "re-applied"] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql(&repo_file("migrations/446_retirement_record_integrity.sql"))
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{pass}, beside an open read: {e}"));
        let modes: BTreeSet<String> = sqlx::query_scalar(
            "SELECT DISTINCT mode FROM pg_locks \
              WHERE relation = 'public.claims'::regclass AND granted AND pid = pg_backend_pid()",
        )
        .fetch_all(&mut *tx)
        .await
        .expect("locks")
        .into_iter()
        .collect();
        assert!(modes.contains("ShareRowExclusiveLock"), "{pass}: {modes:?}");
        assert!(
            !modes.contains("ExclusiveLock") && !modes.contains("AccessExclusiveLock"),
            "{pass}: {modes:?}"
        );
        let mut reader = pool.begin().await.expect("begin");
        reader
            .execute("SET LOCAL lock_timeout = '500ms'")
            .await
            .expect("lock_timeout");
        reader
            .execute(READ)
            .await
            .unwrap_or_else(|e| panic!("{pass}, a read beside 446: {e}"));
        reader.rollback().await.expect("rollback");
        tx.commit().await.expect("commit");
    }
    open.rollback().await.expect("rollback");
}
